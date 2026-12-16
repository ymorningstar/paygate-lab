"""Command line: sign, verify, simulate, demo, serve."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from dataclasses import replace
from pathlib import Path

from paygate_lab import __version__
from paygate_lab.chaos import ChaosConfig, default_events, run_scenario
from paygate_lab.fuzz import fuzz
from paygate_lab.signing import sign, verify

SCENARIOS = {
    "clean": ChaosConfig(duplicate_rate=0.0, drop_rate=0.0, reorder_rate=0.0, tamper_rate=0.0),
    "chaotic": ChaosConfig(),
    "lossy": ChaosConfig(drop_rate=0.5),
    "tampered": ChaosConfig(tamper_rate=0.5),
}


def _read_body(args: argparse.Namespace) -> bytes:
    if args.body_file:
        return Path(args.body_file).read_bytes()
    return (args.body or "").encode("utf-8")


def _body_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--body", help="inline request body")
    group.add_argument("--body-file", help="read the exact body bytes from a file")


def _cmd_sign(args: argparse.Namespace) -> int:
    body = _read_body(args)
    header = sign(args.secret, body, timestamp=args.timestamp)
    print(header)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    body = _read_body(args)
    result = verify(
        args.secret,
        args.header,
        body,
        now=args.now,
        tolerance_past=args.tolerance_past,
        tolerance_future=args.tolerance_future,
    )
    print(json.dumps(result.as_dict(), indent=2))
    return 0 if result.valid else 1


def _render_simulate(report: dict) -> str:
    counts = report["counts"]
    payment = report["payment"]
    lines = [
        f"passed: {report['passed']}   complete: {report['complete']}",
        (
            f"deliveries {counts['deliveries']} · verified {counts['verified']} · "
            f"rejected {counts['rejected']} · duplicate deliveries {counts['duplicate_deliveries']} · "
            f"replayed {counts['replayed']}"
        ),
        (
            f"payment {payment['id']}: {payment['state']} "
            f"authorized {payment['authorized_minor']} captured {payment['captured_minor']} "
            f"refunded {payment['refunded_minor']} {payment['currency']}"
        ),
        f"applied sequences {report['applied_sequences']}"
        + (f" · still pending {report['pending_sequences']}" if report["pending_sequences"] else ""),
        "invariants:",
    ]
    for item in report["invariants"]:
        marker = "PASS" if item["passed"] else "FAIL"
        lines.append(f"  [{marker}] {item['name']}: {item['detail']}")
    return "\n".join(lines)


def _cmd_simulate(args: argparse.Namespace) -> int:
    config = SCENARIOS[args.scenario]
    overrides = {
        "seed": args.seed,
        "duplicate_rate": args.duplicate_rate,
        "drop_rate": args.drop_rate,
    }
    config = replace(config, **{key: value for key, value in overrides.items() if value is not None})
    events = default_events(args.amount_minor, args.refund_minor)
    report = run_scenario(config, events, amount_minor=args.amount_minor)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"scenario {args.scenario} (seed {config.seed})")
        print(_render_simulate(report))
    return 0 if report["passed"] else 1


def _cmd_demo(args: argparse.Namespace) -> int:
    rows = []
    all_passed = True
    for name, config in SCENARIOS.items():
        report = run_scenario(config)
        all_passed = all_passed and report["passed"]
        rows.append((name, report))

    if args.json:
        print(json.dumps({name: report for name, report in rows}, indent=2, sort_keys=True))
        return 0 if all_passed else 1

    print(f"{'scenario':<10} {'passed':<7} {'complete':<9} {'delivered':<10} {'rejected':<9} {'replayed':<9} final")
    for name, report in rows:
        counts = report["counts"]
        print(
            f"{name:<10} {report['passed']!s:<7} {report['complete']!s:<9} "
            f"{counts['deliveries']:<10} {counts['rejected']:<9} {counts['replayed']:<9} "
            f"{report['payment']['state']}"
        )
    return 0 if all_passed else 1


def _cmd_fuzz(args: argparse.Namespace) -> int:
    report = fuzz(args.iterations, args.start)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"fuzz {report['iterations']} seeds from {report['start_seed']}: "
            f"passed={report['passed']} complete={report['completed']} incomplete={report['incomplete']} "
            f"failures={len(report['failures'])}"
        )
        for failure in report["failures"]:
            print(f"  seed {failure['seed']}: "
                  + ", ".join(item["name"] for item in failure["failed_invariants"]))
    return 0 if report["passed"] else 1


SECRET_FILE = Path.home() / ".paygate" / "webhook.secret"


def resolve_serve_secret(secret: str | None) -> str:
    """Resolve the webhook signing secret without ever shipping a built-in one.

    Order: explicit ``--secret`` flag, ``PAYGATE_SECRET`` environment variable,
    then a per-user secret generated once and persisted to ``~/.paygate/webhook.secret``.
    """
    if secret:
        return secret
    from_env = os.environ.get("PAYGATE_SECRET")
    if from_env:
        return from_env
    if SECRET_FILE.exists():
        stored = SECRET_FILE.read_text(encoding="utf-8").strip()
        if stored:
            print(f"using persisted webhook secret from {SECRET_FILE}", file=sys.stderr)
            return stored
    generated = secrets.token_hex(32)
    SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    SECRET_FILE.write_text(generated + "\n", encoding="utf-8")
    try:
        SECRET_FILE.chmod(0o600)
    except OSError:
        pass
    print(
        f"generated a new webhook secret and saved it to {SECRET_FILE}\n"
        f"pass it to signers with --secret, set PAYGATE_SECRET in the environment, "
        f"or read the file",
        file=sys.stderr,
    )
    return generated


def _cmd_serve(args: argparse.Namespace) -> int:
    from paygate_lab.api import create_app

    app = create_app(store_path=args.store, secret=resolve_serve_secret(args.secret))
    try:
        import uvicorn
    except ImportError:
        raise SystemExit("error: serving needs the 'server' extra: pip install 'paygate-lab[server]'")
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="paygate", description="Payment webhook HMAC and idempotency lab.")
    parser.add_argument("--version", action="version", version=f"paygate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sign_parser = sub.add_parser("sign", help="sign a body and print the header")
    sign_parser.add_argument("--secret", required=True)
    sign_parser.add_argument("--timestamp", type=int, default=None)
    _body_arguments(sign_parser)
    sign_parser.set_defaults(func=_cmd_sign)

    verify_parser = sub.add_parser("verify", help="verify a header (exit 0 valid, 1 invalid)")
    verify_parser.add_argument("--secret", action="append", required=True, help="repeat for rotation")
    verify_parser.add_argument("--header", required=True)
    verify_parser.add_argument("--now", type=float, default=None)
    verify_parser.add_argument("--tolerance-past", type=int, default=300)
    verify_parser.add_argument("--tolerance-future", type=int, default=60)
    _body_arguments(verify_parser)
    verify_parser.set_defaults(func=_cmd_verify)

    simulate_parser = sub.add_parser("simulate", help="run one delivery-chaos scenario")
    simulate_parser.add_argument("--scenario", choices=tuple(SCENARIOS), default="chaotic")
    simulate_parser.add_argument("--seed", type=int, default=None)
    simulate_parser.add_argument("--duplicate-rate", type=float, default=None)
    simulate_parser.add_argument("--drop-rate", type=float, default=None)
    simulate_parser.add_argument("--amount-minor", type=int, default=12_500)
    simulate_parser.add_argument("--refund-minor", type=int, default=3_000)
    simulate_parser.add_argument("--json", action="store_true")
    simulate_parser.set_defaults(func=_cmd_simulate)

    demo_parser = sub.add_parser("demo", help="run every scenario and print a matrix")
    demo_parser.add_argument("--json", action="store_true")
    demo_parser.set_defaults(func=_cmd_demo)

    fuzz_parser = sub.add_parser("fuzz", help="run seeded invariant fuzzing across scenarios")
    fuzz_parser.add_argument("--iterations", type=int, default=100)
    fuzz_parser.add_argument("--start", type=int, default=0)
    fuzz_parser.add_argument("--json", action="store_true")
    fuzz_parser.set_defaults(func=_cmd_fuzz)

    serve_parser = sub.add_parser("serve", help="run the local webhook receiver")
    serve_parser.add_argument("--host", default="127.0.0.1")
    serve_parser.add_argument("--port", type=int, default=8091)
    serve_parser.add_argument("--store", default=":memory:")
    serve_parser.add_argument("--secret", default=None, help="webhook secret (otherwise PAYGATE_SECRET or a generated per-user file)")
    serve_parser.set_defaults(func=_cmd_serve)
    return parser


def entrypoint(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


def main() -> None:
    raise SystemExit(entrypoint())


if __name__ == "__main__":
    main()
