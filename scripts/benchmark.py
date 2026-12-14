"""Measured benchmark for paygate-lab (signing, store, payments, chaos, fuzz)."""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

from paygate_lab import __version__
from paygate_lab.chaos import ChaosConfig, run_scenario
from paygate_lab.fuzz import fuzz
from paygate_lab.payments import PaymentService
from paygate_lab.signing import sign, verify
from paygate_lab.store import IdempotencyStore, fingerprint_body

SECRET = "benchmark_webhook_secret"
BODY = b'{"event_id":"evt_bench","kind":"capture","payment_id":"pay_1","amount_minor":5000}'
TS = 1_700_000_000


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, round(fraction * (len(ordered) - 1))))]


def timed(operation, iterations: int) -> dict:
    for _ in range(min(50, iterations)):
        operation()
    samples = []
    for _ in range(iterations):
        start = time.perf_counter_ns()
        operation()
        samples.append((time.perf_counter_ns() - start) / 1_000_000)
    total = sum(samples) / 1000
    return {
        "iterations": iterations,
        "total_seconds": round(total, 3),
        "ops_per_second": int(iterations / total) if total else 0,
        "mean_ms": round(statistics.fmean(samples), 4),
        "p50_ms": round(percentile(samples, 0.5), 4),
        "p95_ms": round(percentile(samples, 0.95), 4),
        "p99_ms": round(percentile(samples, 0.99), 4),
    }


def run() -> dict:
    header = sign(SECRET, BODY, timestamp=TS)
    report = {
        "version": __version__,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "sign": timed(lambda: sign(SECRET, BODY, timestamp=TS), 10_000),
        "verify": timed(lambda: verify(SECRET, header, BODY, now=TS), 10_000),
    }

    with tempfile.TemporaryDirectory() as directory:
        store = IdempotencyStore(Path(directory) / "idem.sqlite3")
        counter = iter(range(10**9))

        def write_cycle() -> None:
            key = f"bench-key-{next(counter)}"
            outcome = store.begin(key, fingerprint_body(b"body"))
            assert outcome.outcome == "new"
            store.complete(key, 200, '{"ok":true}')

        report["store_write_cycle"] = timed(write_cycle, 3_000)
        existing = store.get("bench-key-0")
        assert existing is not None
        report["store_replay_read"] = timed(lambda: store.begin("bench-key-0", fingerprint_body(b"body")), 5_000)
        store.close()

        store2 = IdempotencyStore(Path(directory) / "payments.sqlite3")
        service = PaymentService(store2)
        payment_counter = iter(range(10**9))

        def payment_flow() -> None:
            payment_id = f"pay_{next(payment_counter)}"
            service.create(payment_id, 5000, "USD")
            service.execute("authorize", payment_id, f"a:{payment_id}", 5000)
            service.execute("capture", payment_id, f"c:{payment_id}", 5000)
            service.execute("refund", payment_id, f"r:{payment_id}", 1000)

        report["payment_flow"] = timed(payment_flow, 1_000)
        store2.close()

    chaos_samples = []
    complete = 0
    for seed in range(500):
        start = time.perf_counter_ns()
        result = run_scenario(ChaosConfig(seed=seed))
        chaos_samples.append((time.perf_counter_ns() - start) / 1_000_000)
        complete += int(result["complete"])
        assert result["passed"], seed
    total = sum(chaos_samples) / 1000
    report["chaos"] = {
        "scenarios": 500,
        "total_seconds": round(total, 3),
        "scenarios_per_second": int(500 / total) if total else 0,
        "mean_ms": round(statistics.fmean(chaos_samples), 3),
        "p50_ms": round(percentile(chaos_samples, 0.5), 3),
        "p95_ms": round(percentile(chaos_samples, 0.95), 3),
        "p99_ms": round(percentile(chaos_samples, 0.99), 3),
        "complete": complete,
        "incomplete": 500 - complete,
    }

    start = time.perf_counter()
    fuzz_report = fuzz(100)
    report["fuzz"] = {
        "iterations": 100,
        "seconds": round(time.perf_counter() - start, 3),
        "passed": fuzz_report["passed"],
        "failures": len(fuzz_report["failures"]),
        "complete": fuzz_report["completed"],
    }
    return report


def render(report: dict) -> str:
    lines = [
        f"paygate-lab {report['version']} — Python {report['environment']['python']}",
        report["environment"]["platform"],
        "",
    ]
    for name in ("sign", "verify", "store_write_cycle", "store_replay_read", "payment_flow"):
        row = report[name]
        lines.append(
            f"{name:<20} {row['ops_per_second']:>8} ops/s  "
            f"mean {row['mean_ms']} ms  p95 {row['p95_ms']} ms  p99 {row['p99_ms']} ms"
        )
    chaos = report["chaos"]
    lines.extend([
        "",
        (
            f"chaos                 {chaos['scenarios_per_second']} scenarios/s  "
            f"p50 {chaos['p50_ms']} ms  p95 {chaos['p95_ms']} ms  p99 {chaos['p99_ms']} ms"
        ),
        f"                      complete {chaos['complete']}/500  incomplete {chaos['incomplete']}/500",
        (
            f"fuzz                  {report['fuzz']['iterations']} seeds in {report['fuzz']['seconds']} s  "
            f"passed {report['fuzz']['passed']}  failures {report['fuzz']['failures']}"
        ),
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = run()
    print(json.dumps(report, indent=2) if args.json else render(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
