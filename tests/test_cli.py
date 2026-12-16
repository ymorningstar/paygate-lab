import json

import pytest

from paygate_lab.cli import entrypoint

TS = 1_700_000_000
BODY = '{"event":"payment.captured","amount":5000}'


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        entrypoint(["--version"])
    assert exc.value.code == 0
    assert "paygate" in capsys.readouterr().out


def test_sign_then_verify(capsys):
    assert entrypoint(["sign", "--secret", "s3cret", "--body", BODY, "--timestamp", str(TS)]) == 0
    header = capsys.readouterr().out.strip()
    assert header.startswith(f"t={TS},v1=")

    assert entrypoint([
        "verify", "--secret", "s3cret", "--header", header, "--body", BODY, "--now", str(TS + 10),
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is True
    assert payload["age_seconds"] == 10


def test_verify_failure_exit_code(capsys):
    header = f"t={TS},v1={'0' * 64}"
    assert entrypoint([
        "verify", "--secret", "s3cret", "--header", header, "--body", BODY, "--now", str(TS),
    ]) == 1
    assert json.loads(capsys.readouterr().out)["reason"] == "bad_signature"


def test_verify_supports_rotation(capsys):
    entrypoint(["sign", "--secret", "old", "--body", BODY, "--timestamp", str(TS)])
    header = capsys.readouterr().out.strip()
    assert entrypoint([
        "verify", "--secret", "new", "--secret", "old", "--header", header,
        "--body", BODY, "--now", str(TS),
    ]) == 0
    assert json.loads(capsys.readouterr().out)["secret_index"] == 1


def test_body_file_matches_inline(tmp_path, capsys):
    path = tmp_path / "body.json"
    path.write_text(BODY, encoding="utf-8")
    assert entrypoint(["sign", "--secret", "s", "--body-file", str(path), "--timestamp", str(TS)]) == 0
    from_file = capsys.readouterr().out.strip()
    assert entrypoint(["sign", "--secret", "s", "--body", BODY, "--timestamp", str(TS)]) == 0
    assert capsys.readouterr().out.strip() == from_file


def test_simulate_clean_json(capsys):
    assert entrypoint(["simulate", "--scenario", "clean", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"] is True
    assert report["complete"] is True
    assert report["payment"]["state"] == "partially_refunded"


def test_simulate_lossy_is_incomplete_but_safe(capsys):
    assert entrypoint(["simulate", "--scenario", "lossy", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] is False
    assert report["passed"] is True


def test_simulate_human_output(capsys):
    assert entrypoint(["simulate", "--scenario", "clean"]) == 0
    out = capsys.readouterr().out
    assert "scenario clean" in out
    assert "[PASS]" in out
    assert "payment pay_lab_001" in out


def test_demo_matrix(capsys):
    assert entrypoint(["demo"]) == 0
    out = capsys.readouterr().out
    for scenario in ("clean", "chaotic", "lossy", "tampered"):
        assert scenario in out


def test_tampered_scenario_rejects_deliveries(capsys):
    assert entrypoint(["simulate", "--scenario", "tampered", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["counts"]["rejected"] > 0


def test_serve_secret_is_generated_then_persisted(tmp_path, monkeypatch, capsys):
    from paygate_lab.cli import resolve_serve_secret

    monkeypatch.delenv("PAYGATE_SECRET", raising=False)
    secret_file = tmp_path / "paygate" / "webhook.secret"
    monkeypatch.setattr("paygate_lab.cli.SECRET_FILE", secret_file)

    first = resolve_serve_secret(None)
    assert len(first) == 64
    assert secret_file.read_text(encoding="utf-8").strip() == first
    assert "generated a new webhook secret" in capsys.readouterr().err

    second = resolve_serve_secret(None)
    assert second == first
    assert "persisted webhook secret" in capsys.readouterr().err


def test_serve_secret_resolution_prefers_flag_then_environment(monkeypatch, tmp_path):
    from paygate_lab.cli import resolve_serve_secret

    monkeypatch.setattr("paygate_lab.cli.SECRET_FILE", tmp_path / "unused.secret")
    monkeypatch.setenv("PAYGATE_SECRET", "env-secret")
    assert resolve_serve_secret("flag-secret") == "flag-secret"
    assert resolve_serve_secret(None) == "env-secret"
