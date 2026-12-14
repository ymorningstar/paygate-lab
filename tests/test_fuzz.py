import json

import pytest

from paygate_lab.cli import entrypoint
from paygate_lab.fuzz import fuzz


def test_fuzz_runs_seeded_scenarios():
    report = fuzz(20, start_seed=5)
    assert report["iterations"] == 20
    assert report["start_seed"] == 5
    assert report["passed"] is True
    assert report["failures"] == []
    assert report["completed"] + report["incomplete"] == 20


def test_fuzz_is_deterministic():
    assert fuzz(12, start_seed=30) == fuzz(12, start_seed=30)


def test_fuzz_validates_arguments():
    with pytest.raises(ValueError):
        fuzz(0)
    with pytest.raises(ValueError):
        fuzz(5, start_seed=-1)


def test_cli_fuzz_json(capsys):
    assert entrypoint(["fuzz", "--iterations", "15", "--start", "3", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"] is True
    assert report["iterations"] == 15


def test_cli_fuzz_human(capsys):
    assert entrypoint(["fuzz", "--iterations", "6"]) == 0
    out = capsys.readouterr().out
    assert "passed=True" in out
    assert "failures=0" in out
