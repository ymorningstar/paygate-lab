"""Randomized, reproducible invariant fuzzing for the chaos simulator."""

from __future__ import annotations

import random
from dataclasses import asdict

from paygate_lab.chaos import ChaosConfig, run_scenario


def fuzz(iterations: int = 50, start_seed: int = 0) -> dict:
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    if start_seed < 0:
        raise ValueError("start_seed must be non-negative")
    failures: list[dict] = []
    completed = 0
    for seed in range(start_seed, start_seed + iterations):
        rng = random.Random(seed)
        config = ChaosConfig(
            seed=seed,
            duplicate_rate=rng.random() * 0.6,
            drop_rate=rng.random() * 0.4,
            reorder_rate=rng.random() * 0.6,
            tamper_rate=rng.random() * 0.3,
            retry_delay=rng.random() * 10,
            reorder_window=rng.random() * 30,
        )
        report = run_scenario(config)
        completed += int(report["complete"])
        if not report["passed"]:
            failures.append({
                "seed": seed,
                "config": asdict(config),
                "failed_invariants": [item for item in report["invariants"] if not item["passed"]],
                "errors": report["errors"],
            })
    return {
        "iterations": iterations,
        "start_seed": start_seed,
        "completed": completed,
        "incomplete": iterations - completed,
        "failures": failures,
        "passed": not failures,
    }
