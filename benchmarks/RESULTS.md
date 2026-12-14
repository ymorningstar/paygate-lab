# Measured results

Produced by `python scripts/benchmark.py` on the machine below; every number is
from that run, not an estimate. SQLite operations are fsync-bound, so the store
numbers reflect durability, not just CPU.

**Environment:** Python 3.14.10 · Windows 11 (10.0.26300) · single process ·
SQLite from the Python standard library · no network.

## Signature hot path

| Operation | Throughput | Mean | p95 | p99 |
|---|---|---|---|---|
| `sign` (HMAC-SHA256, 84-byte body) | 148,254 ops/s | 0.0067 ms | 0.0064 ms | 0.0076 ms |
| `verify` (constant-time compare, replay window) | 90,418 ops/s | 0.0111 ms | 0.0107 ms | 0.0134 ms |

Ten thousand iterations after warm-up. Verification is roughly twice the cost of
signing because it may try several rotating secrets with `compare_digest`.

## Idempotency store (disk-backed, WAL)

| Operation | Throughput | Mean | p95 | p99 |
|---|---|---|---|---|
| New key → in-progress → completed | 454 cycles/s | 2.20 ms | 2.64 ms | 5.18 ms |
| Replay read of a completed key | 105,726 ops/s | 0.0095 ms | 0.0094 ms | 0.0189 ms |

The write cycle pays for two durable SQLite commits; reads are effectively
in-memory after the WAL page cache warms.

## Payment operations

| Flow | Throughput | Mean | p95 | p99 |
|---|---|---|---|---|
| create + authorize + capture + refund | 149 flows/s | 6.68 ms | 8.24 ms | 12.72 ms |
| | | | | |

Each flow performs four durable idempotency commits plus state-machine
validation, so this is the end-to-end cost a webhook handler pays per payment —
about 6.7 ms locally.

## Chaos simulator and fuzzing

| Metric | Value |
|---|---|
| Scenarios (3 events, duplicates/reorder/tamper on) | 1,420 scenarios/s |
| Scenario latency | p50 0.696 ms · p95 1.03 ms · p99 2.25 ms |
| Complete runs | 500 / 500 |
| Seeded invariant fuzz | 100 seeds in 0.064 s, 0 failures |

Each scenario builds a fresh SQLite in-memory store, signs deliveries, verifies
them, applies idempotent operations, and checks six invariants.

## What these numbers do not prove

- **Single-node SQLite.** Multi-process contention or a networked database will
  be slower; cross-node idempotency is out of scope.
- **Simplified state machine.** Full/partial capture rules in real gateways are
  richer; this lab models a single capture and partial refunds.
- **Windows filesystem.** `fsync` latency differs on Linux/macOS and on network
  volumes; rerun the script on your target.
- **Synthetic harness.** Throughput says nothing about a real gateway's delivery
  patterns; the chaos invariants are the property that matters, and `paygate
  fuzz` exercises them across seeds.
