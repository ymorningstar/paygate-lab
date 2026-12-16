# paygate-lab

**At-least-once delivery is a threat model. This lab makes the duplicates, replays, reorderings, and forged bodies happen on purpose — then proves the money invariants still hold.**

[![CI](https://github.com/ymorningstar/paygate-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/ymorningstar/paygate-lab/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)
![HMAC-SHA256](https://img.shields.io/badge/HMAC--SHA256-replay%20window-2ea44f.svg)
![Core: stdlib only](https://img.shields.io/badge/core-stdlib%20only-brightgreen.svg)

![Live Demo](docs/demo.gif)

*Recorded from a real run: Four real chaos scenarios with invariant results.*

**Windows download:** the one-file `paygate.exe` on [Releases](https://github.com/ymorningstar/paygate-lab/releases/latest) needs no Python install and runs `simulate`, `fuzz`, `demo`, and the FastAPI `serve` edge.

Two things break payment webhooks in production, and neither is exotic:

1. **The same event is delivered twice** (gateway retry, network retry, a queue
   that at-least-onces), and the handler double-captures or double-credits.
2. **A valid signed body is replayed later**, or a forged body arrives, and the
   handler trusts it because it only checks a header name.

This repository is a runnable, dependency-light lab for both: an exact
HMAC-SHA256 scheme with an injectable clock and secret rotation, a SQLite
idempotency ledger with replay/conflict/TTL semantics, a strict integer-money
payment state machine, a deterministic chaos simulator, and a fuzzer that checks
six invariants across seeds. Core is standard library only; FastAPI is an
optional extra for the HTTP edge.

## Sixty seconds of bad weather

```text
$ paygate demo
scenario   passed  complete  delivered  rejected  replayed  final
clean      True    True      3          0         0         partially_refunded
chaotic    True    True      6          0         3         partially_refunded
lossy      True    False     2          0         0         created
tampered   True    False     6          3         0         created
```

Every row ran the same consumer against a differently hostile delivery pattern.
`clean` delivers each event once, in order. `chaotic` duplicates and reorders.
`lossy` drops half the deliveries. `tampered` corrupts signatures. The first two
finish with the expected state; the last two are honestly incomplete — and all
four keep the invariants `captured ≤ authorized` and `refunded ≤ captured`.

A single scenario, verbosely:

```text
$ paygate simulate --scenario chaotic
scenario chaotic (seed 7)
passed: True   complete: True
deliveries 6 · verified 6 · rejected 0 · duplicate deliveries 3 · replayed 3
payment pay_lab_001: partially_refunded authorized 12500 captured 12500 refunded 3000 USD
applied sequences [1, 2, 3]
invariants:
  [PASS] no_over_authorization: authorized 12500 ≤ amount 12500
  [PASS] no_over_capture: captured 12500 ≤ authorized 12500
  [PASS] no_over_refund: refunded 3000 ≤ captured 12500
  [PASS] no_duplicate_effects: 3 unique sequences applied
  [PASS] no_processing_errors: 0 errors
  [PASS] complete_final_state: all events applied
```

## The signature contract

Header: `X-Paygate-Signature: t=1700000000,v1=<64 lowercase hex>`

- MAC input is the exact bytes `b"<timestamp>." + raw_body` — not a parsed
  object, not a reserialized JSON. Whitespace changes fail verification.
- `HMAC-SHA256`, compared with `hmac.compare_digest`.
- Defaults: 300 s past tolerance, 60 s future tolerance, both clock-injectable.
- Multiple secrets verify in order; the result reports `secret_index` so rotation
  can be completed safely.
- Failure reasons are machine-readable: `missing_header`, `malformed_header`,
  `bad_signature`, `timestamp_expired`, `timestamp_in_future`, `empty_secret`.

```text
$ paygate sign --secret lab_webhook_secret_2026 \
    --body '{"event_id":"evt_capture_001","kind":"capture","payment_id":"pay_lab_001","amount_minor":12500}' \
    --timestamp 1700000000
t=1700000000,v1=115a08570f080d08add482aa55c2b9a5c4ba08a643a4eb9368cdaf156c31a3ec

$ paygate verify --secret lab_webhook_secret_2026 \
    --header "t=1700000000,v1=115a08570f080d08add482aa55c2b9a5c4ba08a643a4eb9368cdaf156c31a3ec" \
    --body '{"event_id":"evt_capture_001","kind":"capture","payment_id":"pay_lab_001","amount_minor":12500}' \
    --now 1700000012
{
  "valid": true,
  "reason": null,
  "timestamp": 1700000000,
  "secret_index": 0,
  "age_seconds": 12
}
```

## Idempotency, without hand-waving

`IdempotencyStore` is SQLite (WAL) with `BEGIN IMMEDIATE` transactions, so a
thread race or a second process gets exactly one winner.

| `begin(key, fingerprint)` finds | Outcome | What the handler does |
|---|---|---|
| nothing | `new` | do the work, then `complete(key, status, body)` |
| completed, same fingerprint | `replay` | return the stored status/body; no side effect |
| any state, different fingerprint | `conflict` | 409 — the key was reused for another request |
| in-progress, fresh | `in_progress` | 409 — original still running |
| in-progress older than TTL, or aborted | `new` | reclaim and retry |
| aborted after a clean failure | `new` | same request may be retried |

Fingerprints are SHA-256 of the raw request body. Responses are capped at 1 MB.
`paygate` derives HTTP idempotency from the **signed `event_id`**, not a client
header: replaying a valid signed body under a different header still lands on the
stored result, so header rotation cannot buy an attacker a second capture.

## Money rules

Amounts are **integers in minor units**. Floats and booleans are rejected.

| From | Operation | To |
|---|---|---|
| `created` | `authorize(amount ≤ payment)` | `authorized` |
| `authorized` | `capture(amount == authorized)` | `captured` |
| `created`, `authorized` | `void` | `voided` |
| `captured`, `partially_refunded` | `refund(amount ≤ captured − refunded)` | `partially_refunded` / `refunded` |

Every mutation requires an idempotency key. Invalid transitions raise
`PaymentError` with a stable `code` (`invalid_transition`,
`refund_exceeds_capture`, `idempotency_conflict`, …) and abort the key so the
same request can be retried after the underlying cause is fixed.

## How a run flows

```mermaid
flowchart LR
    G["Gateway events<br/>authorize · capture · refund"] --> S["Sign<br/>t=…,v1=HMAC"]
    S --> C["Chaos scheduler<br/>duplicate · drop · reorder · tamper"]
    C --> V{"Verify<br/>raw bytes · clock · rotation"}
    V -- rejected --> X["Count + discard"]
    V -- valid --> B["Buffer out-of-order<br/>by sequence"]
    B --> D{"event_id already applied?"}
    D -- yes --> R["Replay stored result"]
    D -- no --> P["Payment state machine<br/>IdempotencyStore"]
    P --> I["Invariants<br/>authorized ≥ captured ≥ refunded"]
```

## Install

Core needs only Python 3.10+. The server extra adds FastAPI and uvicorn.

**Windows (PowerShell)**

```powershell
git clone https://github.com/ymorningstar/paygate-lab.git
cd paygate-lab
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[server]"
```

**macOS / Linux**

```bash
git clone https://github.com/ymorningstar/paygate-lab.git
cd paygate-lab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[server]"
```

Tests and benchmarks: `pip install -e ".[dev,server]"`, then `python -m pytest -q`.

## CLI

| Command | Purpose |
|---|---|
| `paygate sign --secret S --body B [--timestamp T]` | print the header |
| `paygate verify --secret S --header H --body B [--now T]` | exit 0 valid / 1 invalid |
| `paygate simulate --scenario clean\|chaotic\|lossy\|tampered [--seed N] [--json]` | one hostile run |
| `paygate fuzz [--iterations N] [--start S] [--json]` | seeded invariant fuzzing |
| `paygate demo [--json]` | all four scenarios as a matrix |
| `paygate serve [--host H] [--port P] [--store PATH] [--secret S]` | local receiver (default 127.0.0.1:8091; secret from flag, `PAYGATE_SECRET`, or a generated per-user file) |

`simulate` and `fuzz` exit non-zero if any invariant fails; `fuzz` is suitable as
a CI gate. `--duplicate-rate`, `--drop-rate`, and `--seed` override the chosen
scenario.

## HTTP edge

There is no built-in signing secret. Pick one and share it with the server and
the signer through `--secret` or the `PAYGATE_SECRET` environment variable. If
neither is provided, `paygate serve` generates a random 256-bit secret on first
run, persists it to `~/.paygate/webhook.secret` (user-only permissions), and
prints the path:

```powershell
$env:PAYGATE_SECRET = "choose-a-long-random-secret"
paygate serve
# or: paygate serve --secret "choose-a-long-random-secret"
# or: let it generate and persist one, then read %USERPROFILE%\.paygate\webhook.secret
```

```powershell
$created = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8091/api/payments `
  -ContentType 'application/json' `
  -Body '{"payment_id":"pay_lab_001","amount_minor":12500,"currency":"USD"}'

$body = '{"event_id":"evt_auth_001","kind":"authorize","payment_id":"pay_lab_001","amount_minor":12500}'
$header = (paygate sign --secret $env:PAYGATE_SECRET --body $body).Trim()

$result = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8091/webhooks/payments `
  -ContentType 'application/json' `
  -Headers @{ 'X-Paygate-Signature' = $header; 'Idempotency-Key' = 'event:evt_auth_001' } `
  -Body $body

$result.replayed       # False
$result.payment.state  # authorized
```

Repeating that last request returns `replayed: True` and the same payment
version — even with no `Idempotency-Key` header at all.

| Endpoint | Meaning |
|---|---|
| `POST /api/payments` | create a payment (201; 409 duplicate; 422 bad amount/currency) |
| `GET /api/payments/{id}` | snapshot (200; 404 unknown) |
| `POST /webhooks/payments` | signed event → applied or replayed (200); signature failures 401; conflicts/transitions 409; unknown payment 404; invalid payload 400; >1 MB 413 |
| `GET /healthz` | status, version, stored key count |

The webhook payload must contain `event_id`, `kind`, `payment_id`, and
`amount_minor`. `void` takes no amount.

## Recipes

**1. Rotate a webhook secret without rejecting in-flight retries.**

```python
from paygate_lab.signing import SecretRing

ring = SecretRing("new_secret")
ring.rotate("newer_secret")      # old "new_secret" keeps verifying as index 1
ring.verify(header, body)        # reports secret_index; drop old when it hits 2
```

The ring keeps the active secret plus two retiring ones by default. Headers
signed up to the replay window before rotation still verify; anything older does
not.

**2. Turn a replayed request into a regression test.** Sign a body once, send it
twice with different (or absent) headers, and assert the payment version does not
change. That is exactly what `test_webhook_authorize_and_replay` does — including
the header-mismatch rejection.

**3. Gate CI on invariants, not vibes.**

```bash
paygate fuzz --iterations 200 --json
```

Exit code 0 means no seed produced `over_capture`, `over_refund`,
`duplicate_effects`, or `processing_errors`. Drop or tamper rates are allowed to
leave a run incomplete; going over the money bounds never is.

## Measured here

Python 3.14.10 / Windows 11 / single process, from `python scripts/benchmark.py`:

| Operation | Throughput | Mean | p99 |
|---|---|---|---|
| sign | 148,254 ops/s | 0.0067 ms | 0.0076 ms |
| verify | 90,418 ops/s | 0.0111 ms | 0.0134 ms |
| idempotency write cycle (durable) | 454 ops/s | 2.20 ms | 5.18 ms |
| completed-key replay read | 105,726 ops/s | 0.0095 ms | 0.0189 ms |
| create→authorize→capture→refund | 149 flows/s | 6.68 ms | 12.72 ms |
| chaos scenarios | 1,420/s | 0.696 ms p50 | 2.25 ms |
| fuzz, 100 seeds | 0.064 s | — | 0 failures |

Full detail and the honest caveats: [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

## Scope and sharp edges

- **SQLite is single-node.** Thread- and process-safe on one machine; a
  multi-node deployment needs a shared store. That is deliberate, not hidden.
- **The state machine is a teaching model**, not a ledger. One full capture and
  partial refunds only; real gateways also do partial captures, multi-currency
  conversion, and dispute flows.
- **No real gateway or network.** Every "delivery" is generated locally with a
  seeded clock; signatures are real, the transport is not.
- **The replay window is wall-clock dependent.** A clock skew larger than the
  configured tolerance rejects legitimate webhooks — tune and monitor it.
- **Fuzz coverage is property-based, not exhaustive.** 200 seeds exercise the
  simulator's decision paths; they cannot prove behavior for an adversarial
  gateway you have not modeled.

## Layout

```text
paygate-lab/
├── src/paygate_lab/
│   ├── signing.py    # HMAC, header parsing, replay window, SecretRing
│   ├── store.py      # SQLite idempotency ledger
│   ├── payments.py   # integer-money state machine
│   ├── chaos.py      # delivery scheduler + consumer + invariants
│   ├── fuzz.py       # seeded scenario fuzzing
│   ├── cli.py        # sign / verify / simulate / fuzz / demo / serve
│   └── api.py        # FastAPI webhook edge
├── tests/            # 68 tests
├── scripts/benchmark.py
├── benchmarks/RESULTS.md
├── SPEC.md
└── pyproject.toml
```

## If something looks wrong

- **`timestamp_expired` on a webhook you just signed** — your host clock or the
  sender's clock is off by more than 300 s. Check NTP before widening tolerance.
- **`idempotency_conflict` for a request you did not change** — the body bytes
  differ (key order, spacing, an extra field). Key the fingerprint on what was
  actually sent.
- **A `lossy` run says `complete: False`** — that is the point. Dropped events
  leave the payment in an applied prefix; the invariants still hold. Replay
  recovery is the gateway's job in this lab.
- **`complete_final_state` fails while others pass** — events were applied but
  the expected totals do not match, usually because the scenario's events were
  changed without updating `amount_minor`. The simulator derives expectations
  from the event list.
- **`413 body_too_large`** — the HTTP edge caps bodies at 1 MB; split the event
  or fix the sender.

## License

MIT © Youssif Abdelfattah. See [LICENSE](LICENSE).
