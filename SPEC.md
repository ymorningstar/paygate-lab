# SPEC — paygate-lab

**A deterministic lab for the two features every payment webhook needs and most
implementations get wrong: HMAC verification with replay windows, and
idempotency that survives duplicate, reordered, and retried deliveries.**

## The failure mode

Gateways deliver webhooks *at least once*. The same `payment.succeeded` event
arrives twice, a `refund.created` arrives before the capture it belongs to, a
retry lands 90 seconds after the first attempt, and an attacker replays a
captured request hours later. Naive handlers double-credit wallets, double-ship
orders, or accept forged events. This lab implements the defense as executable,
testable components and then deliberately breaks delivery to prove the invariants
hold.

## Signature scheme

Headers follow the widely used `t=<unix>,v1=<hex>` shape:

```
X-Paygate-Signature: t=1765843200,v1=5f0c…e91a
```

- Payload to MAC: `"{timestamp}.".encode() + raw_body` with HMAC-SHA256.
- `v1` is lowercase hex. Comparison uses `hmac.compare_digest`.
- Verification enforces a configurable tolerance window on both directions
  (default 300 s past, 60 s future) using an injectable clock.
- Secret rotation is supported: several secrets are accepted, and the verifier
  reports which secret index matched so callers can detect when rotation can be
  completed.
- The raw body bytes matter; any reserialization invalidates the MAC. The verifier
  takes bytes, never a parsed object.

Failure reasons are explicit: `missing_header`, `malformed_header`,
`bad_signature`, `timestamp_in_future`, `timestamp_expired`, `empty_secret`.

## Idempotency store

SQLite (WAL mode) with a small schema:

```
keys(key TEXT PRIMARY KEY,
     fingerprint TEXT NOT NULL,
     state TEXT NOT NULL,          -- in_progress | completed | aborted
     status_code INTEGER,
     response TEXT,
     created_at INTEGER, updated_at INTEGER)
```

Semantics:

- `begin(key, fingerprint)`:
  - new key → `new`, row inserted `in_progress`;
  - same key + same fingerprint + completed → `replay` with stored status/body;
  - same key + different fingerprint → `conflict` (the classic 409);
  - same key still `in_progress` and fresh → `in_progress`;
  - stale `in_progress` older than the TTL → reclaim (returns `new`, refreshes row).
- `complete(key, status, body)` and `abort(key)` finalize a row.
- Fingerprints are SHA-256 of the exact request body; they are not secrets.
- Operations are safe across threads and processes (SQLite transactions,
  `BEGIN IMMEDIATE`).

## Payment state machine

Amounts are integer minor units (never floats). States:

```
created → authorized → captured → partially_refunded → refunded
   │           │           │
   └─ voided ←─┘           └─ voided is not reachable after capture
```

Operations `authorize`, `capture`, `void`, `refund` enforce:

- positive integer amounts, ISO-4217-style 3-letter uppercase currency;
- capture ≤ authorized; cumulative refunds ≤ captured;
- invalid transitions raise `PaymentError` with a machine-readable code;
- every operation is idempotent through the store: the same `Idempotency-Key`
  with the same body replays the stored result; a different body is a conflict.

## Chaos lab

A seeded, reproducible delivery simulator:

- takes a sequence of signed gateway events (`payment.authorized`,
  `payment.captured`, `payment.refunded`) for a payment;
- creates deliveries with configurable duplicate rate, drop rate, reorder
  probability, retry backoff, and delivery-clock skew;
- the consumer verifies signatures against the delivery clock, deduplicates by
  event id, ignores stale sequence numbers, and applies operations through the
  idempotent payment service;
- invariants are checked after the run: captured amount equals the expected
  capture, refunded ≤ captured, no duplicate side effects, every applied event
  unique, and final state matches the expected deterministic state.

The report contains counts (delivered, dropped, duplicates, verified, rejected,
applied, ignored, deduped) and a pass/fail invariant list.

## Interfaces

- CLI `paygate sign / verify / simulate / demo`.
- FastAPI receiver `POST /webhooks/payments`: the signed JSON body must carry an
  `event_id`; the server derives the idempotency key from that signed value (a
  client `Idempotency-Key` header is accepted only if it matches, and never
  grants authority). Bodies are capped at 1 MB. Plus `GET /healthz`,
  `POST /api/payments`, and `GET /api/payments/{id}` for the demo flow.
- Pure-Python core with no third-party runtime dependency; FastAPI/uvicorn are an
  optional `server` extra.

## Non-goals

- No real gateway integration, no card data, no network calls.
- Not a production ledger: the state machine is intentionally compact and exists
  to demonstrate idempotent semantics under chaos.
- No distributed store: SQLite covers single-node concurrency; multi-node
  idempotency needs a shared database and is explicitly out of scope.
