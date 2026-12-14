"""SQLite-backed idempotency-key store with replay, conflict, and TTL semantics."""

from __future__ import annotations

import hashlib
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_RESPONSE_BYTES = 1_000_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS keys (
    key         TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    state       TEXT NOT NULL CHECK (state IN ('in_progress', 'completed', 'aborted')),
    status_code INTEGER,
    response    TEXT,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
"""


def fingerprint_body(body: bytes) -> str:
    if not isinstance(body, (bytes, bytearray)):
        raise TypeError("body must be bytes")
    return hashlib.sha256(bytes(body)).hexdigest()


@dataclass(frozen=True)
class BeginResult:
    outcome: str  # new | replay | conflict | in_progress
    status_code: int | None = None
    response: str | None = None


@dataclass(frozen=True)
class Record:
    key: str
    fingerprint: str
    state: str
    status_code: int | None
    response: str | None
    created_at: int
    updated_at: int


def _validate_key(key: str) -> str:
    if not isinstance(key, str):
        raise TypeError("idempotency key must be a string")
    if not 1 <= len(key) <= 200:
        raise ValueError("idempotency key must be 1-200 characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in key):
        raise ValueError("idempotency key must not contain control characters")
    return key


def _validate_fingerprint(fingerprint: str) -> str:
    if not isinstance(fingerprint, str) or not FINGERPRINT_RE.match(fingerprint):
        raise ValueError("fingerprint must be 64 lowercase hex characters")
    return fingerprint


class IdempotencyStore:
    """Thread-safe, process-safe (via SQLite) idempotency ledger."""

    def __init__(
        self,
        path: str | Path = ":memory:",
        *,
        ttl_seconds: int = 86_400,
        clock=time.time,
    ) -> None:
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds must be non-negative")
        self.path = str(path)
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, timeout=5.0, check_same_thread=False, isolation_level=None)
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(SCHEMA)

    # -- internals ---------------------------------------------------------
    def _now(self) -> int:
        return int(self._clock())

    def _rollback_quietly(self) -> None:
        if self._conn.in_transaction:
            try:
                self._conn.execute("ROLLBACK")
            except sqlite3.OperationalError:
                pass

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> IdempotencyStore:  # noqa: PYI034 - Self needs typing_extensions on 3.10
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    # -- public API --------------------------------------------------------
    def begin(self, key: str, fingerprint: str) -> BeginResult:
        key = _validate_key(key)
        fingerprint = _validate_fingerprint(fingerprint)
        with self._lock:
            conn = self._conn
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT fingerprint, state, status_code, response, updated_at FROM keys WHERE key = ?",
                    (key,),
                ).fetchone()
                now = self._now()
                if row is None:
                    conn.execute(
                        "INSERT INTO keys (key, fingerprint, state, status_code, response, created_at, updated_at)"
                        " VALUES (?, ?, 'in_progress', NULL, NULL, ?, ?)",
                        (key, fingerprint, now, now),
                    )
                    conn.execute("COMMIT")
                    return BeginResult("new")

                stored_fingerprint, state, status_code, response, updated_at = row
                if stored_fingerprint != fingerprint:
                    conn.execute("ROLLBACK")
                    return BeginResult("conflict")

                if state == "completed":
                    conn.execute("COMMIT")
                    return BeginResult("replay", status_code, response)

                if state == "aborted" or now - int(updated_at) > self.ttl_seconds:
                    conn.execute(
                        "UPDATE keys SET state = 'in_progress', updated_at = ? WHERE key = ?",
                        (now, key),
                    )
                    conn.execute("COMMIT")
                    return BeginResult("new")

                conn.execute("COMMIT")
                return BeginResult("in_progress")
            except Exception:
                self._rollback_quietly()
                raise

    def complete(self, key: str, status_code: int, response: str) -> None:
        key = _validate_key(key)
        if not isinstance(status_code, int) or not 100 <= status_code <= 599:
            raise ValueError("status_code must be an HTTP status in [100, 599]")
        if not isinstance(response, str):
            raise TypeError("response must be a string")
        if len(response.encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise ValueError("response exceeds the 1 MB idempotency limit")
        with self._lock:
            conn = self._conn
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    "UPDATE keys SET state = 'completed', status_code = ?, response = ?, updated_at = ?"
                    " WHERE key = ? AND state = 'in_progress'",
                    (status_code, response, self._now(), key),
                )
                if cursor.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise LookupError(f"no in-progress record for key {key!r}")
                conn.execute("COMMIT")
            except Exception:
                self._rollback_quietly()
                raise

    def abort(self, key: str) -> None:
        key = _validate_key(key)
        with self._lock:
            conn = self._conn
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    "UPDATE keys SET state = 'aborted', updated_at = ?"
                    " WHERE key = ? AND state = 'in_progress'",
                    (self._now(), key),
                )
                if cursor.rowcount != 1:
                    conn.execute("ROLLBACK")
                    raise LookupError(f"no in-progress record for key {key!r}")
                conn.execute("COMMIT")
            except Exception:
                self._rollback_quietly()
                raise

    def get(self, key: str) -> Record | None:
        key = _validate_key(key)
        with self._lock:
            row = self._conn.execute(
                "SELECT key, fingerprint, state, status_code, response, created_at, updated_at"
                " FROM keys WHERE key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return None
        return Record(*row)

    def count(self, state: str | None = None) -> int:
        with self._lock:
            if state is None:
                row = self._conn.execute("SELECT COUNT(*) FROM keys").fetchone()
            else:
                row = self._conn.execute("SELECT COUNT(*) FROM keys WHERE state = ?", (state,)).fetchone()
        return int(row[0])
