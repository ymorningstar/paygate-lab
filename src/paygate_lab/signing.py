"""Webhook HMAC-SHA256 signing and verification with replay windows.

Header shape: ``t=<unix-seconds>,v1=<64 lowercase hex>``. The MAC covers the
exact bytes ``b"<timestamp>." + raw_body`` — never a parsed or reserialized
payload — so JSON whitespace changes fail verification, as they should.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from dataclasses import dataclass

DEFAULT_TOLERANCE_PAST = 300
DEFAULT_TOLERANCE_FUTURE = 60

_HEADER = re.compile(r"^t=(\d{1,12}),v1=([0-9a-f]{64})$")
_MAX_SECRET_BYTES = 4096


@dataclass(frozen=True)
class VerifyResult:
    valid: bool
    reason: str | None = None
    timestamp: int | None = None
    secret_index: int | None = None
    age_seconds: int | None = None

    def as_dict(self) -> dict:
        return {
            "valid": self.valid,
            "reason": self.reason,
            "timestamp": self.timestamp,
            "secret_index": self.secret_index,
            "age_seconds": self.age_seconds,
        }


def _secret_bytes(secret: str | bytes) -> bytes:
    if isinstance(secret, str):
        raw = secret.encode("utf-8")
    elif isinstance(secret, bytes):
        raw = secret
    else:
        raise TypeError("secret must be str or bytes")
    if not raw:
        raise ValueError("empty_secret")
    if len(raw) > _MAX_SECRET_BYTES:
        raise ValueError("secret too long")
    return raw


def normalize_secrets(secrets: str | bytes | list | tuple) -> list[bytes]:
    if isinstance(secrets, (str, bytes)):
        return [_secret_bytes(secrets)]
    if not isinstance(secrets, (list, tuple)):
        raise TypeError("secrets must be a secret or a sequence of secrets")
    return [_secret_bytes(secret) for secret in secrets]


def compute_signature(secret: str | bytes, timestamp: int, body: bytes) -> str:
    """Return the lowercase hex HMAC-SHA256 of ``b"<timestamp>." + body``."""
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        raise TypeError("timestamp must be an integer")
    if timestamp < 0:
        raise ValueError("timestamp must be non-negative")
    if not isinstance(body, (bytes, bytearray)):
        raise TypeError("body must be bytes")
    key = _secret_bytes(secret)
    mac = hmac.new(key, f"{timestamp}.".encode("ascii") + bytes(body), hashlib.sha256)
    return mac.hexdigest()


def sign(secret: str | bytes, body: bytes, *, timestamp: int | None = None, now: float | None = None) -> str:
    """Build the full signature header value."""
    if timestamp is None:
        timestamp = int(time.time() if now is None else now)
    return f"t={timestamp},v1={compute_signature(secret, timestamp, body)}"


def parse_header(header: str | None) -> tuple[int, str] | None:
    if not header:
        return None
    match = _HEADER.match(header.strip())
    if not match:
        return None
    return int(match.group(1)), match.group(2)


class SecretRing:
    """Active + retiring secrets, so rotation never rejects in-flight webhooks."""

    def __init__(self, active: str | bytes, previous: list | None = None, *, max_previous: int = 2) -> None:
        if max_previous < 0:
            raise ValueError("max_previous must be non-negative")
        self._active = _secret_bytes(active)
        self._previous = [_secret_bytes(secret) for secret in (previous or [])][:max_previous]
        self.max_previous = max_previous

    @property
    def active(self) -> bytes:
        return self._active

    @property
    def previous(self) -> list[bytes]:
        return list(self._previous)

    @property
    def secrets(self) -> list[bytes]:
        return [self._active, *self._previous]

    def sign(self, body: bytes, *, timestamp: int | None = None, now: float | None = None) -> str:
        return sign(self._active, body, timestamp=timestamp, now=now)

    def verify(
        self,
        header: str | None,
        body: bytes,
        *,
        now: float | None = None,
        tolerance_past: int = DEFAULT_TOLERANCE_PAST,
        tolerance_future: int = DEFAULT_TOLERANCE_FUTURE,
    ) -> VerifyResult:
        return verify(
            self.secrets,
            header,
            body,
            now=now,
            tolerance_past=tolerance_past,
            tolerance_future=tolerance_future,
        )

    def rotate(self, new_secret: str | bytes) -> list[bytes]:
        """Promote a new active secret; the old one keeps verifying temporarily."""
        candidate = _secret_bytes(new_secret)
        if candidate == self._active:
            return self.secrets
        self._previous = [self._active, *self._previous][: self.max_previous]
        self._active = candidate
        return self.secrets


def verify(
    secrets: str | bytes | list | tuple,
    header: str | None,
    body: bytes,
    *,
    now: float | None = None,
    tolerance_past: int = DEFAULT_TOLERANCE_PAST,
    tolerance_future: int = DEFAULT_TOLERANCE_FUTURE,
) -> VerifyResult:
    """Verify a webhook header; never raises for malformed attacker input."""
    if tolerance_past < 0 or tolerance_future < 0:
        raise ValueError("tolerances must be non-negative")
    try:
        keys = normalize_secrets(secrets)
    except ValueError as exc:
        return VerifyResult(False, reason=str(exc))
    if not keys:
        return VerifyResult(False, reason="empty_secret")
    if not header:
        return VerifyResult(False, reason="missing_header")
    parsed = parse_header(header)
    if parsed is None:
        return VerifyResult(False, reason="malformed_header")

    timestamp, signature = parsed
    current = time.time() if now is None else now
    age = int(current) - timestamp
    if age > tolerance_past:
        return VerifyResult(False, "timestamp_expired", timestamp, age_seconds=age)
    if -age > tolerance_future:
        return VerifyResult(False, "timestamp_in_future", timestamp, age_seconds=age)

    for index, key in enumerate(keys):
        expected = compute_signature(key, timestamp, body)
        if hmac.compare_digest(expected, signature):
            return VerifyResult(True, None, timestamp, secret_index=index, age_seconds=age)
    return VerifyResult(False, "bad_signature", timestamp, age_seconds=age)
