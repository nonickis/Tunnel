"""Token hashing, constant-time verification and rate limiting.

Only a PBKDF2 hash is written to the agent configuration; the plaintext token
is returned once to the installer and stored in the desktop's secure store.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

ITERATIONS = 180_000
SCHEME = "pbkdf2_sha256"


def new_token() -> str:
    return "cfa_" + secrets.token_urlsafe(36)


def hash_token(token: str, *, salt: bytes | None = None) -> dict[str, Any]:
    if not token:
        raise ValueError("token must not be empty")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", token.encode("utf-8"), salt, ITERATIONS
    )
    return {
        "scheme": SCHEME,
        "iterations": ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "hash": base64.b64encode(digest).decode("ascii"),
    }


def verify_token(token: str, record: dict[str, Any] | None) -> bool:
    if not token or not isinstance(record, dict) or record.get("scheme") != SCHEME:
        return False
    try:
        salt = base64.b64decode(record["salt"], validate=True)
        expected = base64.b64decode(record["hash"], validate=True)
        iterations = int(record["iterations"])
        if iterations < 100_000 or iterations > 2_000_000:
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", token.encode("utf-8"), salt, iterations
        )
    except (KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(actual, expected)


@dataclass
class _Bucket:
    timestamps: list[float] = field(default_factory=list)


class RateLimiter:
    """Small in-process sliding-window limiter keyed by client identity."""

    def __init__(self, limit: int = 120, window: float = 60.0) -> None:
        self.limit = max(1, int(limit))
        self.window = max(1.0, float(window))
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.setdefault(key, _Bucket())
            cutoff = now - self.window
            bucket.timestamps = [item for item in bucket.timestamps if item > cutoff]
            if len(bucket.timestamps) >= self.limit:
                return False
            bucket.timestamps.append(now)
            if len(self._buckets) > 4096:
                self._buckets = {
                    item: value
                    for item, value in self._buckets.items()
                    if value.timestamps and value.timestamps[-1] > cutoff
                }
            return True


class AuthManager:
    def __init__(self, config: Any, limiter: RateLimiter | None = None) -> None:
        self.config = config
        self.limiter = limiter or RateLimiter(
            config.rate_limit, config.rate_window
        )

    def authenticate(self, headers: Any, client_ip: str) -> tuple[bool, str]:
        key = client_ip or "unknown"
        if not self.limiter.allow(key):
            return False, "rate_limited"
        header = headers.get("Authorization", "")
        if not header.lower().startswith("bearer "):
            return False, "missing bearer token"
        token = header[7:].strip()
        if not verify_token(token, getattr(self.config, "token", None)):
            return False, "invalid or revoked token"
        return True, ""

    def rotate(self) -> str:
        token = new_token()
        self.config.set_token(token)
        self.limiter = RateLimiter(self.config.rate_limit, self.config.rate_window)
        return token

    def revoke(self) -> None:
        self.config.clear_token()


__all__ = [
    "AuthManager",
    "ITERATIONS",
    "RateLimiter",
    "hash_token",
    "new_token",
    "verify_token",
]
