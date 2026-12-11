"""Tokens, hashing and identifiers.

Tokens are random, prefixed and stored only as an HMAC-SHA256 digest salted
with the deployment pepper, so a database leak does not expose usable
credentials.  ``cfc_`` marks a scan token, ``cfs_`` a subscription token.
"""

from __future__ import annotations

import hmac
import hashlib
import secrets
import uuid
from datetime import datetime, timezone

PREFIXES = {"scan": "cfc_", "subscription": "cfs_", "invite": "cfi_"}


def new_token(kind: str) -> str:
    prefix = PREFIXES.get(kind)
    if prefix is None:
        raise ValueError(f"unknown token kind: {kind}")
    return prefix + secrets.token_urlsafe(32)


def hash_token(pepper: str, token: str) -> str:
    if not pepper:
        raise ValueError("pepper is required")
    return hmac.new(
        pepper.encode("utf-8"), token.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def legacy_token_hash(token: str) -> str:
    """The digest the production server stored: plain SHA-256, no pepper.

    A database copied from /opt/cf-auto-picker holds these, so every lookup
    checks both digests; a match on the legacy one is upgraded to the HMAC form
    so the weak digest disappears after the first request.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def token_hashes(pepper: str, token: str) -> tuple[str, str]:
    """``(current, legacy)`` digests for one presented token."""
    return hash_token(pepper, token), legacy_token_hash(token)


def token_prefix(token: str) -> str:
    """First characters of a token, safe to log and store for support."""
    return token[:8]


def constant_time_equal(left: str, right: str) -> bool:
    if not left or not right:
        return False
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def new_uuid() -> str:
    return str(uuid.uuid4())


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def iso_after_hours(hours: float) -> str:
    from datetime import timedelta

    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat(
        timespec="seconds"
    )
