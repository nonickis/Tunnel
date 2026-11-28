"""Token, invite and session primitives.

Plaintext credentials exist only in the response that creates them.  The
database stores SHA-256 of ``pepper + token``; a database dump alone cannot be
replayed against the API.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import uuid
from datetime import datetime, timezone

API_TOKEN_PREFIX = "cfc_"
SUB_TOKEN_PREFIX = "cfs_"
INVITE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex}"


def generate_token(kind: str) -> str:
    prefix = API_TOKEN_PREFIX if kind == "api" else SUB_TOKEN_PREFIX
    return prefix + secrets.token_urlsafe(32)


def token_prefix(token: str) -> str:
    """Short non-secret prefix for display (never enough to guess the token)."""
    return token[:8]


def hash_token(pepper: str, token: str) -> str:
    return hashlib.sha256(f"{pepper}:{token}".encode("utf-8")).hexdigest()


def generate_invite_code() -> str:
    groups = [
        "".join(secrets.choice(INVITE_ALPHABET) for _ in range(4)) for _ in range(3)
    ]
    return "CFP-" + "-".join(groups)


def normalise_invite(code: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (code or "").upper())


def hash_invite(pepper: str, code: str) -> str:
    return hashlib.sha256(f"invite:{pepper}:{normalise_invite(code)}".encode()).hexdigest()


def invite_prefix(code: str) -> str:
    return normalise_invite(code)[:6]


def hash_ip(pepper: str, ip: str) -> str:
    return hashlib.sha256(f"ip:{pepper}:{ip}".encode()).hexdigest()[:32]


def constant_time_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def new_uuid() -> str:
    return str(uuid.uuid4())


def sign_session(secret: str, ttl_seconds: int) -> str:
    payload = {"exp": int(time.time()) + int(ttl_seconds), "nonce": secrets.token_hex(8)}
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode())
    signature = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return f"{raw.decode()}.{signature}"


def verify_session(secret: str, value: str) -> bool:
    try:
        raw, signature = value.split(".", 1)
        expected = hmac.new(secret.encode(), raw.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            return False
        payload = json.loads(base64.urlsafe_b64decode(raw.encode()))
        return int(payload.get("exp", 0)) >= int(time.time())
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return False
