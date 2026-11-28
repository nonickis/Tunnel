"""Authentication dependencies.

Client identity comes *only* from a verified bearer token.  ``user_id`` in a
request body is ignored everywhere in the codebase.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterator

from fastapi import Depends, HTTPException, Request, status
from sqlite3 import Connection

from . import repositories as repo
from .db import get_db
from .security import constant_time_equal, verify_session

ADMIN_COOKIE = "cfp_admin"


@dataclass
class UserContext:
    id: str
    display_name: str
    vless_uuid: str
    client_email: str
    status: str
    max_nodes: int
    max_ips: int
    ip_ttl_seconds: int
    last_seen_at: str | None
    token_id: str

    @property
    def is_active(self) -> bool:
        return self.status == "active"


def _bearer(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        return None
    token = header[7:].strip()
    return token or None


def require_user(request: Request, conn: Connection = Depends(get_db)) -> UserContext:
    token = _bearer(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    settings = request.app.state.settings
    row = repo.find_token_user(conn, settings.token_pepper, token, "api")
    if not row:
        raise HTTPException(status_code=401, detail="invalid or revoked token")
    if row["status"] != "active":
        raise HTTPException(status_code=403, detail="account is blocked")
    repo.touch_user(conn, row["id"], row.get("last_seen_at"))
    repo.mark_token_used(conn, row["token_id"], None)
    return UserContext(
        id=row["id"],
        display_name=row["display_name"],
        vless_uuid=row["vless_uuid"],
        client_email=row["client_email"],
        status=row["status"],
        max_nodes=int(row["max_nodes"]),
        max_ips=int(row["max_ips"]),
        ip_ttl_seconds=int(row["ip_ttl_seconds"]),
        last_seen_at=row.get("last_seen_at"),
        token_id=row["token_id"],
    )


def require_admin(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    if not settings.admin_enabled:
        raise HTTPException(
            status_code=503,
            detail="admin API is disabled: set CFP_ADMIN_TOKEN on the server",
        )
    header = request.headers.get("x-admin-token", "")
    if header and constant_time_equal(header, settings.admin_token):
        return {"actor": "admin-token"}
    cookie = request.cookies.get(ADMIN_COOKIE, "")
    if cookie and verify_session(settings.session_secret, cookie):
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            # Cookie-auth mutations require a custom header: a cross-site form
            # cannot set it, so SameSite=Strict plus this check blocks CSRF.
            if request.headers.get("x-csrf", "").lower() not in {"1", "true", "yes"}:
                raise HTTPException(status_code=403, detail="missing CSRF header")
        return {"actor": "admin-session"}
    raise HTTPException(status_code=401, detail="admin authentication required")


def subscription_user(request: Request, token: str, conn: Connection) -> dict[str, Any]:
    """Resolve a subscription token without exposing whether it exists."""
    settings = request.app.state.settings
    row = repo.find_token_user(conn, settings.token_pepper, token, "subscription")
    if not row:
        raise HTTPException(status_code=404, detail="subscription not found")
    if row["status"] != "active":
        raise HTTPException(status_code=403, detail="account is blocked")
    return row
