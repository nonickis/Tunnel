"""Administrative JSON API and session handling.

Every mutation writes an audit_log row.  Secrets are shown once, on creation.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlite3 import Connection

from . import repositories as repo
from .api_models import AdminLoginIn, InviteIn, RotateIn, UserPatchIn
from .auth import ADMIN_COOKIE, require_admin
from .db import get_db
from .ratelimit import enforce
from .security import (
    constant_time_equal,
    generate_invite_code,
    generate_token,
    sign_session,
    utcnow,
)

router = APIRouter(prefix="/admin/api")


def _iso_in(hours: int) -> str:
    return (
        datetime.now(timezone.utc) + timedelta(hours=hours)
    ).isoformat(timespec="seconds")


@router.post("/login")
def login(
    payload: AdminLoginIn,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    settings = request.app.state.settings
    if not settings.admin_enabled:
        raise HTTPException(status_code=503, detail="admin API is disabled")
    enforce(request, "admin_login", settings.admin_login_limit, settings.admin_login_window)
    if not constant_time_equal(payload.token, settings.admin_token):
        raise HTTPException(status_code=401, detail="invalid admin token")
    session = sign_session(settings.session_secret, settings.admin_session_ttl)
    response.set_cookie(
        ADMIN_COOKIE,
        session,
        max_age=settings.admin_session_ttl,
        httponly=True,
        samesite="strict",
        # Browsers reach the panel over HTTPS through the tunnel.  Local/test
        # runs over plain http must still be able to send the cookie back.
        secure=(settings.environment == "production" and settings.public_base_url.startswith("https")),
        path="/admin",
    )
    with request.app.state.db.tx() as tx:
        repo.write_audit(tx, actor="admin", action="admin.login")
    return {"status": "ok", "csrf_required": True}


@router.post("/logout")
def logout(response: Response, request: Request) -> dict[str, str]:
    response.delete_cookie(ADMIN_COOKIE, path="/admin")
    return {"status": "ok"}


@router.get("/overview")
def overview(
    request: Request,
    conn: Connection = Depends(get_db),
    _: dict = Depends(require_admin),
) -> dict[str, Any]:
    settings = request.app.state.settings
    data = repo.overview(conn)
    data["api_version"] = settings.api_version
    data["node_ttl_hours"] = settings.node_ttl_hours
    data["warnings"] = list(settings.warnings)
    data["xui"] = _xui_status(request)
    data["recent_scans"] = conn.execute(
        "SELECT COUNT(*) FROM scan_history WHERE started_at > ?", (_iso_in(-24),)
    ).fetchone()[0]
    return data


@router.get("/users")
def users(
    request: Request,
    search: str = "",
    status: str = "",
    limit: int = 50,
    offset: int = 0,
    conn: Connection = Depends(get_db),
    _: dict = Depends(require_admin),
) -> dict[str, Any]:
    items = repo.list_users(conn, search=search, status=status, limit=limit, offset=offset)
    return {"users": items, "count": len(items)}


@router.get("/users/{user_id}")
def user_detail(
    user_id: str,
    request: Request,
    conn: Connection = Depends(get_db),
    _: dict = Depends(require_admin),
) -> dict[str, Any]:
    user = repo.get_user(conn, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user not found")
    repo.expire_nodes(conn, user_id)
    nodes = repo.list_nodes(conn, user_id, include_expired=True, limit=500)
    xui = conn.execute("SELECT * FROM xui_clients WHERE user_id = ?", (user_id,)).fetchone()
    scans = conn.execute(
        "SELECT COUNT(*) AS total, MAX(finished_at) AS last FROM scan_history WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    return {
        "user": user,
        "tokens": repo.active_token_info(conn, user_id),
        "nodes": nodes,
        "node_counts": {
            name: sum(1 for n in nodes if n["transport"] == name and n["status"] == "active")
            for name in ("xhttp", "ws")
        },
        "xui": dict(xui) if xui else None,
        "scans": {"total": scans["total"], "last": scans["last"]},
        "subscription_settings": repo.get_subscription_settings(conn, user_id),
    }


@router.patch("/users/{user_id}")
def patch_user(
    user_id: str,
    payload: UserPatchIn,
    request: Request,
    conn: Connection = Depends(get_db),
    admin: dict = Depends(require_admin),
) -> dict[str, Any]:
    db = request.app.state.db
    with db.tx() as tx:
        if not repo.get_user(tx, user_id):
            raise HTTPException(status_code=404, detail="user not found")
        if payload.status is not None:
            repo.set_user_status(tx, user_id, payload.status)
        repo.update_user_limits(
            tx,
            user_id,
            max_nodes=payload.max_nodes,
            max_ips=payload.max_ips,
            ip_ttl_seconds=payload.ip_ttl_seconds,
            notes=payload.notes,
        )
        repo.write_audit(
            tx,
            actor=admin["actor"],
            action="user.update",
            target=user_id,
            details=payload.model_dump(exclude_none=True),
        )
    return {"status": "updated"}


@router.post("/users/{user_id}/rotate")
def rotate_tokens(
    user_id: str,
    payload: RotateIn,
    request: Request,
    conn: Connection = Depends(get_db),
    admin: dict = Depends(require_admin),
) -> dict[str, Any]:
    settings = request.app.state.settings
    db = request.app.state.db
    kinds = ["api", "subscription"] if payload.kind == "both" else [payload.kind]
    issued: dict[str, str] = {}
    with db.tx() as tx:
        user = repo.get_user(tx, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="user not found")
        for kind in kinds:
            repo.revoke_tokens(tx, user_id, kind)
            token = generate_token(kind)
            repo.create_token(
                tx, user_id=user_id, kind=kind, token=token, pepper=settings.token_pepper
            )
            issued[kind] = token
        repo.write_audit(
            tx, actor=admin["actor"], action="user.rotate", target=user_id,
            details={"kinds": kinds},
        )
    result: dict[str, Any] = {"status": "rotated", "kinds": kinds}
    if "api" in issued:
        result["api_token"] = issued["api"]
    if "subscription" in issued:
        result["subscription_token"] = issued["subscription"]
        result["subscription_url"] = (
            f"{settings.public_base_url.rstrip('/')}/sub/{issued['subscription']}"
        )
    return result


@router.get("/invites")
def invites(
    conn: Connection = Depends(get_db),
    _: dict = Depends(require_admin),
) -> dict[str, Any]:
    items = repo.list_invites(conn)
    now = utcnow()
    for item in items:
        if item["revoked_at"]:
            item["state"] = "revoked"
        elif item["expires_at"] and item["expires_at"] <= now:
            item["state"] = "expired"
        elif item["used_count"] >= item["max_uses"]:
            item["state"] = "exhausted"
        else:
            item["state"] = "active"
        item.pop("code_hash", None)
    return {"invites": items}


@router.post("/invites")
def create_invite(
    payload: InviteIn,
    request: Request,
    conn: Connection = Depends(get_db),
    admin: dict = Depends(require_admin),
) -> dict[str, Any]:
    settings = request.app.state.settings
    code = generate_invite_code()
    db = request.app.state.db
    with db.tx() as tx:
        invite = repo.create_invite(
            tx,
            code=code,
            pepper=settings.token_pepper,
            max_uses=payload.max_uses,
            expires_at=_iso_in(payload.ttl_hours),
            note=payload.note,
            created_by=admin["actor"],
        )
        repo.write_audit(
            tx, actor=admin["actor"], action="invite.create", target=invite["id"],
            details={"max_uses": payload.max_uses, "ttl_hours": payload.ttl_hours},
        )
    return {
        "id": invite["id"],
        "code": code,
        "expires_at": invite["expires_at"],
        "max_uses": invite["max_uses"],
        "note": invite["note"],
        "warning": "the code is shown once and is not stored in plaintext",
    }


@router.post("/invites/{invite_id}/revoke")
def revoke_invite(
    invite_id: str,
    request: Request,
    admin: dict = Depends(require_admin),
) -> dict[str, Any]:
    with request.app.state.db.tx() as tx:
        if not repo.revoke_invite(tx, invite_id):
            raise HTTPException(status_code=404, detail="invite not found or already revoked")
        repo.write_audit(tx, actor=admin["actor"], action="invite.revoke", target=invite_id)
    return {"status": "revoked"}


@router.get("/nodes")
def nodes(
    transport: str = "",
    status: str = "",
    user_id: str = "",
    limit: int = 100,
    conn: Connection = Depends(get_db),
    _: dict = Depends(require_admin),
) -> dict[str, Any]:
    return {
        "nodes": repo.list_all_nodes(
            conn, transport=transport, status=status, user_id=user_id, limit=limit
        )
    }


@router.get("/scans")
def scans(
    user_id: str = "",
    limit: int = 100,
    conn: Connection = Depends(get_db),
    _: dict = Depends(require_admin),
) -> dict[str, Any]:
    """Read-only scan history for a local agent / dashboard.

    Payload hashes and response bodies are deliberately not exposed; they can
    contain client-specific data and are not needed for operational status.
    """
    capped = max(1, min(int(limit), 500))
    if user_id:
        rows = conn.execute(
            "SELECT id, user_id, started_at, finished_at, tested, found, uploaded"
            " FROM scan_history WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, capped),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, user_id, started_at, finished_at, tested, found, uploaded"
            " FROM scan_history ORDER BY id DESC LIMIT ?",
            (capped,),
        ).fetchall()
    return {"scans": [dict(row) for row in rows]}


@router.post("/nodes/quarantine")
def quarantine(
    payload: dict[str, str],
    request: Request,
    conn: Connection = Depends(get_db),
    admin: dict = Depends(require_admin),
) -> dict[str, Any]:
    user_id = payload.get("user_id", "")
    transport = payload.get("transport", "")
    ip = payload.get("ip", "")
    if transport not in {"xhttp", "ws"} or not user_id or not ip:
        raise HTTPException(status_code=400, detail="user_id, transport and ip are required")
    with request.app.state.db.tx() as tx:
        changed = repo.quarantine_node(
            tx, user_id, transport, ip, payload.get("reason", "admin")[:200]
        )
        if not changed:
            raise HTTPException(status_code=404, detail="node not found")
        repo.write_audit(
            tx, actor=admin["actor"], action="node.quarantine", target=user_id,
            details={"transport": transport, "ip": ip},
        )
    return {"status": "quarantined"}


@router.get("/audit")
def audit(
    limit: int = 100,
    conn: Connection = Depends(get_db),
    _: dict = Depends(require_admin),
) -> dict[str, Any]:
    return {"entries": repo.list_audit(conn, limit)}


def _xui_status(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    if not settings.xui_enabled:
        return {"enabled": False, "status": "disabled"}
    from .xui import probe

    result = probe(settings.xui_base_url, settings.xui_token_file, timeout=5.0)
    return {
        "enabled": True,
        "status": "ok" if result.ok else "error",
        "inbounds": (result.data or {}).get("inbounds") if result.ok else None,
        "error": result.error,
        "base_url": settings.xui_base_url,
        "write_actions": "guarded",
    }


@router.get("/xui/status")
def xui_status(
    request: Request,
    _: dict = Depends(require_admin),
) -> dict[str, Any]:
    return _xui_status(request)


@router.get("/xui/sync-log")
def xui_sync_log(
    limit: int = 50,
    conn: Connection = Depends(get_db),
    _: dict = Depends(require_admin),
) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT * FROM xui_sync_log ORDER BY id DESC LIMIT ?", (min(limit, 200),)
    ).fetchall()
    return {"entries": [dict(row) for row in rows]}


@router.post("/xui/sync/{user_id}")
def xui_sync_user(
    user_id: str,
    request: Request,
    admin: dict = Depends(require_admin),
) -> dict[str, Any]:
    """Create the X-UI client for one user.  Only when CFP_XUI_ENABLED=true."""
    settings = request.app.state.settings
    if not settings.xui_enabled:
        raise HTTPException(
            status_code=409,
            detail="X-UI integration is disabled (CFP_XUI_ENABLED=true is required)",
        )
    from .xui import XUIClient, XUIError

    db = request.app.state.db
    with db.tx() as tx:
        user = repo.get_user(tx, user_id)
        if not user:
            raise HTTPException(status_code=404, detail="user not found")
        email = user["client_email"]
        uuid = user["vless_uuid"]
    try:
        with XUIClient(
            settings.xui_base_url,
            token_path=settings.xui_token_file,
            timeout=settings.xui_timeout,
            retries=settings.xui_retries,
        ) as client:
            result = client.add_client(
                email=email, uuid=uuid, inbound_ids=list(settings.xui_inbound_ids)
            )
        state, error = "synced", None
    except XUIError as exc:
        result, state, error = None, "error", str(exc)[:200]
    with db.tx() as tx:
        tx.execute(
            "INSERT INTO xui_clients (user_id, email, state, last_error, synced_at)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(user_id) DO UPDATE SET state = excluded.state,"
            " last_error = excluded.last_error, synced_at = excluded.synced_at",
            (user_id, email, state, error, utcnow()),
        )
        tx.execute(
            "INSERT INTO xui_sync_log (user_id, action, ok, detail, created_at)"
            " VALUES (?, 'add_client', ?, ?, ?)",
            (user_id, 1 if state == "synced" else 0, error, utcnow()),
        )
        repo.write_audit(
            tx, actor=admin["actor"], action="xui.sync", target=user_id,
            details={"result": result, "error": error},
        )
    if error:
        raise HTTPException(status_code=502, detail=f"X-UI sync failed: {error}")
    return {"status": "synced", "result": result}


@router.get("/health")
def admin_health(
    request: Request,
    conn: Connection = Depends(get_db),
    _: dict = Depends(require_admin),
) -> dict[str, Any]:
    return {
        "database": request.app.state.db.healthy(),
        "settings_warnings": request.app.state.settings.warnings,
    }
