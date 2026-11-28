"""Client-facing API: registration, scan upload, personal pool."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlite3 import Connection

from . import repositories as repo
from .api_models import (
    MeOut,
    NodeOut,
    RegisterIn,
    RegisterOut,
    ScanIn,
    ScanOut,
    SubscriptionSettingsIn,
)
from .auth import UserContext, require_user
from .db import get_db
from .ratelimit import enforce
from .security import generate_token, utcnow
from .validation import validate_public_ip

router = APIRouter()


def _check_version(request: Request) -> None:
    settings = request.app.state.settings
    raw = request.headers.get("x-api-version")
    if not raw:
        return
    try:
        version = int(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid X-API-Version") from None
    if version < settings.min_supported_version:
        raise HTTPException(
            status_code=status.HTTP_426_UPGRADE_REQUIRED,
            detail="client version is no longer supported",
        )


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds")


@router.get("/health")
def health(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    db = request.app.state.db
    return {
        "status": "ok" if db.healthy() else "degraded",
        "api_version": settings.api_version,
        "database": "ok" if db.healthy() else "error",
        "xui_integration": "enabled" if settings.xui_enabled else "disabled",
    }


@router.get("/api/version")
def api_version(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    return {
        "api_version": settings.api_version,
        "min_supported_version": settings.min_supported_version,
        "server": "cloudflare-picker",
        "environment": settings.environment,
    }


@router.post("/api/register", response_model=RegisterOut)
def register(
    payload: RegisterIn,
    request: Request,
    conn: Connection = Depends(get_db),
) -> RegisterOut:
    settings = request.app.state.settings
    db = request.app.state.db
    _check_version(request)
    enforce(request, "register", settings.register_limit, settings.register_window, subject="register")

    invite = repo.find_invite_by_code(conn, settings.token_pepper, payload.invite_code)
    if not invite:
        raise HTTPException(status_code=400, detail="invite code is not usable")
    usable, reason = repo.invite_is_usable(invite)
    if not usable:
        raise HTTPException(status_code=400, detail=f"invite code is not usable ({reason})")

    api_token = generate_token("api")
    sub_token = generate_token("subscription")
    client_ip = request.headers.get("cf-connecting-ip") or (
        request.client.host if request.client else None
    )

    with db.tx() as tx:
        fresh = repo.find_invite_by_code(tx, settings.token_pepper, payload.invite_code)
        if not fresh:
            raise HTTPException(status_code=400, detail="invite code is not usable")
        if not repo.redeem_invite(tx, fresh["id"]):
            raise HTTPException(status_code=409, detail="invite code was just exhausted")
        user = repo.create_user(
            tx, display_name=payload.device_name or "user", max_nodes=settings.max_nodes_per_user
        )
        repo.create_token(
            tx, user_id=user["id"], kind="api", token=api_token, pepper=settings.token_pepper
        )
        repo.create_token(
            tx,
            user_id=user["id"],
            kind="subscription",
            token=sub_token,
            pepper=settings.token_pepper,
        )
        repo.record_redemption(tx, fresh["id"], user["id"], settings.token_pepper, client_ip)
        repo.write_audit(
            tx,
            actor=f"invite:{fresh['code_prefix']}",
            action="user.register",
            target=user["id"],
        )

    _maybe_sync_xui(request, user)
    return RegisterOut(
        user_id=user["id"],
        api_token=api_token,
        subscription_token=sub_token,
        vless_uuid=user["vless_uuid"],
        subscription_url=f"{settings.public_base_url.rstrip('/')}/sub/{sub_token}",
        node_policy={
            "max_nodes": user["max_nodes"],
            "max_ips": user["max_ips"],
            "ip_ttl_seconds": user["ip_ttl_seconds"],
            "node_ttl_hours": settings.node_ttl_hours,
        },
    )


def _maybe_sync_xui(request: Request, user: dict[str, Any]) -> None:
    """Create the X-UI client on registration only when integration is enabled."""
    settings = request.app.state.settings
    if not settings.xui_enabled:
        return
    from .xui import XUIClient, XUIError

    try:
        with XUIClient(
            settings.xui_base_url,
            token_path=settings.xui_token_file,
            timeout=settings.xui_timeout,
            retries=settings.xui_retries,
        ) as client:
            client.add_client(
                email=user["client_email"],
                uuid=user["vless_uuid"],
                inbound_ids=list(settings.xui_inbound_ids),
            )
        state = "synced"
        error = None
    except XUIError as exc:
        state = "error"
        error = str(exc)[:200]
        request.app.state.logger.warning("xui sync failed for %s: %s", user["id"], error)
    with request.app.state.db.tx() as tx:
        tx.execute(
            "INSERT INTO xui_clients (user_id, email, state, last_error, synced_at)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(user_id) DO UPDATE SET state = excluded.state,"
            " last_error = excluded.last_error, synced_at = excluded.synced_at",
            (user["id"], user["client_email"], state, error, utcnow()),
        )
        tx.execute(
            "INSERT INTO xui_sync_log (user_id, action, ok, detail, created_at)"
            " VALUES (?, 'add_client', ?, ?, ?)",
            (user["id"], 1 if state == "synced" else 0, error, utcnow()),
        )


def validate_nodes(
    request: Request, payload: ScanIn
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    settings = request.app.state.settings
    ports = {"xhttp": settings.xhttp_port, "ws": settings.ws_port}
    valid: list[dict[str, Any]] = []
    rejected: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for index, node in enumerate(payload.nodes):
        if node.transport not in settings.transports:
            rejected.append({"index": str(index), "reason": "unsupported_transport"})
            continue
        try:
            ip = validate_public_ip(node.ip)
        except ValueError:
            rejected.append({"index": str(index), "reason": "invalid_ip"})
            continue
        if node.port != ports[node.transport]:
            rejected.append({"index": str(index), "reason": "unexpected_port"})
            continue
        key = (node.transport, ip)
        if key in seen:
            rejected.append({"index": str(index), "reason": "duplicate_in_payload"})
            continue
        seen.add(key)
        colo = (node.colo or "").strip().upper()
        if colo and not colo.isalnum():
            rejected.append({"index": str(index), "reason": "invalid_colo"})
            continue
        valid.append(
            {
                "transport": node.transport,
                "ip": ip,
                "port": node.port,
                "latency_ms": node.latency_ms,
                "colo": colo or None,
            }
        )
    return valid, rejected[:20]


@router.post("/api/scan", response_model=ScanOut)
def scan_upload(
    payload: ScanIn,
    request: Request,
    user: UserContext = Depends(require_user),
    conn: Connection = Depends(get_db),
) -> ScanOut:
    settings = request.app.state.settings
    db = request.app.state.db
    _check_version(request)
    enforce(request, "scan", settings.scan_limit, settings.scan_window, subject=user.id)

    if len(payload.nodes) > settings.max_payload_nodes:
        raise HTTPException(status_code=413, detail="too many nodes in payload")

    idem = (request.headers.get("idempotency-key") or "").strip()
    if idem and (len(idem) > 128 or not idem.replace("-", "").replace("_", "").isalnum()):
        raise HTTPException(status_code=400, detail="invalid Idempotency-Key")
    if idem:
        existing = repo.find_scan_by_key(conn, user.id, idem)
        if existing and existing.get("response_json"):
            stored = json.loads(existing["response_json"])
            stored["replayed"] = True
            return ScanOut(**stored)

    valid, rejected = validate_nodes(request, payload)
    expires_at = _iso(datetime.now(timezone.utc) + timedelta(hours=settings.node_ttl_hours))
    accepted = 0
    duplicates = 0

    with db.tx() as tx:
        remaining = max(0, user.max_nodes - repo.count_active_nodes(tx, user.id))
        for node in valid:
            if remaining <= 0:
                rejected.append({"index": "-", "reason": "user_node_limit"})
                break
            created = repo.upsert_node(
                tx,
                user_id=user.id,
                transport=node["transport"],
                ip=node["ip"],
                port=node["port"],
                latency_ms=node["latency_ms"],
                colo=node["colo"],
                expires_at=expires_at,
            )
            accepted += 1
            if created:
                remaining -= 1
            else:
                duplicates += 1

        response = ScanOut(
            accepted=accepted,
            rejected=len(rejected),
            duplicates=duplicates,
            node_count=repo.count_active_nodes(tx, user.id),
            rejected_items=rejected,
        )
        payload_hash = hashlib.sha256(
            json.dumps(payload.model_dump(), sort_keys=True).encode()
        ).hexdigest()
        repo.record_scan(
            tx,
            user_id=user.id,
            tested=len(payload.nodes),
            found=accepted,
            uploaded=accepted,
            idempotency_key=idem or None,
            payload_hash=payload_hash,
            response=response.model_dump(),
        )
    return response


@router.get("/api/pool")
def get_pool(
    request: Request,
    user: UserContext = Depends(require_user),
    conn: Connection = Depends(get_db),
) -> dict[str, Any]:
    settings = request.app.state.settings
    repo.expire_nodes(conn, user.id)
    nodes = repo.list_nodes(conn, user.id)
    grouped: dict[str, list[dict[str, Any]]] = {"xhttp": [], "ws": []}
    for node in nodes:
        grouped.setdefault(node["transport"], []).append(node)
    return {
        "user_id": user.id,
        "node_ttl_hours": settings.node_ttl_hours,
        "counts": {name: len(items) for name, items in grouped.items()},
        "pool": {name: [NodeOut(**item).model_dump() for item in items] for name, items in grouped.items()},
    }


@router.get("/api/me", response_model=MeOut)
def get_me(
    user: UserContext = Depends(require_user),
    conn: Connection = Depends(get_db),
) -> MeOut:
    row = repo.get_user(conn, user.id)
    if not row:
        raise HTTPException(status_code=404, detail="user not found")
    repo.expire_nodes(conn, user.id)
    counts = {
        name: len(repo.list_nodes(conn, user.id, transport=name))
        for name in ("xhttp", "ws")
    }
    return MeOut(
        user_id=row["id"],
        display_name=row["display_name"],
        vless_uuid=row["vless_uuid"],
        status=row["status"],
        created_at=row["created_at"],
        max_nodes=row["max_nodes"],
        max_ips=row["max_ips"],
        ip_ttl_seconds=row["ip_ttl_seconds"],
        node_counts=counts,
        subscription_settings=repo.get_subscription_settings(conn, user.id),
    )


@router.put("/api/subscription-settings")
def update_subscription(
    payload: SubscriptionSettingsIn,
    user: UserContext = Depends(require_user),
    conn: Connection = Depends(get_db),
) -> dict[str, Any]:
    if not payload.include_xhttp and not payload.include_ws:
        raise HTTPException(status_code=400, detail="at least one transport is required")
    with conn:
        repo.set_subscription_settings(
            conn,
            user.id,
            include_xhttp=payload.include_xhttp,
            include_ws=payload.include_ws,
            name_template=payload.name_template,
        )
    return {"status": "updated"}


@router.post("/api/nodes/{transport}/{ip}/quarantine")
def quarantine_own_node(
    transport: str,
    ip: str,
    request: Request,
    user: UserContext = Depends(require_user),
    conn: Connection = Depends(get_db),
) -> dict[str, Any]:
    if transport not in {"xhttp", "ws"}:
        raise HTTPException(status_code=400, detail="unsupported transport")
    try:
        ip = validate_public_ip(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid ip") from None
    with conn:
        changed = repo.quarantine_node(conn, user.id, transport, ip, "reported_by_user")
    if not changed:
        raise HTTPException(status_code=404, detail="node not found")
    return {"status": "quarantined"}
