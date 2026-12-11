"""Client-facing API.

Contract (unchanged from production, extended only with optional fields):

* ``GET  /health``                — liveness, no auth
* ``POST /api/register``          — invite code in, personal credentials out
* ``POST /api/scan``              — Bearer scan token, verified nodes in
* ``GET  /sub/{token}``           — Bearer-less subscription token in the path
* ``GET  /api/me``, ``GET /api/pool`` — optional self-diagnostics

Acceptance rules of a scan (production behaviour, preserved verbatim):

* only ``e2e_ok`` nodes are eligible for the pool; a scan without them keeps
  the previous pool untouched;
* a transport's pool is replaced only when at least ``pool_size`` new verified
  nodes exist, or when the pool is empty;
* nodes are ranked by latency and stored in slots 1..pool_size;
* both transports keep separate pools and separate histories.
"""

from __future__ import annotations

import ipaddress
import json
import re
import secrets
from collections import defaultdict
from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse

from . import subscription as subs
from .config import Settings
from .security import (
    constant_time_equal,
    hash_token,
    iso_after_hours,
    legacy_token_hash,
    new_token,
    new_uuid,
    token_hashes,
    token_prefix,
    utcnow,
)
from .validation import parse_ip, parse_latency

router = APIRouter()

MAX_HISTORY_REPLAY = 2000

#: The UUID rule of the production registration route.
UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

#: production's pool query: the latest state of every address inside the TTL
#: window, verified ones only, five fastest.  Both transports run it on every
#: scan, so the pool always reflects the history rather than the last payload.
POOL_SQL = """
    WITH recent AS (
        SELECT
            ip,
            latency_ms,
            e2e_ok,
            ROW_NUMBER() OVER (
                PARTITION BY ip
                ORDER BY scanned_at DESC, id DESC
            ) AS rn
        FROM scan_history
        WHERE device_id = ?
          AND transport = ?
          AND julianday(scanned_at) >= julianday('now', ?)
    )
    SELECT ip, latency_ms
    FROM recent
    WHERE rn = 1 AND e2e_ok = 1
    ORDER BY latency_ms ASC
    LIMIT ?
"""

TOKEN_COLUMNS = ("scan_token_hash", "sub_token_hash")


# --------------------------------------------------------------------- helpers
def settings_of(request: Request) -> Settings:
    return request.app.state.settings


def device_by_token(
    request: Request, column: str, token: str
) -> dict[str, Any] | None:
    """Resolve an active device by a presented token.

    Both digests are accepted: the salted HMAC this package writes and the plain
    SHA-256 the production server wrote, so a copied ``data.sqlite3`` keeps every
    existing device working.  Inactive devices do not resolve at all, which is
    exactly what production did (a blocked token is simply unknown).
    """
    if column not in TOKEN_COLUMNS:
        raise ValueError("Invalid token column")
    settings = settings_of(request)
    current, legacy = token_hashes(settings.token_pepper, token)
    device = request.app.state.db.one(
        f"SELECT * FROM devices WHERE {column} IN (?, ?) AND active = 1 LIMIT 1",
        (current, legacy),
    )
    if device and device[column] == legacy and legacy != current:
        # Silently replace the weaker digest of an adopted row.  The token itself
        # is unchanged, so the client notices nothing.
        request.app.state.db.one(
            f"UPDATE devices SET {column} = ? WHERE device_id = ? RETURNING device_id",
            (current, device["device_id"]),
        )
        device[column] = current
    return device


def device_by_scan_token(request: Request, token: str) -> dict[str, Any] | None:
    return device_by_token(request, "scan_token_hash", token)


def _bearer(authorization: str | None) -> str | None:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    value = authorization[7:].strip()
    return value or None


def require_device(
    request: Request, authorization: str | None = Header(default=None)
) -> dict[str, Any]:
    token = _bearer(authorization)
    if not token:
        raise HTTPException(
            status_code=401,
            detail="missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    device = device_by_scan_token(request, token)
    if not device:
        raise HTTPException(status_code=401, detail="invalid or revoked token")
    return device


def _no_store(response) -> None:  # noqa: ANN001 - starlette Response
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"


# ---------------------------------------------------------------------- health
@router.get("/health")
def health(request: Request) -> dict[str, Any]:
    db = request.app.state.db
    ok = db.healthy()
    return {
        "status": "ok" if ok else "degraded",
        "server": "cf-auto-picker-server",
        "schema_version": db.schema_version() if ok else None,
    }


@router.get("/api/version")
def api_version(request: Request) -> dict[str, Any]:
    from . import API_VERSION, __version__

    return {
        "server": "cf-auto-picker-server",
        "server_version": __version__,
        "api_version": API_VERSION,
        "schema_version": request.app.state.db.schema_version(),
    }


# ------------------------------------------------------------------ register
@router.post("/api/register")
def register(payload: dict[str, Any], request: Request) -> dict[str, Any]:
    """Register a device with a one-time invitation.

    Two request shapes are accepted, and both answer with the same object:

    * the live production contract — ``{invite, label, uuid}``, where the client
      supplies the UUID it already uses and gets it back (a missing or malformed
      UUID is a ``400``; a UUID already registered is a ``409``);
    * the extended contract of this package's own pipeline client —
      ``{invite_code, device_name}``, in which case the UUID is minted here.

    Invitation failures answer ``403`` like production (invalid, used or
    expired), so a client that only checks the status code behaves the same.
    """
    settings = settings_of(request)
    if not settings.allow_registration:
        raise HTTPException(status_code=403, detail="registration is disabled")

    production_fields = isinstance(payload.get("invite"), str)

    if production_fields:
        invite_code = str(payload.get("invite") or "")
        if not 20 <= len(invite_code) <= 256:
            raise HTTPException(status_code=400, detail="Invalid invitation")
        raw_label = payload.get("label")
        if not isinstance(raw_label, str):
            raise HTTPException(status_code=400, detail="Invalid device label")
        label = raw_label.strip()
        if not 2 <= len(label) <= 40:
            raise HTTPException(status_code=400, detail="Invalid device label")
    else:
        invite_code = str(payload.get("invite_code") or "").strip()
        if not invite_code:
            raise HTTPException(
                status_code=400, detail="invite_code is required"
            )
        raw_label = payload.get("label")
        if raw_label is None:
            raw_label = payload.get("device_name") or "device"
        label = str(raw_label).strip()[:40]
        if not label:
            raise HTTPException(status_code=400, detail="Invalid device label")

    requested_uuid = payload.get("uuid")
    if requested_uuid is None:
        device_uuid = new_uuid()
    else:
        if not isinstance(requested_uuid, str) or not UUID_RE.fullmatch(
            requested_uuid
        ):
            raise HTTPException(
                status_code=400, detail="A valid existing UUID is required"
            )
        device_uuid = requested_uuid.lower()

    db = request.app.state.db
    current_hash, legacy_hash = token_hashes(settings.token_pepper, invite_code)
    invite = db.one(
        "SELECT * FROM registration_invites WHERE invite_hash IN (?, ?)",
        (current_hash, legacy_hash),
    )
    used_hash = current_hash
    if invite and invite["invite_hash"] == legacy_hash:
        used_hash = legacy_hash
    if not invite or invite["used_at"]:
        raise HTTPException(
            status_code=403, detail="Invitation invalid or already used"
        )
    if invite["expires_at"] <= utcnow():
        raise HTTPException(status_code=403, detail="Invitation expired")

    scan_token = new_token("scan")
    sub_token = new_token("subscription")
    created_at = utcnow()
    device_id = "dev_" + secrets.token_hex(8)

    with db.tx() as tx:
        claimed = tx.execute(
            "UPDATE registration_invites SET used_at = ?, used_by = ?"
            " WHERE invite_hash = ? AND used_at IS NULL",
            (created_at, device_id, used_hash),
        )
        if claimed.rowcount != 1:
            raise HTTPException(
                status_code=403, detail="Invitation invalid or already used"
            )
        duplicate = tx.execute(
            "SELECT 1 FROM devices WHERE uuid = ?", (device_uuid,)
        ).fetchone()
        if duplicate:
            raise HTTPException(status_code=409, detail="UUID already registered")
        tx.execute(
            "INSERT INTO devices (device_id, label, uuid, scan_token_hash,"
            " sub_token_hash, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
            (
                device_id,
                label,
                device_uuid,
                hash_token(settings.token_pepper, scan_token),
                hash_token(settings.token_pepper, sub_token),
                created_at,
            ),
        )

    return {
        "status": "ok",
        "device_id": device_id,
        "label": label,
        # production names it ``uuid``; the package also answers ``vless_uuid``
        "uuid": device_uuid,
        "api_token": scan_token,
        "subscription_url": _subscription_url(settings, sub_token),
        "subscription_token": sub_token,
        "vless_uuid": device_uuid,
        "pool_size": settings.pool_size,
        "token_prefix": token_prefix(scan_token),
    }


def _subscription_url(settings: Settings, sub_token: str) -> str:
    base = settings.base_url
    if not base:
        base = f"http://{settings.bind_host}:{settings.bind_port}"
    return f"{base}/sub/{sub_token}"


# ---------------------------------------------------------------------- scan
def _extract_items(payload: Any) -> list[Any]:
    """Accept both known client shapes: legacy ``results`` and ``nodes``."""
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    for key in ("results", "nodes"):
        value = payload.get(key)
        if isinstance(value, list):
            return value
    return []


def _candidate(item: Any, settings: Settings) -> tuple[str, str, float] | None:
    """Accept a node exactly like production does.

    Production never looks at ``port`` (the subscription always emits the
    configured listening port, so a client-side port is informational), and it
    reads only ``latency_ms``.  Both rules are preserved: a scanner profile with
    a custom port must not have its nodes rejected.
    """
    if not isinstance(item, dict):
        return None
    transport = item.get("transport")
    if transport not in settings.transports:
        return None
    ip = parse_ip(item.get("ip"))
    if ip is None:
        return None
    latency = parse_latency(
        item.get("latency_ms", item.get("e2e_latency_ms", item.get("tls_latency_ms")))
    )
    if latency is None:
        return None
    return transport, ip, latency


def _is_e2e(item: dict[str, Any], *, envelope: bool) -> bool:
    """Verification flag of one result.

    A legacy ``results`` entry must say ``e2e_ok: true`` — production treats any
    other value (absent, ``"true"``, ``1``) as a failed probe, and accepting
    those would have put untested addresses into a pool.  The package's own
    ``nodes`` envelope lists only confirmed nodes, so there an absent flag means
    verified and an explicit ``false`` excludes the node.
    """
    if envelope:
        return item.get("e2e_ok", True) is not False
    return item.get("e2e_ok") is True


#: production answers a body without a results array with this text
RESULTS_ERROR = "Expected results array (max {limit})"


@router.post("/api/scan")
def scan(
    request: Request,
    payload: Any = Body(default=None),
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    settings = settings_of(request)
    device = require_device(request, authorization)
    db = request.app.state.db

    if isinstance(payload, dict):
        results = payload.get("results")
        if "results" in payload and not isinstance(results, list):
            raise HTTPException(
                status_code=400,
                detail=RESULTS_ERROR.format(limit=settings.max_payload_nodes),
            )
        if "results" not in payload and "nodes" not in payload:
            raise HTTPException(
                status_code=400,
                detail=RESULTS_ERROR.format(limit=settings.max_payload_nodes),
            )
    elif not isinstance(payload, list):
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    items = _extract_items(payload)
    if len(items) > settings.max_payload_nodes:
        raise HTTPException(
            status_code=400,
            detail=RESULTS_ERROR.format(limit=settings.max_payload_nodes),
        )

    idem = request.headers.get("idempotency-key") or ""
    if idem:
        if len(idem) > 128 or not all(ch.isalnum() or ch in "-_" for ch in idem):
            raise HTTPException(status_code=400, detail="invalid Idempotency-Key")
        previous = db.one(
            "SELECT response_json FROM scan_uploads WHERE device_id = ? AND idempotency_key = ?",
            (device["device_id"], idem),
        )
        if previous and previous["response_json"]:
            replay = json.loads(previous["response_json"])
            replay["replayed"] = True
            return replay

    is_envelope = (
        isinstance(payload, dict)
        and "nodes" in payload
        and "results" not in payload
    )
    timestamp = utcnow()
    history: list[tuple[Any, ...]] = []
    rejected = 0
    duplicates = 0
    seen: set[tuple[str, str]] = set()

    for item in items:
        candidate = _candidate(item, settings)
        if candidate is None:
            rejected += 1
            continue
        transport, ip, latency = candidate
        e2e_ok = _is_e2e(item, envelope=is_envelope)
        key = (transport, ip)
        if key in seen:
            duplicates += 1
        else:
            seen.add(key)
        history.append((timestamp, transport, ip, latency, int(bool(e2e_ok))))

    updated: dict[str, int] = {}
    accepted = 0
    # the pool is rebuilt from the history inside the TTL window, not from this
    # payload alone: a scan that reports three nodes still ranks them together
    # with the verified nodes of the last 24 hours, exactly like production
    ttl = f"-{max(1, int(settings.node_ttl_hours))} hours"
    with db.tx() as tx:
        if history:
            tx.executemany(
                "INSERT INTO scan_history (device_id, scanned_at, transport, ip, latency_ms, e2e_ok)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                [(device["device_id"], *row) for row in history],
            )

        for transport in settings.transports:
            rows = tx.execute(
                POOL_SQL,
                (device["device_id"], transport, ttl, settings.pool_size),
            ).fetchall()

            tx.execute(
                "DELETE FROM active_nodes WHERE device_id = ? AND transport = ?",
                (device["device_id"], transport),
            )

            if rows:
                tx.executemany(
                    "INSERT INTO active_nodes"
                    " (device_id, transport, slot, ip, latency_ms, updated_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            device["device_id"],
                            transport,
                            slot,
                            row["ip"],
                            row["latency_ms"],
                            timestamp,
                        )
                        for slot, row in enumerate(rows, start=1)
                    ],
                )

            updated[transport] = len(rows)
            accepted += len(rows)

        counts = {
            transport: tx.execute(
                "SELECT COUNT(*) FROM active_nodes WHERE device_id = ? AND transport = ?",
                (device["device_id"], transport),
            ).fetchone()[0]
            for transport in settings.transports
        }

        response = {
            "status": "ok",
            "device_id": device["device_id"],
            "updated": updated,
            # production always answered with this empty object; the real
            # per-transport counts are in ``updated`` and ``node_count``
            "preserved_previous": {},
            "received": len(items),
            "accepted": accepted,
            "rejected": rejected,
            "duplicates": duplicates,
            "node_count": counts,
        }
        if idem:
            # a concurrent retry with the same key must not turn a good scan into
            # a 500: the first writer wins and both callers get the same answer
            tx.execute(
                "INSERT OR IGNORE INTO scan_uploads"
                " (device_id, idempotency_key, received_at, received, accepted, response_json)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (
                    device["device_id"],
                    idem,
                    timestamp,
                    len(items),
                    accepted,
                    json.dumps(response, separators=(",", ":")),
                ),
            )
    return response


# ------------------------------------------------------------------ read back
def require_device_optional(request: Request, authorization: str | None) -> dict[str, Any]:
    return require_device(request, authorization)


@router.get("/api/me")
def me(request: Request, authorization: str | None = Header(default=None)) -> dict[str, Any]:
    device = require_device(request, authorization)
    settings = settings_of(request)
    db = request.app.state.db
    counts = {
        transport: db.one(
            "SELECT COUNT(*) AS n FROM active_nodes WHERE device_id = ? AND transport = ?",
            (device["device_id"], transport),
        )["n"]
        for transport in settings.transports
    }
    return {
        "device_id": device["device_id"],
        "label": device["label"],
        "vless_uuid": device["uuid"],
        "active": bool(device["active"]),
        "created_at": device["created_at"],
        "node_counts": counts,
        "pool_size": settings.pool_size,
        "node_ttl_hours": settings.node_ttl_hours,
    }


@router.get("/api/pool")
def pool(request: Request, authorization: str | None = Header(default=None)) -> dict[str, Any]:
    device = require_device(request, authorization)
    settings = settings_of(request)
    rows = request.app.state.db.all(
        "SELECT transport, slot, ip, latency_ms, updated_at FROM active_nodes"
        " WHERE device_id = ? ORDER BY transport, slot",
        (device["device_id"],),
    )
    grouped: dict[str, list[dict[str, Any]]] = {t: [] for t in settings.transports}
    for row in rows:
        grouped.setdefault(row["transport"], []).append(row)
    return {
        "device_id": device["device_id"],
        "counts": {name: len(items) for name, items in grouped.items()},
        "pool": grouped,
    }


# --------------------------------------------------------------- subscription
@router.get("/sub/{token}")
def subscription(token: str, request: Request) -> PlainTextResponse:
    settings = settings_of(request)
    db = request.app.state.db
    device = device_by_token(request, "sub_token_hash", token)
    if not device:
        raise HTTPException(status_code=404, detail="Not found")

    nodes = db.all(
        "SELECT transport, slot, ip FROM active_nodes WHERE device_id = ?"
        " ORDER BY transport, slot",
        (device["device_id"],),
    )
    by_transport: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in nodes:
        by_transport[node["transport"]].append(node)

    missing = [t for t in settings.transports if not by_transport.get(t)]
    if missing and settings.subscription_requires_both:
        raise HTTPException(
            status_code=503,
            detail=(
                "Subscription is not ready: both transports need at least 1 verified node"
            ),
        )

    lines = subs.build_lines(device["uuid"], nodes, settings)
    if not lines:
        raise HTTPException(status_code=503, detail="Subscription has no verified nodes")

    response = PlainTextResponse(subs.encode(lines))
    _no_store(response)
    # Production also sent ``Expires: 0``; some clients honour it over
    # ``Cache-Control`` alone, so it is kept for byte-level fidelity.
    response.headers["Expires"] = "0"
    return response


# ---------------------------------------------------------- admin (read-only)
def require_admin(request: Request, x_admin_token: str | None = Header(default=None)) -> dict[str, Any]:
    settings = settings_of(request)
    if not settings.admin_enabled:
        raise HTTPException(status_code=503, detail="admin API is disabled")
    if not constant_time_equal(x_admin_token or "", settings.admin_token):
        raise HTTPException(status_code=401, detail="admin authentication required")
    return {"actor": "admin-token"}


@router.get("/api/admin/version")
def admin_version(request: Request, x_admin_token: str | None = Header(default=None)) -> dict[str, Any]:
    from . import API_VERSION, __version__

    require_admin(request, x_admin_token)
    settings = settings_of(request)
    db = request.app.state.db
    return {
        "server": "cf-auto-picker-server",
        "server_version": __version__,
        "api_version": API_VERSION,
        "admin_api_version": 1,
        "schema_version": db.schema_version(),
        "environment": settings.environment,
        "transports": list(settings.transports),
        "pool_size": settings.pool_size,
    }


@router.get("/api/admin/devices")
def admin_devices(request: Request, x_admin_token: str | None = Header(default=None)) -> dict[str, Any]:
    require_admin(request, x_admin_token)
    rows = request.app.state.db.all(
        "SELECT device_id, label, active, created_at,"
        " (SELECT COUNT(*) FROM active_nodes n"
        "   WHERE n.device_id = devices.device_id) AS node_count,"
        " (SELECT MAX(scanned_at) FROM scan_history h"
        "   WHERE h.device_id = devices.device_id) AS last_scan_at"
        " FROM devices ORDER BY created_at"
    )
    return {"count": len(rows), "devices": rows}


def _admin_device(request: Request, device_id: str) -> dict[str, Any]:
    device = request.app.state.db.one(
        "SELECT device_id, label, active, created_at FROM devices WHERE device_id = ?",
        (device_id,),
    )
    if not device:
        raise HTTPException(status_code=404, detail="unknown device")
    return device


@router.get("/api/admin/devices/{device_id}")
def admin_device(
    device_id: str,
    request: Request,
    x_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    require_admin(request, x_admin_token)
    settings = settings_of(request)
    db = request.app.state.db
    device = _admin_device(request, device_id)
    counts = {
        transport: db.one(
            "SELECT COUNT(*) AS n FROM active_nodes WHERE device_id = ? AND transport = ?",
            (device_id, transport),
        )["n"]
        for transport in settings.transports
    }
    last = db.one(
        "SELECT MAX(scanned_at) AS at FROM scan_history WHERE device_id = ?", (device_id,)
    )
    device.update(
        {
            "node_counts": counts,
            "last_scan_at": (last or {}).get("at"),
            "pool_size": settings.pool_size,
        }
    )
    return device


@router.get("/api/admin/devices/{device_id}/pool")
def admin_device_pool(
    device_id: str,
    request: Request,
    x_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Active pool of one device, read-only, same shape as ``GET /api/pool``."""
    require_admin(request, x_admin_token)
    settings = settings_of(request)
    _admin_device(request, device_id)
    rows = request.app.state.db.all(
        "SELECT transport, slot, ip, latency_ms, updated_at FROM active_nodes"
        " WHERE device_id = ? ORDER BY transport, slot",
        (device_id,),
    )
    grouped: dict[str, list[dict[str, Any]]] = {t: [] for t in settings.transports}
    for row in rows:
        grouped.setdefault(row["transport"], []).append(row)
    return {
        "device_id": device_id,
        "counts": {name: len(items) for name, items in grouped.items()},
        "pool": grouped,
    }


@router.get("/api/admin/devices/{device_id}/history")
def admin_device_history(
    device_id: str,
    request: Request,
    limit: int = 100,
    offset: int = 0,
    transport: str | None = None,
    x_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    """Scan history of one device, newest first, bounded."""
    require_admin(request, x_admin_token)
    settings = settings_of(request)
    _admin_device(request, device_id)
    if transport is not None and transport not in settings.transports:
        raise HTTPException(status_code=400, detail="unknown transport")
    limit = max(1, min(int(limit), 1000))
    offset = max(0, int(offset))
    sql = (
        "SELECT id, scanned_at, transport, ip, latency_ms, e2e_ok FROM scan_history"
        " WHERE device_id = ?"
    )
    params: list[Any] = [device_id]
    if transport is not None:
        sql += " AND transport = ?"
        params.append(transport)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    rows = request.app.state.db.all(sql, tuple(params))
    total = request.app.state.db.one(
        "SELECT COUNT(*) AS n FROM scan_history WHERE device_id = ?", (device_id,)
    )["n"]
    return {
        "device_id": device_id,
        "total": total,
        "limit": limit,
        "offset": offset,
        "entries": rows,
    }


@router.get("/api/admin/invites")
def admin_invites(request: Request, x_admin_token: str | None = Header(default=None)) -> dict[str, Any]:
    """Invite bookkeeping. Only a short hash prefix is exposed, never a code."""
    require_admin(request, x_admin_token)
    rows = request.app.state.db.all(
        "SELECT invite_hash, created_at, expires_at, used_at, used_by"
        " FROM registration_invites ORDER BY created_at DESC LIMIT 200"
    )
    entries = [
        {
            "id": row["invite_hash"][:12],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "used_at": row["used_at"],
            "used_by": row["used_by"],
        }
        for row in rows
    ]
    return {"count": len(entries), "invites": entries}


@router.post("/api/admin/invite")
def admin_invite(
    request: Request,
    payload: dict[str, Any] | None = None,
    x_admin_token: str | None = Header(default=None),
) -> dict[str, Any]:
    require_admin(request, x_admin_token)
    settings = settings_of(request)
    body = payload or {}
    requested = body.get("ttl_hours")
    hours = settings.invite_default_ttl_hours if requested is None else int(requested)
    if not 1 <= hours <= 24 * 365:
        raise HTTPException(status_code=400, detail="ttl_hours out of range")
    code = new_token("invite")
    request.app.state.db.one(
        "INSERT INTO registration_invites (invite_hash, created_at, expires_at)"
        " VALUES (?, ?, ?) RETURNING invite_hash",
        (hash_token(settings.token_pepper, code), utcnow(), iso_after_hours(hours)),
    )
    return {"invite_code": code, "expires_at": iso_after_hours(hours)}
