"""Data access functions.  User-scoped calls always take ``user_id``."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from .security import (
    hash_invite,
    hash_ip,
    hash_token,
    new_id,
    new_uuid,
    token_prefix,
    utcnow,
)

PUBLIC_USER_FIELDS = (
    "id, display_name, status, created_at, last_seen_at, max_nodes, max_ips, ip_ttl_seconds"
)


# --------------------------------------------------------------------- invites
def create_invite(
    conn: sqlite3.Connection,
    *,
    code: str,
    pepper: str,
    max_uses: int = 1,
    expires_at: str | None = None,
    note: str = "",
    created_by: str = "admin",
) -> dict[str, Any]:
    invite_id = new_id("inv_")
    conn.execute(
        "INSERT INTO invite_codes"
        " (id, code_hash, code_prefix, created_at, expires_at, max_uses, note, created_by)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            invite_id,
            hash_invite(pepper, code),
            _normalise(code)[:6],
            utcnow(),
            expires_at,
            max_uses,
            note[:200],
            created_by,
        ),
    )
    return get_invite(conn, invite_id)  # type: ignore[return-value]


def _normalise(code: str) -> str:
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def get_invite(conn: sqlite3.Connection, invite_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM invite_codes WHERE id = ?", (invite_id,)).fetchone()
    return dict(row) if row else None


def find_invite_by_code(
    conn: sqlite3.Connection, pepper: str, code: str
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM invite_codes WHERE code_hash = ?", (hash_invite(pepper, code),)
    ).fetchone()
    return dict(row) if row else None


def invite_is_usable(invite: dict[str, Any], now: str | None = None) -> tuple[bool, str]:
    now = now or utcnow()
    if invite.get("revoked_at"):
        return False, "invite_revoked"
    if invite.get("expires_at") and invite["expires_at"] <= now:
        return False, "invite_expired"
    if int(invite["used_count"]) >= int(invite["max_uses"]):
        return False, "invite_exhausted"
    return True, "ok"


def redeem_invite(conn: sqlite3.Connection, invite_id: str) -> bool:
    """Atomically consume one use; returns False when the race was lost."""
    cursor = conn.execute(
        "UPDATE invite_codes SET used_count = used_count + 1"
        " WHERE id = ? AND revoked_at IS NULL"
        " AND (expires_at IS NULL OR expires_at > ?)"
        " AND used_count < max_uses",
        (invite_id, utcnow()),
    )
    return cursor.rowcount == 1


def record_redemption(
    conn: sqlite3.Connection,
    invite_id: str,
    user_id: str,
    pepper: str,
    client_ip: str | None,
) -> None:
    conn.execute(
        "INSERT INTO invite_redemptions"
        " (id, invite_id, user_id, redeemed_at, client_ip_hash) VALUES (?, ?, ?, ?, ?)",
        (
            new_id("red_"),
            invite_id,
            user_id,
            utcnow(),
            hash_ip(pepper, client_ip) if client_ip else None,
        ),
    )


def list_invites(conn: sqlite3.Connection, limit: int = 100) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM invite_codes ORDER BY created_at DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(row) for row in rows]


def revoke_invite(conn: sqlite3.Connection, invite_id: str) -> bool:
    cursor = conn.execute(
        "UPDATE invite_codes SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        (utcnow(), invite_id),
    )
    return cursor.rowcount == 1


# ----------------------------------------------------------------------- users
def create_user(
    conn: sqlite3.Connection,
    *,
    display_name: str,
    max_nodes: int,
) -> dict[str, Any]:
    user_id = new_id("usr_")
    vless_uuid = new_uuid()
    email = f"cfp-{user_id[4:16]}"
    conn.execute(
        "INSERT INTO users"
        " (id, display_name, vless_uuid, client_email, status, created_at, max_nodes)"
        " VALUES (?, ?, ?, ?, 'active', ?, ?)",
        (user_id, display_name[:64] or "user", vless_uuid, email, utcnow(), max_nodes),
    )
    conn.execute(
        "INSERT INTO subscription_settings (user_id, updated_at) VALUES (?, ?)",
        (user_id, utcnow()),
    )
    return get_user(conn, user_id)  # type: ignore[return-value]


def get_user(conn: sqlite3.Connection, user_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT id, display_name, vless_uuid, client_email, status, created_at,"
        " last_seen_at, max_nodes, max_ips, ip_ttl_seconds, notes"
        " FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return dict(row) if row else None


def get_user_by_email(conn: sqlite3.Connection, email: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM users WHERE client_email = ?", (email,)).fetchone()
    return dict(row) if row else None


def list_users(
    conn: sqlite3.Connection,
    search: str = "",
    status: str = "",
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    sql = (
        "SELECT u.id, u.display_name, u.status, u.created_at, u.last_seen_at,"
        " u.max_nodes, u.max_ips,"
        " (SELECT COUNT(*) FROM user_nodes n WHERE n.user_id = u.id AND n.status = 'active'"
        "   AND n.expires_at > datetime('now')) AS node_count,"
        " (SELECT COUNT(*) FROM scan_history s WHERE s.user_id = u.id) AS scan_count,"
        " (SELECT COUNT(*) FROM user_tokens t WHERE t.user_id = u.id AND t.revoked_at IS NULL"
        "   AND t.kind = 'api') AS api_tokens"
        " FROM users u WHERE 1=1"
    )
    params: list[Any] = []
    if search:
        sql += " AND (u.display_name LIKE ? OR u.id LIKE ? OR u.client_email LIKE ?)"
        like = f"%{search[:64]}%"
        params.extend([like, like, like])
    if status:
        sql += " AND u.status = ?"
        params.append(status)
    sql += " ORDER BY u.created_at DESC LIMIT ? OFFSET ?"
    params.extend([max(1, min(limit, 200)), max(0, offset)])
    return [dict(row) for row in conn.execute(sql, params).fetchall()]


def set_user_status(conn: sqlite3.Connection, user_id: str, status: str) -> bool:
    cursor = conn.execute(
        "UPDATE users SET status = ? WHERE id = ?", (status, user_id)
    )
    return cursor.rowcount == 1


def update_user_limits(
    conn: sqlite3.Connection,
    user_id: str,
    *,
    max_nodes: int | None = None,
    max_ips: int | None = None,
    ip_ttl_seconds: int | None = None,
    notes: str | None = None,
) -> bool:
    fields: list[str] = []
    params: list[Any] = []
    for name, value in (
        ("max_nodes", max_nodes),
        ("max_ips", max_ips),
        ("ip_ttl_seconds", ip_ttl_seconds),
        ("notes", notes),
    ):
        if value is not None:
            fields.append(f"{name} = ?")
            params.append(value)
    if not fields:
        return False
    params.append(user_id)
    cursor = conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id = ?", params)
    return cursor.rowcount == 1


def touch_user(conn: sqlite3.Connection, user_id: str, previous: str | None) -> None:
    """Throttled last_seen update (at most once per minute)."""
    now = utcnow()
    if previous and previous[:16] == now[:16]:
        return
    conn.execute("UPDATE users SET last_seen_at = ? WHERE id = ?", (now, user_id))


# ---------------------------------------------------------------------- tokens
def create_token(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    kind: str,
    token: str,
    pepper: str,
    expires_at: str | None = None,
) -> None:
    conn.execute(
        "INSERT INTO user_tokens (id, user_id, kind, token_hash, prefix, created_at, expires_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            new_id("tok_"),
            user_id,
            kind,
            hash_token(pepper, token),
            token_prefix(token),
            utcnow(),
            expires_at,
        ),
    )


def find_token_user(
    conn: sqlite3.Connection, pepper: str, token: str, kind: str
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT u.id, u.display_name, u.vless_uuid, u.client_email, u.status,"
        " u.created_at, u.last_seen_at, u.max_nodes, u.max_ips, u.ip_ttl_seconds, t.id AS token_id"
        " FROM user_tokens t JOIN users u ON u.id = t.user_id"
        " WHERE t.token_hash = ? AND t.kind = ? AND t.revoked_at IS NULL"
        " AND (t.expires_at IS NULL OR t.expires_at > ?)",
        (hash_token(pepper, token), kind, utcnow()),
    ).fetchone()
    return dict(row) if row else None


def mark_token_used(conn: sqlite3.Connection, token_id: str, previous: str | None) -> None:
    now = utcnow()
    if previous and previous[:16] == now[:16]:
        return
    conn.execute("UPDATE user_tokens SET last_used_at = ? WHERE id = ?", (now, token_id))


def revoke_tokens(conn: sqlite3.Connection, user_id: str, kind: str | None = None) -> int:
    sql = "UPDATE user_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL"
    params: list[Any] = [utcnow(), user_id]
    if kind:
        sql += " AND kind = ?"
        params.append(kind)
    return conn.execute(sql, params).rowcount


def active_token_info(conn: sqlite3.Connection, user_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT kind, prefix, created_at, last_used_at FROM user_tokens"
        " WHERE user_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)"
        " ORDER BY created_at DESC",
        (user_id, utcnow()),
    ).fetchall()
    return [dict(row) for row in rows]


# ----------------------------------------------------------------------- nodes
def upsert_node(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    transport: str,
    ip: str,
    port: int,
    latency_ms: float | None,
    colo: str | None,
    expires_at: str,
    source: str = "scan",
) -> bool:
    """Insert or refresh a node; returns True when a new row was created."""
    now = utcnow()
    existing = conn.execute(
        "SELECT id FROM user_nodes WHERE user_id = ? AND transport = ? AND ip = ?",
        (user_id, transport, ip),
    ).fetchone()
    if existing:
        conn.execute(
            "UPDATE user_nodes SET latency_ms = ?, colo = ?, port = ?, last_checked_at = ?,"
            " expires_at = ?, status = 'active', quarantine_reason = NULL, source = ?"
            " WHERE id = ? AND user_id = ?",
            (
                latency_ms,
                colo,
                port,
                now,
                expires_at,
                source,
                existing["id"],
                user_id,
            ),
        )
        return False
    conn.execute(
        "INSERT INTO user_nodes"
        " (user_id, transport, ip, port, latency_ms, colo, source, status,"
        "  first_seen_at, last_checked_at, expires_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)",
        (user_id, transport, ip, port, latency_ms, colo, source, now, now, expires_at),
    )
    return True


def count_active_nodes(conn: sqlite3.Connection, user_id: str) -> int:
    row = conn.execute(
        "SELECT COUNT(*) FROM user_nodes WHERE user_id = ? AND status = 'active'"
        " AND expires_at > ?",
        (user_id, utcnow()),
    ).fetchone()
    return int(row[0])


def expire_nodes(conn: sqlite3.Connection, user_id: str | None = None) -> int:
    now = utcnow()
    if user_id:
        return conn.execute(
            "UPDATE user_nodes SET status = 'expired'"
            " WHERE user_id = ? AND status = 'active' AND expires_at <= ?",
            (user_id, now),
        ).rowcount
    return conn.execute(
        "UPDATE user_nodes SET status = 'expired'"
        " WHERE status = 'active' AND expires_at <= ?",
        (now,),
    ).rowcount


def list_nodes(
    conn: sqlite3.Connection,
    user_id: str,
    *,
    transport: str | None = None,
    include_expired: bool = False,
    limit: int = 500,
) -> list[dict[str, Any]]:
    sql = (
        "SELECT transport, ip, port, latency_ms, colo, status, source,"
        " first_seen_at, last_checked_at, expires_at, quarantine_reason"
        " FROM user_nodes WHERE user_id = ?"
    )
    params: list[Any] = [user_id]
    if not include_expired:
        sql += " AND status = 'active' AND expires_at > ?"
        params.append(utcnow())
    if transport:
        sql += " AND transport = ?"
        params.append(transport)
    sql += " ORDER BY latency_ms IS NULL, latency_ms ASC LIMIT ?"
    params.append(max(1, min(limit, 1000)))
    return [dict(row) for row in conn.execute(sql, params).fetchall()]


def list_all_nodes(
    conn: sqlite3.Connection,
    *,
    transport: str = "",
    status: str = "",
    user_id: str = "",
    limit: int = 100,
) -> list[dict[str, Any]]:
    sql = (
        "SELECT n.user_id, u.display_name, n.transport, n.ip, n.port, n.latency_ms,"
        " n.status, n.last_checked_at, n.expires_at FROM user_nodes n"
        " JOIN users u ON u.id = n.user_id WHERE 1=1"
    )
    params: list[Any] = []
    if transport:
        sql += " AND n.transport = ?"
        params.append(transport)
    if status:
        sql += " AND n.status = ?"
        params.append(status)
    if user_id:
        sql += " AND n.user_id = ?"
        params.append(user_id)
    sql += " ORDER BY n.last_checked_at DESC LIMIT ?"
    params.append(max(1, min(limit, 500)))
    return [dict(row) for row in conn.execute(sql, params).fetchall()]


def quarantine_node(
    conn: sqlite3.Connection, user_id: str, transport: str, ip: str, reason: str
) -> bool:
    cursor = conn.execute(
        "UPDATE user_nodes SET status = 'quarantine', quarantine_reason = ?"
        " WHERE user_id = ? AND transport = ? AND ip = ?",
        (reason[:200], user_id, transport, ip),
    )
    return cursor.rowcount == 1


# ----------------------------------------------------------------------- scans
def find_scan_by_key(
    conn: sqlite3.Connection, user_id: str, key: str
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM scan_history WHERE user_id = ? AND idempotency_key = ?",
        (user_id, key),
    ).fetchone()
    return dict(row) if row else None


def record_scan(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    tested: int,
    found: int,
    uploaded: int,
    idempotency_key: str | None,
    payload_hash: str,
    response: dict[str, Any],
) -> int:
    now = utcnow()
    cursor = conn.execute(
        "INSERT INTO scan_history"
        " (user_id, started_at, finished_at, tested, found, uploaded,"
        "  idempotency_key, payload_hash, response_json)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            user_id,
            now,
            now,
            tested,
            found,
            uploaded,
            idempotency_key,
            payload_hash,
            json.dumps(response, ensure_ascii=False),
        ),
    )
    return int(cursor.lastrowid)


def scan_stats(conn: sqlite3.Connection, user_id: str | None = None) -> dict[str, Any]:
    where = " WHERE user_id = ?" if user_id else ""
    params = (user_id,) if user_id else ()
    row = conn.execute(
        "SELECT COUNT(*) AS scans, COALESCE(SUM(uploaded),0) AS uploaded,"
        " COALESCE(SUM(found),0) AS found FROM scan_history" + where,
        params,
    ).fetchone()
    return dict(row)


# ------------------------------------------------------------------ audit log
def write_audit(
    conn: sqlite3.Connection,
    *,
    actor: str,
    action: str,
    target: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        "INSERT INTO audit_log (actor, action, target, details, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (
            actor[:80],
            action[:80],
            (target or "")[:120] or None,
            json.dumps(details or {}, ensure_ascii=False)[:2000],
            utcnow(),
        ),
    )


def list_audit(conn: sqlite3.Connection, limit: int = 100) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT actor, action, target, details, created_at FROM audit_log"
        " ORDER BY id DESC LIMIT ?",
        (max(1, min(limit, 500)),),
    ).fetchall()
    return [dict(row) for row in rows]


# ------------------------------------------------------------------ settings
def get_subscription_settings(conn: sqlite3.Connection, user_id: str) -> dict[str, Any]:
    row = conn.execute(
        "SELECT include_xhttp, include_ws, name_template FROM subscription_settings"
        " WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    if not row:
        return {"include_xhttp": 1, "include_ws": 1, "name_template": "CF-{transport}-{index}"}
    return dict(row)


def set_subscription_settings(
    conn: sqlite3.Connection,
    user_id: str,
    *,
    include_xhttp: bool,
    include_ws: bool,
    name_template: str,
) -> None:
    conn.execute(
        "INSERT INTO subscription_settings"
        " (user_id, include_xhttp, include_ws, name_template, updated_at)"
        " VALUES (?, ?, ?, ?, ?)"
        " ON CONFLICT(user_id) DO UPDATE SET include_xhttp = excluded.include_xhttp,"
        " include_ws = excluded.include_ws, name_template = excluded.name_template,"
        " updated_at = excluded.updated_at",
        (user_id, int(include_xhttp), int(include_ws), name_template[:80], utcnow()),
    )


def overview(conn: sqlite3.Connection) -> dict[str, Any]:
    now = utcnow()
    users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    blocked = conn.execute(
        "SELECT COUNT(*) FROM users WHERE status = 'blocked'"
    ).fetchone()[0]
    active = conn.execute(
        "SELECT COUNT(*) FROM users WHERE last_seen_at IS NOT NULL AND last_seen_at > ?",
        (_hours_ago(24),),
    ).fetchone()[0]
    nodes = conn.execute(
        "SELECT COUNT(*) FROM user_nodes WHERE status = 'active' AND expires_at > ?",
        (now,),
    ).fetchone()[0]
    invites = conn.execute(
        "SELECT COUNT(*) FROM invite_codes WHERE revoked_at IS NULL"
        " AND (expires_at IS NULL OR expires_at > ?) AND used_count < max_uses",
        (now,),
    ).fetchone()[0]
    scans = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    errors = conn.execute(
        "SELECT COUNT(*) FROM xui_sync_log WHERE ok = 0"
    ).fetchone()[0]
    return {
        "users": users,
        "blocked_users": blocked,
        "active_users_24h": active,
        "active_nodes": nodes,
        "usable_invites": invites,
        "scans": scans,
        "xui_errors": errors,
    }


def _hours_ago(hours: int) -> str:
    from datetime import datetime, timedelta, timezone

    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")
