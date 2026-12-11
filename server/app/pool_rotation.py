"""Server-side pool rotation against the existing repositories and serializer.

The new pool is staged and checked in memory before any row changes.  Activation
is one SQLite transaction: new nodes are upserted, previously active nodes are
marked ``expired`` (never deleted), and a version record keeps the old snapshot
for rollback.

Identity rules are structural here: ``users.vless_uuid`` and ``user_tokens`` are
never written, so UUIDs and subscription tokens stay valid and old subscription
URLs keep serving the currently active pool.

Production is refused by construction: both the explicit ``environment`` and
``Settings.environment`` must be ``"test"``.
"""

from __future__ import annotations

import json
import sqlite3
import uuid as uuid_module
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from cfpicker.local.results import LocalPickerResult

from . import repositories as repo
from .config import Settings
from .db import Database
from .subscription import build_subscription, specs


class PoolRotationError(RuntimeError):
    def __init__(self, message: str, *, kind: str = "invalid") -> None:
        self.kind = kind
        super().__init__(message)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _expires_at(settings: Settings, now: str | None = None) -> str:
    moment = datetime.fromisoformat(now) if now else datetime.now(timezone.utc)
    return (moment + timedelta(hours=settings.node_ttl_hours)).isoformat(timespec="seconds")


@dataclass
class TransportDecision:
    transport: str
    applied: bool = False
    reason: str = ""
    node_count: int = 0
    previous_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "transport": self.transport,
            "applied": self.applied,
            "reason": self.reason,
            "node_count": self.node_count,
            "previous_count": self.previous_count,
        }


@dataclass
class PoolRotationOutcome:
    operation_id: str
    user_id: str
    state: str
    mode: str
    created_at: str
    transports: dict[str, TransportDecision] = field(default_factory=dict)
    checked: int = 0
    confirmed: int = 0
    version: str = ""
    previous_version: str = ""
    reason: str = ""

    @property
    def applied_transports(self) -> list[str]:
        return [name for name, decision in self.transports.items() if decision.applied]

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "user_id": self.user_id,
            "state": self.state,
            "mode": self.mode,
            "created_at": self.created_at,
            "checked": self.checked,
            "confirmed": self.confirmed,
            "version": self.version,
            "previous_version": self.previous_version,
            "reason": self.reason,
            "transports": {name: item.to_dict() for name, item in self.transports.items()},
        }


class ServerPoolRotator:
    """Rotate one device's server pool without touching identity or tokens."""

    def __init__(self, db: Database, settings: Settings, *, environment: str = "test") -> None:
        if environment != "test" or settings.environment != "test":
            raise PoolRotationError(
                "server pool rotation is restricted to an isolated test environment",
                kind="production_forbidden",
            )
        self.db = db
        self.settings = settings
        self.root = Path(settings.db_path).parent / "pool-rotations"

    # ------------------------------------------------------------------ files
    def _version_path(self, user_id: str, transport: str) -> Path:
        return self.root / _safe(user_id) / f"{transport}.json"

    def _load_versions(self, user_id: str, transport: str) -> dict[str, Any]:
        path = self._version_path(user_id, transport)
        if not path.is_file():
            return {"user_id": user_id, "transport": transport, "versions": []}
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"user_id": user_id, "transport": transport, "versions": []}
        if not isinstance(document, dict) or not isinstance(document.get("versions"), list):
            return {"user_id": user_id, "transport": transport, "versions": []}
        return document

    def _save_versions(self, user_id: str, transport: str, document: dict[str, Any]) -> None:
        path = self._version_path(user_id, transport)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporary.replace(path)

    # -------------------------------------------------------------- connection
    def _nodes(self, conn: sqlite3.Connection, user_id: str, transport: str) -> list[dict[str, Any]]:
        return repo.list_nodes(conn, user_id, transport=transport, include_expired=False, limit=1000)

    def render_subscription(
        self, conn: sqlite3.Connection, user_id: str, *, nodes: list[dict[str, Any]] | None = None
    ) -> tuple[str, list[dict[str, Any]]]:
        user = repo.get_user(conn, user_id)
        if not user:
            raise PoolRotationError("user does not exist", kind="unknown_user")
        active = nodes if nodes is not None else repo.list_nodes(conn, user_id, limit=1000)
        sub_settings = repo.get_subscription_settings(conn, user_id)
        return build_subscription(user, active, sub_settings, self.settings)

    # ----------------------------------------------------------------- rotate
    def rotate(
        self,
        user_id: str,
        results: Iterable[LocalPickerResult],
        *,
        transports: Iterable[str] | None = None,
        min_nodes: int = 1,
        mode: str = "full_rotation",
        expected_exit_ip: str | None = None,
    ) -> PoolRotationOutcome:
        if mode not in {"update", "full_rotation"}:
            raise PoolRotationError("mode must be update or full_rotation", kind="invalid_mode")
        if min_nodes < 0:
            raise PoolRotationError("min_nodes must be >= 0", kind="invalid")
        specs_map = specs(self.settings)
        requested = [str(item).lower() for item in (transports or specs_map.keys())]
        requested = list(dict.fromkeys(requested))
        for name in requested:
            if name not in specs_map:
                raise PoolRotationError(f"unsupported transport {name!r}", kind="unsupported_transport")

        operation = PoolRotationOutcome(
            operation_id=uuid_module.uuid4().hex[:16],
            user_id=user_id,
            state="preparing",
            mode=mode,
            created_at=_now(),
        )
        conn = self.db.connect()
        try:
            user = repo.get_user(conn, user_id)
            if not user:
                raise PoolRotationError("user does not exist", kind="unknown_user")
            rows = list(results)
            operation.checked = len(rows)
            staged: dict[str, list[dict[str, Any]]] = {}
            for result in rows:
                if not isinstance(result, LocalPickerResult):
                    raise PoolRotationError("results must be LocalPickerResult", kind="invalid_result")
                if result.transport not in requested:
                    continue
                if not result.is_strict_pass(expected_exit_ip):
                    continue
                staged.setdefault(result.transport, []).append(
                    {
                        "transport": result.transport,
                        "ip": result.ip,
                        "port": specs_map[result.transport].port,
                        "latency_ms": result.latencies.get("e2e_ms"),
                        "colo": result.extra.get("colo") or result.stage2.get("colo"),
                    }
                )
            operation.confirmed = sum(len(items) for items in staged.values())
            if not staged:
                operation.state = "failed"
                operation.reason = "no strict PASS results"
                for name in requested:
                    operation.transports[name] = TransportDecision(name, reason="no strict PASS results")
                return operation

            decisions: dict[str, TransportDecision] = {}
            versions: dict[str, dict[str, Any]] = {}
            prepare_for: list[str] = []
            for name in requested:
                items = _dedupe(staged.get(name) or [])
                current = self._nodes(conn, user_id, name)
                decision = TransportDecision(
                    transport=name, node_count=len(items), previous_count=len(current)
                )
                if len(items) < min_nodes:
                    decision.reason = f"insufficient nodes: {len(items)} < {min_nodes}"
                    decisions[name] = decision
                    continue
                decisions[name] = decision
                versions[name] = {
                    "items": items,
                    "previous": [_node_row(row) for row in current],
                }
                prepare_for.append(name)
            operation.transports = decisions
            if not prepare_for:
                operation.state = "failed"
                operation.reason = "insufficient confirmed nodes for every transport"
                return operation

            # Validate the future subscription before changing any row.
            preview = repo.list_nodes(conn, user_id, include_expired=False, limit=1000)
            for name in prepare_for:
                preview = [row for row in preview if row.get("transport") != name] + versions[name]["items"]
            try:
                uris, used = self.render_subscription(conn, user_id, nodes=preview)
            except PoolRotationError:
                raise
            except Exception as exc:  # noqa: BLE001 - report, never half-apply
                operation.state = "failed"
                operation.reason = f"subscription generation failed: {type(exc).__name__}"
                raise PoolRotationError(operation.reason, kind="subscription_failed") from exc
            used_transports = {str(row.get("transport")) for row in used}
            for name in list(prepare_for):
                if name not in used_transports:
                    decisions[name].reason = "subscription preview has no node for this transport"
                    decisions[name].applied = False
                    prepare_for.remove(name)
            if not prepare_for:
                operation.state = "failed"
                operation.reason = "subscription generation produced no nodes"
                return operation
            if not uris:
                operation.state = "failed"
                operation.reason = "subscription generation produced no URIs"
                return operation

            operation.version = f"v{self._next_version(user_id, requested)}"
            now = _now()
            expires = _expires_at(self.settings, now)
            try:
                with self.db.tx() as tx:
                    for name in prepare_for:
                        self._activate_transport(
                            tx,
                            user_id=user_id,
                            transport=name,
                            items=versions[name]["items"],
                            expires_at=expires,
                            now=now,
                        )
            except Exception as exc:  # noqa: BLE001 - report the typed failure, old pool is intact
                operation.state = "failed"
                operation.reason = f"activation failed: {type(exc).__name__}"
                for name in prepare_for:
                    operation.transports[name].applied = False
                    operation.transports[name].reason = operation.reason
                raise PoolRotationError(operation.reason, kind="activation_failed") from exc

            # Persist version records only after the transaction committed.
            for name in prepare_for:
                document = self._load_versions(user_id, name)
                if not document.get("versions"):
                    # The pre-rotation pool is version v0 so rollback always has
                    # something to restore even on the very first rotation.
                    document["versions"].append(
                        {
                            "version": "v0",
                            "operation_id": operation.operation_id,
                            "created_at": now,
                            "mode": "baseline",
                            "uuid": user["vless_uuid"],
                            "previous": [],
                            "applied": versions[name]["previous"],
                        }
                    )
                document["versions"].append(
                    {
                        "version": operation.version,
                        "operation_id": operation.operation_id,
                        "created_at": now,
                        "mode": mode,
                        "uuid": user["vless_uuid"],
                        "previous": versions[name]["previous"],
                        "applied": versions[name]["items"],
                    }
                )
                document["active"] = operation.version
                document["updated_at"] = now
                self._save_versions(user_id, name, document)
                operation.transports[name].applied = True
                operation.transports[name].reason = "activated"
            applied = len(operation.applied_transports)
            operation.state = "completed" if applied == len(requested) else "partial"
            if operation.state == "partial":
                operation.reason = "one or more transports kept their previous pool"
            return operation
        finally:
            conn.close()

    def _next_version(self, user_id: str, transports: Iterable[str]) -> int:
        highest = 0
        for name in transports:
            for record in self._load_versions(user_id, name).get("versions") or []:
                raw = str(record.get("version") or "")
                if raw.startswith("v"):
                    try:
                        highest = max(highest, int(raw[1:]))
                    except ValueError:
                        continue
        return highest + 1

    def _activate_transport(
        self,
        conn: sqlite3.Connection,
        *,
        user_id: str,
        transport: str,
        items: list[dict[str, Any]],
        expires_at: str,
        now: str,
    ) -> None:
        keep = {item["ip"] for item in items}
        for item in items:
            repo.upsert_node(
                conn,
                user_id=user_id,
                transport=transport,
                ip=item["ip"],
                port=int(item["port"]),
                latency_ms=item.get("latency_ms"),
                colo=item.get("colo"),
                expires_at=expires_at,
                source="rotation",
            )
        existing = conn.execute(
            "SELECT ip FROM user_nodes WHERE user_id = ? AND transport = ? AND status = 'active'",
            (user_id, transport),
        ).fetchall()
        for row in existing:
            if row["ip"] in keep:
                continue
            conn.execute(
                "UPDATE user_nodes SET status = 'expired', last_checked_at = ?"
                " WHERE user_id = ? AND transport = ? AND ip = ?",
                (now, user_id, transport, row["ip"]),
            )

    # --------------------------------------------------------------- rollback
    def rollback(self, user_id: str, transport: str) -> dict[str, Any]:
        document = self._load_versions(user_id, transport)
        versions = document.get("versions") or []
        if len(versions) < 2:
            raise PoolRotationError("no previous pool version to restore", kind="missing_previous")
        latest = versions[-1]
        previous = versions[-2]
        now = _now()
        expires = _expires_at(self.settings, now)
        conn = self.db.connect()
        try:
            user = repo.get_user(conn, user_id)
            if not user:
                raise PoolRotationError("user does not exist", kind="unknown_user")
            with self.db.tx() as tx:
                keep = {item["ip"] for item in previous.get("applied") or []}
                for item in previous.get("applied") or []:
                    repo.upsert_node(
                        tx,
                        user_id=user_id,
                        transport=transport,
                        ip=item["ip"],
                        port=int(item["port"]),
                        latency_ms=item.get("latency_ms"),
                        colo=item.get("colo"),
                        expires_at=expires,
                        source="rollback",
                    )
                for row in tx.execute(
                    "SELECT ip FROM user_nodes WHERE user_id = ? AND transport = ? AND status = 'active'",
                    (user_id, transport),
                ).fetchall():
                    if row["ip"] in keep:
                        continue
                    tx.execute(
                        "UPDATE user_nodes SET status = 'expired', last_checked_at = ?"
                        " WHERE user_id = ? AND transport = ? AND ip = ?",
                        (now, user_id, transport, row["ip"]),
                    )
            restored = {
                "operation_id": uuid_module.uuid4().hex[:16],
                "user_id": user_id,
                "transport": transport,
                "state": "rollback",
                "restored_version": previous.get("version"),
                "discarded_version": latest.get("version"),
                "uuid": user["vless_uuid"],
                "created_at": now,
                "nodes": previous.get("applied") or [],
            }
            document["versions"].append(restored)
            document["active"] = previous.get("version")
            document["updated_at"] = now
            self._save_versions(user_id, transport, document)
            return restored
        finally:
            conn.close()


def _node_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "transport": row.get("transport"),
        "ip": row.get("ip"),
        "port": row.get("port"),
        "latency_ms": row.get("latency_ms"),
        "colo": row.get("colo"),
    }


def _dedupe(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for item in items:
        seen[str(item.get("ip"))] = item
    return sorted(seen.values(), key=lambda item: (item.get("latency_ms") is None, item.get("latency_ms") or 0))


def _safe(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in value)[:80] or "user"


__all__ = [
    "PoolRotationError",
    "PoolRotationOutcome",
    "ServerPoolRotator",
    "TransportDecision",
]
