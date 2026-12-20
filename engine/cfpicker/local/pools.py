"""Local node pools, independent from any server subscription.

Pools are namespaced by ``(profile_id, protocol, transport)``: the same IP on
WS and XHTTP is two records, and two profiles never share nodes.  Every change
is appended to a per-pool history file; metadata is written atomically.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from ..clients.models import ClientProfile, now_iso
from .results import LocalPickerResult

SCHEMA_VERSION = 1
STATES = ("active", "quarantined", "excluded", "expired")


class PoolError(RuntimeError):
    def __init__(self, message: str, *, kind: str = "invalid") -> None:
        self.kind = kind
        super().__init__(message)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


@dataclass(frozen=True)
class PoolPolicy:
    ttl_hours: float = 48.0
    quarantine_after: int = 3
    retention_days: float = 30.0
    max_nodes: int = 0

    def __post_init__(self) -> None:
        if self.ttl_hours <= 0:
            raise ValueError("ttl_hours must be positive")
        if self.quarantine_after < 1:
            raise ValueError("quarantine_after must be at least 1")
        if self.retention_days <= 0:
            raise ValueError("retention_days must be positive")
        if self.max_nodes < 0:
            raise ValueError("max_nodes must be >= 0")


@dataclass
class LocalNode:
    node_id: str
    profile_id: str
    protocol: str
    transport: str
    ip: str
    port: int
    state: str = "active"
    rating: int = 0
    latency_ms: float | None = None
    tls_latency_ms: float | None = None
    e2e_latency_ms: float | None = None
    exit_ip: str | None = None
    colo: str | None = None
    result_id: str = ""
    fingerprint: str = ""
    successes: int = 1
    failures: int = 0
    consecutive_failures: int = 0
    last_success_at: str = ""
    last_checked_at: str = ""
    added_at: str = ""
    updated_at: str = ""
    expires_at: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LocalNode":
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    def is_expired(self, now: datetime | None = None) -> bool:
        expires = _parse_time(self.expires_at)
        return bool(expires and (now or datetime.now(timezone.utc)) >= expires)

    def usable(self, now: datetime | None = None) -> bool:
        return self.state == "active" and not self.is_expired(now)


def node_id(profile_id: str, protocol: str, transport: str, ip: str, port: int) -> str:
    material = f"{profile_id}|{protocol}|{transport}|{ip}|{port}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def _rating(latency: float | None, successes: int, failures: int) -> int:
    if latency is None:
        return 40
    score = 100.0 - min(float(latency), 1000.0) / 10.0
    total = max(1, successes + failures)
    score *= successes / total
    return max(0, min(100, round(score)))


class LocalPickerStore:
    """Local data root shared by pools, outbox and diagnostic history."""

    def __init__(self, root: Path | str | None = None) -> None:
        self.root = Path(root) if root else self.default_root()
        self.root.mkdir(parents=True, exist_ok=True)
        for name in ("pools", "history", "outbox", "results"):
            (self.root / name).mkdir(exist_ok=True)
        self._lock = threading.RLock()
        self._manifest = self._load_manifest()

    @staticmethod
    def default_root() -> Path:
        override = os.environ.get("CFP_LOCAL_PICKER_DIR")
        if override:
            return Path(override)
        from ..paths import app_data_dir

        return app_data_dir() / "local-picker"

    # --------------------------------------------------------------- manifest
    def _manifest_path(self) -> Path:
        return self.root / "manifest.json"

    def _load_manifest(self) -> dict[str, Any]:
        path = self._manifest_path()
        if path.exists():
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise PoolError("local picker manifest is unreadable", kind="corrupt") from exc
            if isinstance(document, dict):
                version = int(document.get("schema_version") or 0)
                if version < SCHEMA_VERSION:
                    document["schema_version"] = SCHEMA_VERSION
                    document.setdefault("created_at", now_iso())
                    document.setdefault("migrated_at", now_iso())
                    self._write_json(path, document)
                return document
        document = {
            "schema_version": SCHEMA_VERSION,
            "created_at": now_iso(),
            "migrated_at": "",
        }
        self._write_json(path, document)
        return document

    @staticmethod
    def _write_json(path: Path, document: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.write_text(
            json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        os.replace(temporary, path)

    # ------------------------------------------------------------------- pools
    @staticmethod
    def pool_key(profile_id: str, protocol: str, transport: str) -> str:
        material = f"{profile_id}|{protocol}|{transport}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]

    def pool(
        self,
        profile: ClientProfile,
        *,
        transport: str | None = None,
        protocol: str | None = None,
        policy: PoolPolicy | None = None,
    ) -> "LocalNodePool":
        transport = (transport or profile.transport or "tcp").lower()
        protocol = (protocol or profile.protocol or "vless").lower()
        if not profile.profile_id:
            raise PoolError("pool requires a saved profile_id", kind="missing_profile")
        return LocalNodePool(
            store=self,
            profile_id=profile.profile_id,
            protocol=protocol,
            transport=transport,
            port=profile.port,
            policy=policy,
        )

    def pool_metadata(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for path in sorted((self.root / "pools").glob("*.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            rows.append(
                {
                    "key": path.stem,
                    "profile_id": document.get("profile_id"),
                    "protocol": document.get("protocol"),
                    "transport": document.get("transport"),
                    "nodes": len(document.get("nodes") or []),
                    "updated_at": document.get("updated_at"),
                }
            )
        return rows

    # -------------------------------------------------------------- diagnostics
    def append_history(self, pool_key: str, entry: dict[str, Any]) -> None:
        path = self.root / "history" / f"{pool_key}.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def read_history(self, pool_key: str, limit: int = 200) -> list[dict[str, Any]]:
        path = self.root / "history" / f"{pool_key}.jsonl"
        if not path.exists():
            return []
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        rows: list[dict[str, Any]] = []
        for line in lines[-max(0, int(limit)):]:
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                rows.append(item)
        return rows

    def record_result(self, result: LocalPickerResult, *, status: str, detail: str = "") -> None:
        self.append_history(
            self.pool_key(result.profile_id, result.protocol, result.transport),
            {
                "ts": now_iso(),
                "action": "result",
                "status": status,
                "detail": detail,
                "result_id": result.result_id,
                "ip": result.ip,
                "port": result.port,
                "transport": result.transport,
                "profile_id": result.profile_id,
                "strict_pass": result.e2e_ok,
                "diagnostics": list(result.diagnostics),
            },
        )

    # ------------------------------------------------------------------ backup
    def backup(self, destination: Path | str | None = None) -> Path:
        with self._lock:
            backups = self.root / "backups"
            backups.mkdir(exist_ok=True)
            target = Path(destination) if destination else backups / f"local-picker-{now_iso().replace(':', '')}.zip"
            target.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                for path in sorted(self.root.rglob("*")):
                    if not path.is_file() or backups in path.parents:
                        continue
                    archive.write(path, path.relative_to(self.root).as_posix())
            return target

    def restore(self, archive_path: Path | str, *, merge: bool = False) -> int:
        source = Path(archive_path)
        if not source.is_file():
            raise PoolError("backup file not found", kind="missing_backup")
        with zipfile.ZipFile(source) as archive:
            names = [name for name in archive.namelist() if not name.startswith("backups/")]
            if "manifest.json" not in names:
                raise PoolError("backup has no manifest", kind="corrupt_backup")
            if not merge:
                for directory in ("pools", "history", "outbox", "results"):
                    shutil.rmtree(self.root / directory, ignore_errors=True)
                    (self.root / directory).mkdir(exist_ok=True)
            for name in names:
                if "/../" in name or name.startswith("/") or "\\" in name:
                    continue
                target = self.root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(name))
        self._manifest = self._load_manifest()
        return len(list((self.root / "pools").glob("*.json")))

    # --------------------------------------------------------------- retention
    def prune(self, *, policy: PoolPolicy | None = None, now: datetime | None = None) -> dict[str, int]:
        policy = policy or PoolPolicy()
        moment = now or datetime.now(timezone.utc)
        removed = history_lines = expired = 0
        cutoff = moment - timedelta(days=policy.retention_days)
        for path in sorted((self.root / "pools").glob("*.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            nodes = document.get("nodes") if isinstance(document.get("nodes"), list) else []
            kept: list[dict[str, Any]] = []
            for node in nodes:
                if not isinstance(node, dict):
                    continue
                expires = _parse_time(node.get("expires_at"))
                updated = _parse_time(node.get("updated_at")) or expires
                if expires and expires < cutoff:
                    removed += 1
                    continue
                if node.get("state") == "active" and expires and expires <= moment:
                    node["state"] = "expired"
                    node["updated_at"] = _iso(moment)
                    expired += 1
                kept.append(node)
            document["nodes"] = kept
            document["updated_at"] = _iso(moment)
            self._write_json(path, document)

        for path in sorted((self.root / "history").glob("*.jsonl")):
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            kept_lines = []
            for line in lines:
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                when = _parse_time(item.get("ts") if isinstance(item, dict) else None)
                if when and when < cutoff:
                    history_lines += 1
                    continue
                kept_lines.append(line)
            if len(kept_lines) != len(lines):
                path.write_text("\n".join(kept_lines) + ("\n" if kept_lines else ""), encoding="utf-8")
        return {"removed_nodes": removed, "expired_nodes": expired, "removed_history": history_lines}


class LocalNodePool:
    """One ``(profile, protocol, transport)`` pool."""

    def __init__(
        self,
        *,
        store: LocalPickerStore,
        profile_id: str,
        protocol: str,
        transport: str,
        port: Any = None,
        policy: PoolPolicy | None = None,
    ) -> None:
        self.store = store
        self.profile_id = profile_id
        self.protocol = protocol.lower()
        self.transport = transport.lower()
        self.port = port
        self.policy = policy or PoolPolicy()
        self.key = store.pool_key(profile_id, self.protocol, self.transport)
        self.path = store.root / "pools" / f"{self.key}.json"
        self._lock = threading.RLock()
        self._document = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {
                "schema_version": SCHEMA_VERSION,
                "profile_id": self.profile_id,
                "protocol": self.protocol,
                "transport": self.transport,
                "nodes": [],
                "updated_at": now_iso(),
            }
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PoolError("pool file is corrupted", kind="corrupt") from exc
        if not isinstance(document, dict):
            raise PoolError("pool file is malformed", kind="corrupt")
        nodes = document.get("nodes")
        document["nodes"] = [node for node in nodes if isinstance(node, dict)] if isinstance(nodes, list) else []
        document.setdefault("schema_version", SCHEMA_VERSION)
        document["profile_id"] = self.profile_id
        document["protocol"] = self.protocol
        document["transport"] = self.transport
        return document

    def _save(self) -> None:
        self._document["updated_at"] = now_iso()
        self.store._write_json(self.path, self._document)

    def _history(self, action: str, node_id_value: str, **fields: Any) -> None:
        entry = {
            "ts": now_iso(),
            "action": action,
            "node_id": node_id_value,
            "profile_id": self.profile_id,
            "transport": self.transport,
            **fields,
        }
        self.store.append_history(self.key, entry)

    # ------------------------------------------------------------------ nodes
    def nodes(self, *, state: str | None = None, include_expired: bool = False) -> list[LocalNode]:
        now = datetime.now(timezone.utc)
        result: list[LocalNode] = []
        for row in self._document.get("nodes") or []:
            node = LocalNode.from_dict(row)
            if state != "expired" and not include_expired and (
                node.state == "expired" or (node.state == "active" and node.is_expired(now))
            ):
                continue
            if state and node.state != state:
                continue
            result.append(node)
        return sorted(result, key=lambda item: (-item.rating, item.e2e_latency_ms is None, item.e2e_latency_ms or 0.0, item.node_id))

    def get(self, node_id_value: str) -> LocalNode | None:
        for row in self._document.get("nodes") or []:
            if row.get("node_id") == node_id_value:
                return LocalNode.from_dict(row)
        return None

    def best(self, *, state: str = "active") -> LocalNode | None:
        nodes = [node for node in self.nodes(state=state) if node.usable()]
        return nodes[0] if nodes else None

    def usable_nodes(self) -> list[LocalNode]:
        return [node for node in self.nodes(state="active") if node.usable()]

    # ---------------------------------------------------------------- ingestion
    def ingest(self, result: LocalPickerResult, *, now: datetime | None = None) -> dict[str, Any]:
        """Admit one strict PASS; never trusts a missing/ambiguous flag."""
        moment = now or datetime.now(timezone.utc)
        if result.profile_id != self.profile_id:
            raise PoolError("result belongs to another profile", kind="profile_mismatch")
        if result.protocol != self.protocol or result.transport != self.transport:
            raise PoolError("result protocol/transport does not match the pool", kind="transport_mismatch")
        if self.port not in (None, "") and int(result.port) != int(self.port):
            raise PoolError("result port does not match the connection", kind="port_mismatch")
        if not result.is_strict_pass():
            self._history(
                "rejected",
                node_id(self.profile_id, self.protocol, self.transport, result.ip, result.port),
                result_id=result.result_id,
                reason="not_strict_pass",
                diagnostics="; ".join(str(item.get("kind", "")) for item in result.diagnostics),
            )
            raise PoolError("result is not a confirmed strict PASS", kind="not_strict_pass")

        identity = node_id(self.profile_id, self.protocol, self.transport, result.ip, result.port)
        with self._lock:
            rows = self._document["nodes"]
            existing = next((row for row in rows if row.get("node_id") == identity), None)
            now_text = _iso(moment)
            expires = _iso(moment + timedelta(hours=self.policy.ttl_hours))
            latency = result.latencies.get("e2e_ms")
            if latency is None:
                latency = result.latencies.get("tls_ms")
            if existing is None:
                node = LocalNode(
                    node_id=identity,
                    profile_id=self.profile_id,
                    protocol=self.protocol,
                    transport=self.transport,
                    ip=result.ip,
                    port=result.port,
                    state="active",
                    rating=_rating(latency, 1, 0),
                    latency_ms=result.latencies.get("stage1_ms"),
                    tls_latency_ms=result.latencies.get("tls_ms"),
                    e2e_latency_ms=result.latencies.get("e2e_ms"),
                    exit_ip=result.exit_ip,
                    colo=result.extra.get("colo") or result.stage2.get("colo"),
                    result_id=result.result_id,
                    fingerprint=str(result.check_params.get("fingerprint") or ""),
                    successes=1,
                    last_success_at=now_text,
                    last_checked_at=now_text,
                    added_at=now_text,
                    updated_at=now_text,
                    expires_at=expires,
                    extra=dict(result.extra),
                )
                rows.append(node.to_dict())
                action = "added"
            else:
                node = LocalNode.from_dict(existing)
                previous_state = node.state
                node.state = "active"
                node.successes += 1
                node.consecutive_failures = 0
                node.rating = _rating(latency, node.successes, node.failures)
                node.latency_ms = result.latencies.get("stage1_ms")
                node.tls_latency_ms = result.latencies.get("tls_ms")
                node.e2e_latency_ms = result.latencies.get("e2e_ms")
                node.exit_ip = result.exit_ip
                node.colo = result.extra.get("colo") or result.stage2.get("colo")
                node.result_id = result.result_id
                node.fingerprint = str(result.check_params.get("fingerprint") or node.fingerprint)
                node.last_success_at = now_text
                node.last_checked_at = now_text
                node.updated_at = now_text
                node.expires_at = expires
                node.extra = dict(result.extra)
                rows[rows.index(existing)] = node.to_dict()
                action = "recovered" if previous_state in {"quarantined", "expired"} else "updated"
            if self.policy.max_nodes:
                self._trim()
            self._save()
            self._history(
                action,
                identity,
                result_id=result.result_id,
                ip=node.ip,
                port=node.port,
                e2e_latency_ms=node.e2e_latency_ms,
                state=node.state,
            )
            return {"action": action, "node_id": identity, "state": node.state}

    def _trim(self) -> None:
        rows = self._document.get("nodes") or []
        active = sorted(
            rows,
            key=lambda row: (
                row.get("state") != "active",
                -(float(row.get("rating") or 0)),
                float(row.get("e2e_latency_ms") or 1e9),
            ),
        )
        keep = set(id(row) for row in active[: self.policy.max_nodes])
        self._document["nodes"] = [row for row in rows if id(row) in keep]

    def record_failure(self, node_id_value: str, reason: str = "", *, now: datetime | None = None) -> LocalNode | None:
        moment = now or datetime.now(timezone.utc)
        with self._lock:
            rows = self._document["nodes"]
            existing = next((row for row in rows if row.get("node_id") == node_id_value), None)
            if existing is None:
                return None
            node = LocalNode.from_dict(existing)
            node.failures += 1
            node.consecutive_failures += 1
            node.last_checked_at = _iso(moment)
            node.updated_at = _iso(moment)
            node.rating = _rating(node.e2e_latency_ms, node.successes, node.failures)
            if node.consecutive_failures >= self.policy.quarantine_after:
                node.state = "quarantined"
                node.rating = 0
            rows[rows.index(existing)] = node.to_dict()
            self._save()
            self._history(
                "quarantined" if node.state == "quarantined" else "failure",
                node_id_value,
                reason=reason[:200],
                failures=node.failures,
                state=node.state,
            )
            return node

    def mark_watch(
        self,
        ip: str,
        *,
        ok: bool,
        latency_ms: float | None = None,
        reason: str = "",
    ) -> LocalNode | None:
        """Mark of the background watch (a TLS check, not a full scan).

        A success refreshes the address and brings it back to active: the
        watch keeps the pool alive between scans.  One miss only records the
        check, so a busy line never drains the pool by itself.
        """
        wanted = str(ip or "").strip().lower()
        if not wanted:
            return None
        moment = datetime.now(timezone.utc)
        with self._lock:
            rows = self._document["nodes"]
            existing = next(
                (
                    row
                    for row in rows
                    if str(row.get("ip") or "").strip().lower() == wanted
                ),
                None,
            )
            if existing is None:
                return None
            node = LocalNode.from_dict(existing)
            node.last_checked_at = _iso(moment)
            node.updated_at = _iso(moment)
            if ok:
                node.state = "active"
                node.successes += 1
                node.consecutive_failures = 0
                node.last_success_at = _iso(moment)
                if latency_ms is not None:
                    node.tls_latency_ms = float(latency_ms)
                    node.latency_ms = float(latency_ms)
                node.rating = _rating(
                    node.e2e_latency_ms or latency_ms, node.successes, node.failures
                )
            else:
                extra = dict(node.extra or {})
                extra["watch_error"] = str(reason or "")[:120]
                node.extra = extra
            rows[rows.index(existing)] = node.to_dict()
            self._save()
            self._history(
                "watch-ok" if ok else "watch-miss",
                node.node_id,
                ip=node.ip,
                state=node.state,
                reason=str(reason or "")[:200],
            )
            return node

    def quarantine(self, node_id_value: str, reason: str = "manual") -> LocalNode | None:
        return self._set_state(node_id_value, "quarantined", reason)

    def exclude(self, node_id_value: str, reason: str = "manual") -> LocalNode | None:
        return self._set_state(node_id_value, "excluded", reason)

    def restore(self, node_id_value: str, reason: str = "manual") -> LocalNode | None:
        return self._set_state(node_id_value, "active", reason)

    def _set_state(self, node_id_value: str, state: str, reason: str) -> LocalNode | None:
        if state not in STATES:
            raise PoolError("unknown node state", kind="invalid_state")
        with self._lock:
            rows = self._document["nodes"]
            existing = next((row for row in rows if row.get("node_id") == node_id_value), None)
            if existing is None:
                return None
            node = LocalNode.from_dict(existing)
            node.state = state
            node.updated_at = now_iso()
            if state == "active":
                node.consecutive_failures = 0
                node.rating = _rating(node.e2e_latency_ms, node.successes, node.failures)
            elif state == "excluded":
                node.rating = 0
            rows[rows.index(existing)] = node.to_dict()
            self._save()
            self._history(state, node_id_value, reason=reason[:200])
            return node

    def history(self, limit: int = 200) -> list[dict[str, Any]]:
        return self.store.read_history(self.key, limit=limit)


__all__ = [
    "LocalNode",
    "LocalNodePool",
    "LocalPickerStore",
    "PoolError",
    "PoolPolicy",
    "SCHEMA_VERSION",
    "STATES",
    "node_id",
]
