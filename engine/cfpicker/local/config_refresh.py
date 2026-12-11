"""Atomic local config rotation with rollback.

The manager never edits a live profile in place.  A rotation operation moves
through explicit states, builds the next version in a staging pool, validates
that every :class:`ConnectionSpec` field survived unchanged, and only then
switches an atomic ``active.json`` pointer.  The previous version stays on disk
and in the local node pool, so a failed or interrupted rotation always leaves
the old configuration active.

Layout under the local picker root::

    refresh/operations/<operation_id>.json
    refresh/<pool_key>/active.json          {active, previous}
    refresh/<pool_key>/versions/vN.json
    staging/<operation_id>/                 staging pools for one operation

No server is contacted.  ``LocalPickerStore`` supplies the atomic writer, and
profiles are produced by the existing :class:`LocalProfileService`, which keeps
the identity (UUID/password) in :class:`ClientProfileStore` untouched.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid as uuid_module
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from ..clients.models import ClientProfile, now_iso
from ..clients.store import ClientProfileStore
from .connection_factory import LocalProfileError, LocalProfileService
from .pools import LocalNodePool, LocalPickerStore, PoolError, PoolPolicy, node_id
from .results import LocalPickerResult

SCHEMA_VERSION = 1
REFRESH_STATES = (
    "IDLE",
    "SCANNING",
    "PREPARING",
    "VALIDATING",
    "READY_TO_ACTIVATE",
    "ACTIVATING",
    "COMPLETED",
    "FAILED",
    "ROLLBACK",
)
TRANSITIONAL_STATES = {"SCANNING", "PREPARING", "VALIDATING", "READY_TO_ACTIVATE", "ACTIVATING"}
MODES = ("update", "full_rotation", "rollback")

_ALLOWED: dict[str, set[str]] = {
    "IDLE": {"SCANNING"},
    "SCANNING": {"PREPARING", "FAILED"},
    "PREPARING": {"VALIDATING", "FAILED"},
    "VALIDATING": {"READY_TO_ACTIVATE", "FAILED"},
    "READY_TO_ACTIVATE": {"ACTIVATING", "FAILED"},
    "ACTIVATING": {"COMPLETED", "FAILED"},
    "COMPLETED": {"ROLLBACK"},
    "FAILED": set(),
    "ROLLBACK": set(),
}


class RefreshError(RuntimeError):
    def __init__(self, message: str, *, kind: str = "invalid") -> None:
        self.kind = kind
        super().__init__(message)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


@dataclass
class RefreshOperation:
    operation_id: str
    profile_id: str
    protocol: str
    transports: list[str]
    mode: str
    state: str = "IDLE"
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)
    failure_reason: str = ""
    failure_kind: str = ""
    checks: list[dict[str, Any]] = field(default_factory=list)
    versions: dict[str, str] = field(default_factory=dict)
    previous: dict[str, str] = field(default_factory=dict)
    node_counts: dict[str, int] = field(default_factory=dict)
    result_count: int = 0
    staging_root: str = ""
    rolled_back_to: str = ""
    history: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RefreshOperation":
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{key: value for key, value in data.items() if key in known})

    @property
    def scope(self) -> list[str]:
        return [f"{self.profile_id}|{transport}" for transport in self.transports]


class LocalConfigRefreshManager:
    """Prepare -> validate -> activate a local configuration version."""

    def __init__(
        self,
        store: LocalPickerStore,
        profiles: ClientProfileStore,
        *,
        local_profiles: LocalProfileService | None = None,
        retention: int = 10,
    ) -> None:
        self.store = store
        self.profiles = profiles
        self.service = local_profiles or LocalProfileService(store, profiles)
        self.retention = max(0, int(retention))
        self._lock = threading.RLock()
        self._scope_locks: set[str] = set()
        for name in ("operations",):
            (store.root / "refresh" / name).mkdir(parents=True, exist_ok=True)
        (store.root / "staging").mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ files
    def _operations_dir(self) -> Path:
        return self.store.root / "refresh" / "operations"

    def _scope_dir(self, pool_key: str) -> Path:
        return self.store.root / "refresh" / pool_key

    def _operation_path(self, operation_id: str) -> Path:
        if not operation_id or any(ch not in "0123456789abcdef" for ch in operation_id):
            raise RefreshError("invalid operation id", kind="invalid_operation")
        return self._operations_dir() / f"{operation_id}.json"

    def _active_path(self, pool_key: str) -> Path:
        return self._scope_dir(pool_key) / "active.json"

    def _version_path(self, pool_key: str, version: str) -> Path:
        return self._scope_dir(pool_key) / "versions" / f"{version}.json"

    @staticmethod
    def _write_json(path: Path, document: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, path)

    def _save_operation(self, operation: RefreshOperation) -> None:
        operation.updated_at = now_iso()
        self._write_json(self._operation_path(operation.operation_id), operation.to_dict())

    def operation(self, operation_id: str) -> RefreshOperation:
        path = self._operation_path(operation_id)
        if not path.is_file():
            raise RefreshError("operation is not found", kind="unknown_operation")
        return RefreshOperation.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def operations(self, limit: int = 100) -> list[RefreshOperation]:
        rows: list[RefreshOperation] = []
        for path in sorted(self._operations_dir().glob("*.json"), key=lambda item: item.stat().st_mtime, reverse=True):
            try:
                rows.append(RefreshOperation.from_dict(json.loads(path.read_text(encoding="utf-8"))))
            except (OSError, ValueError):
                continue
            if len(rows) >= limit:
                break
        return rows

    # ---------------------------------------------------------------- helpers
    def _profile(self, profile_id: str) -> ClientProfile:
        try:
            return self.profiles.get(profile_id)
        except KeyError:
            raise RefreshError("profile is not stored locally", kind="unknown_profile") from None

    def _scope_key(self, profile: ClientProfile, transport: str) -> str:
        return self.store.pool_key(profile.profile_id, profile.protocol, transport)

    def _set_state(self, operation: RefreshOperation, state: str, *, note: str = "") -> None:
        if state not in REFRESH_STATES:
            raise RefreshError(f"unknown refresh state {state!r}", kind="invalid_state")
        if state not in _ALLOWED.get(operation.state, set()):
            raise RefreshError(
                f"cannot move operation from {operation.state} to {state}", kind="invalid_transition"
            )
        operation.state = state
        operation.history.append({"ts": now_iso(), "state": state, "note": note[:300]})
        self._save_operation(operation)

    def _fail(self, operation: RefreshOperation, message: str, *, kind: str) -> None:
        operation.failure_reason = message[:500]
        operation.failure_kind = kind
        try:
            self._set_state(operation, "FAILED", note=message)
        finally:
            self._release(operation)

    def _release(self, operation: RefreshOperation) -> None:
        with self._lock:
            for key in operation.scope:
                self._scope_locks.discard(key)

    def _acquire(self, operation: RefreshOperation) -> None:
        with self._lock:
            busy = [key for key in operation.scope if key in self._scope_locks]
            if busy:
                raise RefreshError("a rotation already runs for this pool", kind="rotation_in_progress")
            self._scope_locks.update(operation.scope)

    # ------------------------------------------------------------------ start
    def start(
        self,
        profile_id: str,
        *,
        transport: str | None = None,
        transports: Iterable[str] | None = None,
        mode: str = "update",
    ) -> RefreshOperation:
        if mode not in {"update", "full_rotation"}:
            raise RefreshError("mode must be update or full_rotation", kind="invalid_mode")
        profile = self._profile(profile_id)
        requested = (
            [str(item).lower() for item in transports]
            if transports is not None
            else [str(transport or profile.transport or "").lower()]
        )
        requested = list(dict.fromkeys(item for item in requested if item))
        if not requested:
            raise RefreshError("a transport is required", kind="missing_transport")
        for name in requested:
            if name != (profile.transport or "").lower():
                raise RefreshError(
                    "transport does not match the profile connection", kind="transport_mismatch"
                )
        operation = RefreshOperation(
            operation_id=uuid_module.uuid4().hex[:16],
            profile_id=profile.profile_id,
            protocol=profile.protocol,
            transports=requested,
            mode=mode,
            state="IDLE",
        )
        operation.history.append({"ts": now_iso(), "state": "IDLE", "note": "created"})
        self._save_operation(operation)
        try:
            self._acquire(operation)
            self._set_state(operation, "SCANNING", note=f"mode={mode}")
        except RefreshError:
            operation.state = "FAILED"
            operation.failure_kind = "rotation_in_progress"
            operation.failure_reason = "a rotation already runs for this pool"
            operation.history.append({"ts": now_iso(), "state": "FAILED", "note": operation.failure_reason})
            self._save_operation(operation)
            raise
        return operation

    # ---------------------------------------------------------------- prepare
    def prepare(
        self,
        operation_id: str,
        results: Iterable[LocalPickerResult],
        *,
        min_nodes: int = 1,
        failed_node_ids: Iterable[str] = (),
        expected_exit_ip: str | None = None,
        policy: PoolPolicy | None = None,
        verify_existing: Any = None,
    ) -> dict[str, str]:
        operation = self.operation(operation_id)
        if operation.state not in {"SCANNING", "PREPARING"}:
            raise RefreshError("operation is not accepting results", kind="invalid_transition")
        self._set_state(operation, "PREPARING")
        profile = self._profile(operation.profile_id)
        expected_exit_ip = expected_exit_ip or (
            str(profile.metadata.get("expected_exit_ip") or "") or None
        )
        failed = set(failed_node_ids)
        if verify_existing is not None:
            candidates: list[dict[str, Any]] = []
            for name in operation.transports:
                base = self.active_version(operation.profile_id, name) or {}
                candidates.extend(
                    {
                        "node_id": row.get("node_id"),
                        "ip": row.get("ip"),
                        "port": row.get("port"),
                        "transport": name,
                    }
                    for row in base.get("nodes") or []
                )
            failed.update(str(item) for item in (verify_existing(candidates) or []))
        new_results: list[LocalPickerResult] = []
        seen: dict[str, LocalPickerResult] = {}
        for result in results:
            if result.profile_id != operation.profile_id:
                continue
            if result.transport not in operation.transports:
                continue
            if not result.is_strict_pass(expected_exit_ip):
                continue
            key = f"{result.transport}|{result.ip}"
            if key in seen:
                continue
            seen[key] = result
            new_results.append(result)

        staging_root = self.store.root / "staging" / operation.operation_id
        staging = LocalPickerStore(staging_root)
        operation.staging_root = str(staging_root)

        versions: dict[str, str] = {}
        checks: list[dict[str, Any]] = []
        node_counts: dict[str, int] = {}
        merged_by_transport: dict[str, list[LocalPickerResult]] = {}
        for transport in operation.transports:
            merged: list[LocalPickerResult] = []
            if operation.mode == "update":
                base = self.active_version(operation.profile_id, transport) or {}
                for row in base.get("results") or []:
                    try:
                        previous = LocalPickerResult.from_dict(
                            row,
                            profile_id=operation.profile_id,
                            protocol=operation.protocol,
                            source="refresh-previous",
                            expected_exit_ip=expected_exit_ip,
                        )
                    except Exception:  # noqa: BLE001 - an unreadable old row is dropped, not guessed
                        continue
                    if not previous.is_strict_pass(expected_exit_ip):
                        continue
                    if node_id(operation.profile_id, operation.protocol, transport, previous.ip, previous.port) in failed:
                        continue
                    merged.append(previous)
            merged.extend(item for item in new_results if item.transport == transport)
            deduplicated: dict[str, LocalPickerResult] = {}
            for item in merged:
                deduplicated[item.ip] = item  # new results appended last win
            rows = sorted(deduplicated.values(), key=lambda item: item.ip)
            merged_by_transport[transport] = rows
            node_counts[transport] = len(rows)

            if len(rows) < min_nodes:
                checks.append(
                    {
                        "check": "min_nodes",
                        "transport": transport,
                        "ok": False,
                        "detail": f"{len(rows)} < {min_nodes}",
                    }
                )
                continue

            staging_pool = staging.pool(profile, transport=transport, policy=policy)
            pooled: list[str] = []
            for item in rows:
                try:
                    staging_pool.ingest(item)
                    pooled.append(node_id(operation.profile_id, operation.protocol, transport, item.ip, item.port))
                except PoolError as exc:
                    checks.append(
                        {
                            "check": "staging_ingest",
                            "transport": transport,
                            "ok": False,
                            "detail": f"{item.ip}: {exc.kind}",
                        }
                    )
            if len(pooled) != len(rows):
                continue
            checks.append(
                {
                    "check": "min_nodes",
                    "transport": transport,
                    "ok": True,
                    "detail": f"{len(rows)} >= {min_nodes}",
                }
            )
            checks.append(
                {
                    "check": "strict_pass",
                    "transport": transport,
                    "ok": True,
                    "detail": "every staged result passed is_confirmed_pass",
                }
            )
            versions[transport] = "__validating__"

        operation.checks = checks
        operation.node_counts = node_counts
        operation.result_count = len(new_results)
        self._save_operation(operation)
        if not versions:
            self._fail(operation, "not enough confirmed PASS to build a version", kind="insufficient_nodes")
            raise RefreshError("not enough confirmed PASS", kind="insufficient_nodes")

        self._set_state(operation, "VALIDATING", note=f"transports={sorted(versions)}")
        staging_service = LocalProfileService(staging, self.profiles)
        checks.extend(self._validate_versions(operation, profile, merged_by_transport, staging_service, versions))
        operation.checks = checks
        failed_checks = [item for item in checks if not item.get("ok")]
        if failed_checks:
            self._save_operation(operation)
            self._fail(
                operation,
                "new version failed validation: "
                + ", ".join(str(item.get("check")) for item in failed_checks),
                kind="validation_failed",
            )
            raise RefreshError("new version failed validation", kind="validation_failed")

        for transport in versions:
            version = self._write_version(
                operation, profile, transport, merged_by_transport[transport], staging
            )
            operation.versions[transport] = version["version"]
        operation.checks = checks
        self._set_state(operation, "READY_TO_ACTIVATE", note=f"versions={operation.versions}")
        return dict(operation.versions)

    def _validate_versions(
        self,
        operation: RefreshOperation,
        profile: ClientProfile,
        merged: dict[str, list[LocalPickerResult]],
        staging_service: LocalProfileService,
        versions: dict[str, str],
    ) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []
        try:
            identity = self.profiles.identity(profile.profile_id)
        except KeyError:
            identity = None
        if identity is None or not identity.value:
            checks.append({"check": "identity_preserved", "ok": False, "detail": "identity is missing"})
            return checks
        checks.append({"check": "identity_preserved", "ok": True, "detail": identity.kind})
        origin = profile.connection.to_dict()
        for transport in versions:
            for item in merged.get(transport, []):
                local_node_id = node_id(operation.profile_id, operation.protocol, transport, item.ip, item.port)
                try:
                    built, built_identity = staging_service.build(profile.profile_id, local_node_id, transport=transport)
                except LocalProfileError as exc:
                    checks.append(
                        {"check": "build", "transport": transport, "ip": item.ip, "ok": False, "detail": exc.kind}
                    )
                    continue
                if built_identity.value != identity.value:
                    checks.append(
                        {"check": "identity_preserved", "transport": transport, "ip": item.ip, "ok": False, "detail": "identity changed"}
                    )
                if built.connection.to_dict() != origin:
                    checks.append(
                        {"check": "connection_preserved", "transport": transport, "ip": item.ip, "ok": False, "detail": "ConnectionSpec changed"}
                    )
                if built.transport != transport or built.protocol != profile.protocol:
                    checks.append(
                        {"check": "transport_preserved", "transport": transport, "ip": item.ip, "ok": False, "detail": "transport changed"}
                    )
                if built.flow != profile.flow:
                    checks.append(
                        {"check": "flow_preserved", "transport": transport, "ip": item.ip, "ok": False, "detail": "flow changed"}
                    )
        transport_checks = [item for item in checks if item.get("ok") is False]
        if not transport_checks:
            checks.append(
                {"check": "connection_preserved", "ok": True, "detail": "every ConnectionSpec field matches the origin profile"}
            )
            checks.append(
                {"check": "validate", "ok": True, "detail": "URI and native outbound generated for every node"}
            )
        return checks

    def _write_version(
        self,
        operation: RefreshOperation,
        profile: ClientProfile,
        transport: str,
        rows: list[LocalPickerResult],
        staging: LocalPickerStore,
    ) -> dict[str, Any]:
        pool_key = self._scope_key(profile, transport)
        active = self._read_active(pool_key)
        previous = active.get("active") or ""
        versions_dir = self._scope_dir(pool_key) / "versions"
        existing: list[int] = []
        if versions_dir.exists():
            for path in versions_dir.glob("v*.json"):
                try:
                    existing.append(int(path.stem[1:]))
                except ValueError:
                    continue
        version_name = f"v{max(existing, default=0) + 1}"
        nodes = [
            {
                "node_id": node_id(operation.profile_id, operation.protocol, transport, item.ip, item.port),
                "ip": item.ip,
                "port": item.port,
                "result_id": item.result_id,
                "e2e_latency_ms": item.latencies.get("e2e_ms"),
                "colo": item.extra.get("colo") or item.stage2.get("colo"),
            }
            for item in rows
        ]
        document = {
            "schema_version": SCHEMA_VERSION,
            "version": version_name,
            "operation_id": operation.operation_id,
            "profile_id": operation.profile_id,
            "protocol": operation.protocol,
            "transport": transport,
            "mode": operation.mode,
            "created_at": now_iso(),
            "previous_version": previous,
            "nodes": nodes,
            "results": [item.to_dict() for item in rows],
            "checks": [dict(item) for item in operation.checks],
            "pool_key": pool_key,
            "staging_root": str(staging.root),
        }
        self._write_json(self._version_path(pool_key, version_name), document)
        return document

    # --------------------------------------------------------------- activate
    def activate(self, operation_id: str) -> dict[str, Any]:
        operation = self.operation(operation_id)
        if operation.state != "READY_TO_ACTIVATE":
            raise RefreshError("operation is not ready to activate", kind="invalid_transition")
        profile = self._profile(operation.profile_id)
        self._set_state(operation, "ACTIVATING")
        prepared: list[tuple[str, str, dict[str, Any]]] = []
        try:
            for transport, version_name in operation.versions.items():
                pool_key = self._scope_key(profile, transport)
                path = self._version_path(pool_key, version_name)
                if not path.is_file():
                    raise RefreshError("version file is missing", kind="missing_version")
                document = json.loads(path.read_text(encoding="utf-8"))
                if not document.get("nodes"):
                    raise RefreshError("version has no nodes", kind="empty_version")
                prepared.append((pool_key, transport, document))
            # Ingest first: the live pointer still names the old version, so an
            # interruption here only adds already-verified nodes.
            for _, transport, document in prepared:
                pool = self.store.pool(profile, transport=transport)
                for row in document.get("results") or []:
                    try:
                        result = LocalPickerResult.from_dict(
                            row,
                            profile_id=operation.profile_id,
                            protocol=operation.protocol,
                            source="refresh-activate",
                        )
                    except Exception as exc:  # noqa: BLE001 - abort activation, keep old
                        raise RefreshError(f"stored result is unreadable: {type(exc).__name__}", kind="invalid_version") from exc
                    pool.ingest(result)
            for pool_key, transport, document in prepared:
                previous = self._read_active(pool_key)
                pointer = {
                    "schema_version": SCHEMA_VERSION,
                    "active": document["version"],
                    "previous": previous.get("active") or document.get("previous_version") or "",
                    "operation_id": operation.operation_id,
                    "transport": transport,
                    "updated_at": now_iso(),
                }
                self._write_json(self._active_path(pool_key), pointer)
                operation.previous[transport] = pointer["previous"]
            self._set_state(operation, "COMPLETED", note=f"active={operation.versions}")
        except RefreshError as exc:
            self._fail(operation, str(exc), kind=exc.kind)
            raise
        except (OSError, ValueError, PoolError) as exc:
            self._fail(operation, f"activation failed: {type(exc).__name__}", kind="activation_failed")
            raise RefreshError("activation failed", kind="activation_failed") from exc
        self._release(operation)
        return {"operation_id": operation.operation_id, "versions": dict(operation.versions)}

    # --------------------------------------------------------------- rollback
    def rollback(self, profile_id: str, transport: str | None = None) -> RefreshOperation:
        profile = self._profile(profile_id)
        name = str(transport or profile.transport or "").lower()
        pool_key = self._scope_key(profile, name)
        operation = RefreshOperation(
            operation_id=uuid_module.uuid4().hex[:16],
            profile_id=profile.profile_id,
            protocol=profile.protocol,
            transports=[name],
            mode="rollback",
            state="IDLE",
        )
        operation.history.append({"ts": now_iso(), "state": "IDLE", "note": "rollback requested"})
        self._save_operation(operation)
        self._acquire(operation)
        try:
            pointer = self._read_active(pool_key)
            active = pointer.get("active") or ""
            previous = pointer.get("previous") or ""
            if not previous:
                raise RefreshError("no previous version to restore", kind="missing_previous")
            if not self._version_path(pool_key, previous).is_file():
                raise RefreshError("previous version file is missing", kind="missing_previous")
            restored = {
                "schema_version": SCHEMA_VERSION,
                "active": previous,
                "previous": active,
                "operation_id": operation.operation_id,
                "transport": name,
                "updated_at": now_iso(),
            }
            self._write_json(self._active_path(pool_key), restored)
            operation.rolled_back_to = previous
            operation.versions = {name: previous}
            operation.previous = {name: active}
            operation.state = "ROLLBACK"
            operation.history.append({"ts": now_iso(), "state": "ROLLBACK", "note": f"restored {previous}"})
            self._save_operation(operation)
            self._release(operation)
            return operation
        except RefreshError as exc:
            operation.state = "FAILED"
            operation.failure_kind = exc.kind
            operation.failure_reason = str(exc)
            operation.history.append({"ts": now_iso(), "state": "FAILED", "note": str(exc)})
            self._save_operation(operation)
            self._release(operation)
            raise

    # ---------------------------------------------------------------- queries
    def _read_active(self, pool_key: str) -> dict[str, Any]:
        path = self._active_path(pool_key)
        if not path.is_file():
            return {}
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return document if isinstance(document, dict) else {}

    def active_version(self, profile_id: str, transport: str | None = None) -> dict[str, Any] | None:
        profile = self._profile(profile_id)
        name = str(transport or profile.transport or "").lower()
        pool_key = self._scope_key(profile, name)
        pointer = self._read_active(pool_key)
        version = pointer.get("active")
        if not version:
            return None
        path = self._version_path(pool_key, version)
        if not path.is_file():
            return None
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        document["pool_key"] = pool_key
        return document

    def materialize(self, profile_id: str, transport: str | None = None) -> list[dict[str, Any]]:
        """Secret-free view of the active version, ready for the VPN engine."""
        version = self.active_version(profile_id, transport)
        if version is None:
            return []
        rows: list[dict[str, Any]] = []
        for node in version.get("nodes") or []:
            try:
                built, identity = self.service.build(
                    profile_id, str(node.get("node_id")), transport=transport
                )
            except LocalProfileError as exc:
                rows.append({"node_id": node.get("node_id"), "ok": False, "error": exc.kind})
                continue
            rows.append(
                {
                    "node_id": node.get("node_id"),
                    "ok": True,
                    "profile": built.to_dict(),
                    "identity": identity.public(),
                    "connection": built.connection.to_dict(),
                }
            )
        return rows

    # ---------------------------------------------------------------- recovery
    def recover(self) -> list[dict[str, Any]]:
        """Close operations left mid-flight by a crash; never touch a live pointer."""
        recovered: list[dict[str, Any]] = []
        for operation in self.operations(limit=1000):
            if operation.state not in TRANSITIONAL_STATES:
                continue
            operation.failure_kind = "interrupted"
            operation.failure_reason = "operation was interrupted before activation"
            operation.state = "FAILED"
            operation.history.append(
                {"ts": now_iso(), "state": "FAILED", "note": operation.failure_reason}
            )
            self._save_operation(operation)
            self._release(operation)
            recovered.append(
                {
                    "operation_id": operation.operation_id,
                    "profile_id": operation.profile_id,
                    "transports": list(operation.transports),
                    "state": operation.state,
                }
            )
        for path in sorted((self.store.root / "refresh").glob("*/active.json")):
            pool_key = path.parent.name
            pointer = self._read_active(pool_key)
            active = pointer.get("active")
            if not active or self._version_path(pool_key, str(active)).is_file():
                continue
            previous = pointer.get("previous")
            if previous and self._version_path(pool_key, str(previous)).is_file():
                pointer["active"] = previous
                pointer["previous"] = ""
                pointer["recovered_at"] = now_iso()
                self._write_json(path, pointer)
                recovered.append({"pool_key": pool_key, "state": "fell_back", "version": previous})
            else:
                recovered.append({"pool_key": pool_key, "state": "broken_pointer", "version": active})
        return recovered


__all__ = [
    "LocalConfigRefreshManager",
    "MODES",
    "REFRESH_STATES",
    "RefreshError",
    "RefreshOperation",
    "SCHEMA_VERSION",
    "TRANSITIONAL_STATES",
]
