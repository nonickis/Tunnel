"""Atomic registry of independent VPS records.

Layout::

    <appdata>/servers/index.json          ids + active pointer
    <appdata>/servers/<server_id>/
        server.json                       public metadata, no credentials
        credentials.enc                   DPAPI/file-permission secret store
        data/                             server-scoped repository
        known_hosts.json                  trusted host keys
        operations/                       operation history

The index contains only the active id and record ids.  A corrupt or missing
``server.json`` is reported for that one server and never hides other VPS.  All
mutations are serialised and every document is replaced atomically.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .credentials import ServerCredentialStore, SSHCredentials
from .errors import (
    DuplicateServerEndpoint,
    ServerNotFound,
    ServerRegistryError,
    ServerValidationError,
)
from .models import ServerRecord, now_iso, normalize_host

INDEX_NAME = "index.json"
SCHEMA_VERSION = 1


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


class ServerRegistry:
    def __init__(self, root: Path | str | None = None) -> None:
        from ..paths import app_data_dir

        self.root = Path(root) if root is not None else app_data_dir() / "servers"
        self.index_path = self.root / INDEX_NAME
        self.credentials = ServerCredentialStore(self.root)
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ index
    def _read_index(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.index_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"schema_version": SCHEMA_VERSION, "active": "", "servers": []}
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            raise ServerRegistryError(f"cannot read server registry: {exc}") from None
        if not isinstance(raw, dict) or not isinstance(raw.get("servers"), list):
            raise ServerRegistryError("server registry is malformed")
        active = raw.get("active", "")
        ids = [str(item) for item in raw["servers"] if str(item)]
        if active and active not in ids:
            active = ""
        return {
            "schema_version": SCHEMA_VERSION,
            "active": active,
            "servers": sorted(set(ids)),
        }

    def _write_index(self, index: dict[str, Any]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self._check_index_paths(index)
        _atomic_json(
            self.index_path,
            {
                "schema_version": SCHEMA_VERSION,
                "active": str(index.get("active") or ""),
                "servers": list(index.get("servers") or []),
            },
        )

    def _check_index_paths(self, index: dict[str, Any]) -> None:
        for server_id in index.get("servers") or []:
            self.server_dir(server_id)

    def server_dir(self, server_id: str) -> Path:
        if (
            not server_id
            or "/" in server_id
            or "\\" in server_id
            or ".." in server_id
            or not all(ch in "0123456789abcdef" for ch in server_id)
        ):
            raise ServerRegistryError("invalid server id")
        return self.root / server_id

    def _record_path(self, server_id: str) -> Path:
        return self.server_dir(server_id) / "server.json"

    def _ensure_dir(self, server_id: str) -> Path:
        path = self.server_dir(server_id)
        path.mkdir(parents=True, exist_ok=True)
        return path

    # ------------------------------------------------------------------ reads
    def _load_record(self, server_id: str) -> ServerRecord:
        if not server_id or not all(ch in "0123456789abcdef" for ch in server_id):
            raise ServerNotFound(f"server {server_id!r} not found")
        path = self._record_path(server_id)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ServerNotFound(f"server {server_id!r} not found") from None
        except (OSError, ValueError) as exc:
            raise ServerRegistryError(f"cannot read server {server_id}: {exc}") from None
        try:
            return ServerRecord.from_dict(data)
        except ValueError as exc:
            raise ServerRegistryError(f"server {server_id} is invalid: {exc}") from None

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            index = self._read_index()
            result: list[dict[str, Any]] = []
            for server_id in index["servers"]:
                item = {
                    "server_id": server_id,
                    "name": server_id,
                    "host": "",
                    "port": 22,
                    "status": "unknown",
                    "agent_status": "unknown",
                    "os": "",
                    "last_connected_at": "",
                    "last_health_check": "",
                    "active": server_id == index.get("active"),
                    "error": None,
                }
                try:
                    record = self._load_record(server_id)
                except ServerRegistryError as exc:
                    item["error"] = str(exc)
                else:
                    item.update(
                        {
                            "name": record.name,
                            "host": record.host,
                            "port": record.port,
                            "status": record.status,
                            "agent_status": record.agent_status,
                            "os": f"{record.os_name} {record.os_version}".strip(),
                            "last_connected_at": record.last_connected_at,
                            "last_health_check": record.last_health_check,
                        }
                    )
                result.append(item)
            result.sort(key=lambda entry: str(entry["name"]).casefold())
            return result

    def get(self, server_id: str) -> ServerRecord:
        with self._lock:
            return self._load_record(server_id)

    def active_id(self) -> str:
        with self._lock:
            return str(self._read_index().get("active") or "")

    def active(self) -> ServerRecord | None:
        server_id = self.active_id()
        return self.get(server_id) if server_id else None

    def find_endpoint(self, host: str, port: int) -> list[ServerRecord]:
        """Every readable card whose normalized host:port equals this one.

        Read-only and lock-protected; a broken card is skipped instead of
        hiding the others or raising from a lookup.
        """
        target = (normalize_host(host), int(port))
        with self._lock:
            index = self._read_index()
            found: list[ServerRecord] = []
            for server_id in index["servers"]:
                try:
                    record = self._load_record(server_id)
                except ServerRegistryError:
                    continue
                if record.endpoint == target:
                    found.append(record)
            return sorted(found, key=lambda record: record.created_at)

    def validate(self, record: ServerRecord | None = None, **fields: Any) -> list[str]:
        candidate = record
        if candidate is None:
            try:
                candidate = ServerRecord(server_id="", **fields)
            except TypeError as exc:
                return [str(exc)]
        issues = candidate.validate()
        if not candidate.server_id:
            issues.append("server_id is required")
        return issues

    # ------------------------------------------------------------------ write
    def add(
        self,
        record: ServerRecord,
        credentials: SSHCredentials | None = None,
        *,
        allow_duplicate: bool = False,
    ) -> ServerRecord:
        with self._lock:
            record.server_id = record.server_id or uuid.uuid4().hex
            record.credential_ref = record.credential_ref or record.server_id
            record.host = normalize_host(record.host)
            issues = self.validate(record)
            if issues:
                raise ServerValidationError(issues)
            index = self._read_index()
            if record.server_id in index["servers"]:
                raise ServerRegistryError("server id already exists")
            # Checked under the same lock as the insert, so two concurrent adds
            # of one endpoint cannot both succeed.
            duplicate = None
            for server_id in index["servers"]:
                try:
                    candidate = self._load_record(server_id)
                except ServerRegistryError:
                    continue
                if candidate.endpoint == record.endpoint:
                    duplicate = candidate
                    break
            if duplicate is not None:
                if not allow_duplicate:
                    raise DuplicateServerEndpoint(duplicate, record.host, record.port)
                record.metadata = {
                    **dict(record.metadata),
                    "duplicate_endpoint_profile": True,
                    "endpoint_shared_with": duplicate.server_id,
                }
            directory = self._ensure_dir(record.server_id)
            try:
                if credentials is not None and record.auth_method != "agent":
                    self.credentials.save(record.credential_ref, credentials)
                _atomic_json(self._record_path(record.server_id), record.to_dict())
                index["servers"].append(record.server_id)
                index["servers"] = sorted(set(index["servers"]))
                if not index.get("active"):
                    index["active"] = record.server_id
                self._write_index(index)
            except BaseException:
                shutil.rmtree(directory, ignore_errors=True)
                raise
            return record

    def update(
        self,
        server_id: str,
        changes: dict[str, Any],
        *,
        credentials: SSHCredentials | None = None,
    ) -> ServerRecord:
        with self._lock:
            record = self._load_record(server_id)
            old_credential_ref = record.credential_ref
            allowed = {
                "name",
                "host",
                "port",
                "username",
                "auth_method",
                "credential_ref",
                "metadata",
                "capabilities",
            }
            for key, value in changes.items():
                if key in allowed:
                    setattr(record, key, value)
            record.host = normalize_host(record.host)
            record.updated_at = now_iso()
            issues = self.validate(record)
            if issues:
                raise ServerValidationError(issues)
            if credentials is not None:
                if record.auth_method == "agent":
                    raise ServerValidationError(["agent auth does not use stored credentials"])
                self.credentials.save(record.credential_ref, credentials)
            _atomic_json(self._record_path(server_id), record.to_dict())
            if old_credential_ref and old_credential_ref != record.credential_ref:
                # Do not delete a reference that a different server may use.
                still_used = False
                for item in self._read_index()["servers"]:
                    if item == server_id:
                        continue
                    try:
                        if self._load_record(item).credential_ref == old_credential_ref:
                            still_used = True
                            break
                    except ServerRegistryError:
                        continue
                if not still_used:
                    self.credentials.delete(old_credential_ref)
            return record

    def rename(self, server_id: str, name: str) -> ServerRecord:
        return self.update(server_id, {"name": name})

    def update_runtime(self, server_id: str, fields: dict[str, Any]) -> ServerRecord:
        """Persist connection/discovery-derived fields under the registry lock."""
        with self._lock:
            record = self._load_record(server_id)
            for key, value in fields.items():
                if key in {
                    "status",
                    "last_connected_at",
                    "last_health_check",
                    "agent_status",
                    "agent_version",
                    "hostname",
                    "os_name",
                    "os_version",
                    "architecture",
                    "kernel",
                    "cpu_count",
                    "memory_total",
                    "disk_total",
                    "public_ip",
                    "uptime",
                    "capabilities",
                    "metadata",
                }:
                    setattr(record, key, value)
            record.updated_at = now_iso()
            issues = record.validate()
            if issues:
                raise ServerValidationError(issues)
            _atomic_json(self._record_path(server_id), record.to_dict())
            return record

    def set_active(self, server_id: str) -> ServerRecord:
        with self._lock:
            record = self._load_record(server_id)
            index = self._read_index()
            if server_id not in index["servers"]:
                raise ServerNotFound(f"server {server_id!r} not found")
            index["active"] = server_id
            self._write_index(index)
            return record

    def clear_active(self) -> None:
        with self._lock:
            index = self._read_index()
            index["active"] = ""
            self._write_index(index)

    def remove(self, server_id: str, *, allow_active: bool = False) -> None:
        """Remove local metadata only; never touch the remote VPS."""
        with self._lock:
            index = self._read_index()
            if server_id not in index["servers"]:
                raise ServerNotFound(f"server {server_id!r} not found")
            if index.get("active") == server_id and not allow_active:
                raise ServerRegistryError(
                    "switch to another server before removing the active server"
                )
            record = self._load_record(server_id)
            trash_id = f"{server_id}-{uuid.uuid4().hex[:8]}"
            trash = self.root / "trash" / trash_id
            trash.parent.mkdir(parents=True, exist_ok=True)
            moved = False
            try:
                os.replace(self.server_dir(server_id), trash)
                moved = True
                index["servers"] = [item for item in index["servers"] if item != server_id]
                if index.get("active") == server_id:
                    index["active"] = ""
                self._write_index(index)
            except BaseException:
                if moved and trash.exists() and not self.server_dir(server_id).exists():
                    os.replace(trash, self.server_dir(server_id))
                raise
            _atomic_json(
                trash / "deleted.json",
                {
                    "server_id": server_id,
                    "name": record.name,
                    "deleted_at": now_iso(),
                    "remote_untouched": True,
                },
            )

    def list_trash(self) -> list[dict[str, Any]]:
        root = self.root / "trash"
        if not root.is_dir():
            return []
        result = []
        for path in root.iterdir():
            if not path.is_dir():
                continue
            try:
                meta = json.loads((path / "deleted.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                meta = {}
            result.append(
                {
                    "trash_id": path.name,
                    "server_id": meta.get("server_id") or path.name.split("-", 1)[0],
                    "name": meta.get("name") or path.name,
                    "deleted_at": meta.get("deleted_at") or "",
                }
            )
        return sorted(result, key=lambda item: item["deleted_at"], reverse=True)

    def restore(self, trash_id: str) -> ServerRecord:
        if not trash_id or "/" in trash_id or "\\" in trash_id or ".." in trash_id:
            raise ServerRegistryError("invalid trash id")
        with self._lock:
            source = self.root / "trash" / trash_id
            try:
                meta = json.loads((source / "deleted.json").read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ServerRegistryError(f"cannot restore server: {exc}") from None
            server_id = str(meta.get("server_id") or "")
            self.server_dir(server_id)
            index = self._read_index()
            if server_id in index["servers"] or self.server_dir(server_id).exists():
                raise ServerRegistryError("server already exists; cannot restore")
            record = ServerRecord.from_dict(
                json.loads((source / "server.json").read_text(encoding="utf-8"))
            )
            os.replace(source, self.server_dir(server_id))
            index["servers"].append(server_id)
            index["servers"] = sorted(set(index["servers"]))
            if not index.get("active"):
                index["active"] = server_id
            self._write_index(index)
            return record

    # ------------------------------------------------------------ import/export
    def export_config(self) -> dict[str, Any]:
        """Public config only: no credentials, host keys or cached client data."""
        with self._lock:
            index = self._read_index()
            servers = []
            for server_id in index["servers"]:
                try:
                    servers.append(self._load_record(server_id).to_public())
                except ServerRegistryError:
                    continue
            return {
                "schema_version": SCHEMA_VERSION,
                "exported_at": now_iso(),
                "active": index.get("active") or "",
                "servers": servers,
            }

    def export_file(self, target: Path | str) -> Path:
        path = Path(target)
        _atomic_json(path, self.export_config())
        return path

    def import_config(self, document: Any, *, activate_first: bool = False) -> list[ServerRecord]:
        if not isinstance(document, dict) or not isinstance(document.get("servers"), list):
            raise ServerRegistryError("server config must contain a servers list")
        imported: list[ServerRecord] = []
        try:
            for item in document["servers"]:
                if not isinstance(item, dict):
                    raise ServerRegistryError("each server entry must be an object")
                clean = dict(item)
                clean.pop("server_id", None)
                for key in ("password", "private_key", "passphrase", "secrets"):
                    if key in clean:
                        raise ServerRegistryError("server config must not contain credentials")
                clean["server_id"] = uuid.uuid4().hex
                # Imported records never point at another local server's secrets.
                clean["credential_ref"] = clean["server_id"]
                clean["status"] = "unknown"
                clean["agent_status"] = "unknown"
                clean["last_connected_at"] = ""
                clean["last_health_check"] = ""
                record = ServerRecord.from_dict(clean)
                imported.append(self.add(record))
        except BaseException:
            for record in imported:
                try:
                    self.remove(record.server_id, allow_active=True)
                except ServerRegistryError:
                    pass
            raise
        if activate_first and imported:
            self.set_active(imported[0].server_id)
        return imported

    def import_file(self, source: Path | str, *, max_bytes: int = 512 * 1024) -> list[ServerRecord]:
        path = Path(source)
        try:
            if path.stat().st_size > max_bytes:
                raise ServerRegistryError("server config file is too large")
            document = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise ServerRegistryError(f"cannot read server config: {exc}") from None
        except ValueError as exc:
            raise ServerRegistryError(f"server config is not valid JSON: {exc}") from None
        return self.import_config(document)


__all__ = ["INDEX_NAME", "SCHEMA_VERSION", "ServerRegistry"]
