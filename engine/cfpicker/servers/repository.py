"""Server-scoped JSON/JSONL repositories.

There is no global client/subscription/pool/scan store.  Constructing a
repository requires the server id, every write stamps that id, and payloads for
another server are refused.  This is the only persistence used by the server
layer; existing scanner data is not modified.
"""

from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .errors import ServerRegistryError


_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()


def _repository_lock(root: Path) -> threading.RLock:
    key = str(root)
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(key, threading.RLock())


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _atomic(path: Path, payload: Any) -> None:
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


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        raise ServerRegistryError(f"cannot read {path.name}: {exc}") from None


def _stamp(items: Iterable[dict[str, Any]], server_id: str) -> list[dict[str, Any]]:
    result = []
    for item in items:
        if not isinstance(item, dict):
            raise ServerRegistryError("server data entries must be objects")
        existing = str(item.get("server_id") or "")
        if existing and existing != server_id:
            raise ServerRegistryError(
                f"refusing to write data for {existing} into server {server_id}"
            )
        clean = dict(item)
        clean["server_id"] = server_id
        result.append(clean)
    return result


class ServerDataRepository:
    def __init__(self, server_id: str, server_dir: Path | str) -> None:
        if not server_id or "/" in server_id or "\\" in server_id or ".." in server_id:
            raise ServerRegistryError("invalid server id")
        self.server_id = server_id
        self.server_dir = Path(server_dir)
        self.root = self.server_dir / "data"
        self._lock = _repository_lock(self.root)

    def _path(self, name: str) -> Path:
        if "/" in name or "\\" in name or ".." in name:
            raise ServerRegistryError("invalid server data file")
        return self.root / name

    def _assert(self, payload: dict[str, Any]) -> dict[str, Any]:
        existing = str(payload.get("server_id") or "")
        if existing and existing != self.server_id:
            raise ServerRegistryError("data belongs to another server")
        result = dict(payload)
        result["server_id"] = self.server_id
        return result

    # ---------------------------------------------------------------- documents
    def get_document(self, name: str, default: Any) -> Any:
        with self._lock:
            return _read_json(self._path(name), default)

    def put_document(self, name: str, payload: Any) -> None:
        with self._lock:
            if isinstance(payload, dict):
                payload = self._assert(payload)
            _atomic(self._path(name), payload)

    # ------------------------------------------------------------------ settings
    def settings(self) -> dict[str, Any]:
        value = self.get_document("settings.json", {})
        return value if isinstance(value, dict) else {}

    def save_settings(self, settings: dict[str, Any]) -> dict[str, Any]:
        clean = self._assert(
            {k: v for k, v in settings.items() if k != "server_id"}
        )
        clean["updated_at"] = _now()
        self.put_document("settings.json", clean)
        return clean

    # --------------------------------------------------------------- collections
    def _list(self, name: str) -> list[dict[str, Any]]:
        value = self.get_document(name, [])
        return value if isinstance(value, list) else []

    def _replace(self, name: str, items: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        payload = _stamp(items, self.server_id)
        self.put_document(name, payload)
        return payload

    def clients(self) -> list[dict[str, Any]]:
        return self._list("clients.json")

    def replace_clients(self, clients: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        with self._lock:
            return self._replace("clients.json", clients)

    def subscriptions(self) -> list[dict[str, Any]]:
        return self._list("subscriptions.json")

    def replace_subscriptions(
        self, subscriptions: Iterable[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        with self._lock:
            return self._replace("subscriptions.json", subscriptions)

    def pool(self) -> dict[str, Any]:
        value = self.get_document("pool.json", {})
        return value if isinstance(value, dict) else {}

    def save_pool(self, pool: dict[str, Any]) -> dict[str, Any]:
        clean = self._assert({k: v for k, v in pool.items() if k != "server_id"})
        clean["updated_at"] = _now()
        self.put_document("pool.json", clean)
        return clean

    def backups(self) -> list[dict[str, Any]]:
        return self._list("backups.json")

    def replace_backups(self, backups: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        with self._lock:
            return self._replace("backups.json", backups)

    def health(self) -> dict[str, Any]:
        value = self.get_document("health.json", {})
        return value if isinstance(value, dict) else {}

    def save_health(self, health: dict[str, Any]) -> dict[str, Any]:
        clean = self._assert({k: v for k, v in health.items() if k != "server_id"})
        clean["checked_at"] = clean.get("checked_at") or _now()
        self.put_document("health.json", clean)
        return clean

    # --------------------------------------------------------------------- scans
    def scans(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            path = self._path("scans.jsonl")
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except OSError:
                return []
            result: list[dict[str, Any]] = []
            for line in lines[-max(0, limit) :]:
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict) and item.get("server_id") == self.server_id:
                    result.append(item)
            return result

    def append_scan(self, scan: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            clean = self._assert({k: v for k, v in scan.items() if k != "server_id"})
            clean.setdefault("recorded_at", _now())
            path = self._path("scans.jsonl")
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(clean, ensure_ascii=False) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            return clean

    # ----------------------------------------------------------------- operations
    def operations(self, *, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            path = self._path("operations.jsonl")
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except OSError:
                return []
            result = []
            for line in lines[-max(0, limit) :]:
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict) and item.get("server_id") == self.server_id:
                    result.append(item)
            return result

    def append_operation(self, operation: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            clean = self._assert(
                {k: v for k, v in operation.items() if k != "server_id"}
            )
            path = self._path("operations.jsonl")
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(clean, ensure_ascii=False) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            return clean

    # --------------------------------------------------------------------- export
    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "server_id": self.server_id,
                "settings": self.settings(),
                "clients": self.clients(),
                "subscriptions": self.subscriptions(),
                "pool": self.pool(),
                "backups": self.backups(),
                "health": self.health(),
                "scans": self.scans(),
                "operations": self.operations(),
            }


__all__ = ["ServerDataRepository"]
