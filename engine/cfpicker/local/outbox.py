"""Durable outgoing queue for results that will be published in #21.12.11.

Nothing is sent from this module.  A result stays ``LOCAL_ONLY`` until the user
explicitly enables sync, is durable across restarts, and is partitioned by
``server_id``.  The idempotency key is stable for the same local result.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..clients.models import now_iso
from .pools import LocalPickerStore
from .results import LocalPickerResult

STATES = ("LOCAL_ONLY", "PENDING", "SYNCED", "FAILED")


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def idempotency_key(result: LocalPickerResult) -> str:
    material = json.dumps(
        {
            "profile_id": result.profile_id,
            "result_id": result.result_id,
            "protocol": result.protocol,
            "transport": result.transport,
            "ip": result.ip,
            "port": result.port,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:48]


@dataclass
class OutboxEntry:
    entry_id: str
    idempotency_key: str
    server_id: str
    profile_id: str
    result_id: str
    transport: str
    protocol: str
    ip: str
    port: int
    payload: dict[str, Any]
    state: str = "LOCAL_ONLY"
    attempts: int = 0
    max_attempts: int = 5
    last_error: str = ""
    last_error_kind: str = ""
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)
    next_attempt_at: str = ""
    synced_at: str = ""
    response: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OutboxEntry":
        known = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    def ready(self, now: datetime | None = None) -> bool:
        if self.state != "PENDING":
            return False
        next_at = _parse_time(self.next_attempt_at)
        return not next_at or next_at <= (now or datetime.now(timezone.utc))


class OutboxQueue:
    def __init__(self, store: LocalPickerStore | Path | str, server_id: str) -> None:
        self.server_id = str(server_id or "").strip()
        if not self.server_id:
            raise ValueError("server_id is required; queues are partitioned by server")
        if isinstance(store, LocalPickerStore):
            self.root = store.root
        else:
            self.root = Path(store)
        self.path = self.root / "outbox" / f"{_safe_name(self.server_id)}.json"
        self._lock = threading.RLock()
        self._document = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schema_version": 1, "server_id": self.server_id, "entries": []}
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # A damaged outbox is never discarded silently: keep the bad file
            # and start a new one next to it.
            try:
                self.path.replace(self.path.with_suffix(".corrupt.json"))
            except OSError:
                pass
            return {"schema_version": 1, "server_id": self.server_id, "entries": []}
        if not isinstance(document, dict):
            return {"schema_version": 1, "server_id": self.server_id, "entries": []}
        document["entries"] = [
            item for item in document.get("entries") or [] if isinstance(item, dict)
        ]
        document["server_id"] = self.server_id
        return document

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.tmp")
        temporary.write_text(
            json.dumps(self._document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        os.replace(temporary, self.path)

    # ------------------------------------------------------------------ enqueue
    def enqueue(self, result: LocalPickerResult, *, enabled: bool = False) -> OutboxEntry:
        key = idempotency_key(result)
        with self._lock:
            for row in self._document.get("entries") or []:
                if row.get("idempotency_key") == key:
                    entry = OutboxEntry.from_dict(row)
                    if enabled and entry.state == "LOCAL_ONLY":
                        entry.state = "PENDING"
                        entry.updated_at = now_iso()
                        self._replace(entry)
                    return entry
            entry = OutboxEntry(
                entry_id=key[:24],
                idempotency_key=key,
                server_id=self.server_id,
                profile_id=result.profile_id,
                result_id=result.result_id,
                transport=result.transport,
                protocol=result.protocol,
                ip=result.ip,
                port=result.port,
                payload=result.to_dict(),
                state="PENDING" if enabled else "LOCAL_ONLY",
            )
            self._document.setdefault("entries", []).append(entry.to_dict())
            self._save()
            return entry

    # ------------------------------------------------------------------ queries
    def entries(self, *, state: str | None = None) -> list[OutboxEntry]:
        entries = [OutboxEntry.from_dict(row) for row in self._document.get("entries") or []]
        if state:
            entries = [entry for entry in entries if entry.state == state]
        return sorted(entries, key=lambda item: item.created_at)

    def get(self, entry_id: str) -> OutboxEntry | None:
        for entry in self.entries():
            if entry.entry_id == entry_id:
                return entry
        return None

    def ready(self, now: datetime | None = None) -> list[OutboxEntry]:
        return [entry for entry in self.entries(state="PENDING") if entry.ready(now)]

    def stats(self) -> dict[str, int]:
        result = {state: 0 for state in STATES}
        for entry in self.entries():
            result[entry.state] = result.get(entry.state, 0) + 1
        return result

    # ------------------------------------------------------------------ updates
    def _replace(self, entry: OutboxEntry) -> None:
        rows = self._document.setdefault("entries", [])
        for index, row in enumerate(rows):
            if row.get("entry_id") == entry.entry_id:
                rows[index] = entry.to_dict()
                break
        else:
            rows.append(entry.to_dict())
        self._save()

    def enable(self, entry_id: str) -> OutboxEntry | None:
        entry = self.get(entry_id)
        if entry is None:
            return None
        if entry.state in {"LOCAL_ONLY", "FAILED"}:
            entry.state = "PENDING"
            entry.last_error = ""
            entry.next_attempt_at = ""
            entry.updated_at = now_iso()
            self._replace(entry)
        return entry

    def mark_synced(self, entry_id: str, response: dict[str, Any] | None = None) -> OutboxEntry | None:
        entry = self.get(entry_id)
        if entry is None:
            return None
        entry.state = "SYNCED"
        entry.synced_at = now_iso()
        entry.updated_at = entry.synced_at
        entry.response = dict(response or {})
        entry.last_error = ""
        self._replace(entry)
        return entry

    def mark_failed(
        self,
        entry_id: str,
        error: str,
        *,
        kind: str = "server",
        retryable: bool = True,
        now: datetime | None = None,
    ) -> OutboxEntry | None:
        entry = self.get(entry_id)
        if entry is None:
            return None
        moment = now or datetime.now(timezone.utc)
        entry.attempts += 1
        entry.last_error = (error or "")[:500]
        entry.last_error_kind = kind[:40]
        entry.updated_at = moment.isoformat(timespec="seconds")
        if retryable and entry.attempts < entry.max_attempts:
            entry.state = "PENDING"
            delay = min(3600, 2 ** entry.attempts * 30)
            entry.next_attempt_at = (moment + timedelta(seconds=delay)).isoformat(timespec="seconds")
        else:
            entry.state = "FAILED"
            entry.next_attempt_at = ""
        self._replace(entry)
        return entry

    def retry(self, entry_id: str) -> OutboxEntry | None:
        entry = self.get(entry_id)
        if entry is None:
            return None
        entry.state = "PENDING"
        entry.next_attempt_at = ""
        entry.last_error = ""
        entry.updated_at = now_iso()
        self._replace(entry)
        return entry

    def pending_count(self) -> int:
        return len(self.entries(state="PENDING"))


def _safe_name(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in value)[:80] or "server"


__all__ = ["OutboxEntry", "OutboxQueue", "STATES", "idempotency_key"]
