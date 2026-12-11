"""Durable, append-only history of Source Manager operations.

The history is a JSON-lines file (one operation per line).  It deliberately
contains no secrets, URLs or local paths: entries are safe to show in the UI
and to attach to a bug report.  A corrupt line is skipped instead of breaking
the whole history, and the file is trimmed to the newest
:data:`DEFAULT_MAX_ENTRIES` entries so it cannot grow without bound.
"""

from __future__ import annotations

import json
import os
import re
import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .paths import app_data_dir

HISTORY_FILE_NAME = "history.jsonl"
DEFAULT_MAX_ENTRIES = 1000

PROVIDER_ADDED = "provider_added"
PROVIDER_EDITED = "provider_edited"
PROVIDER_ENABLED = "provider_enabled"
PROVIDER_DISABLED = "provider_disabled"
PROVIDER_DELETED = "provider_deleted"
UPDATE_STARTED = "update_started"
UPDATE_SUCCEEDED = "update_succeeded"
UPDATE_FAILED = "update_failed"
MERGE_COMPLETED = "merge_completed"
GENERATION_RESTORED = "generation_restored"
GENERATION_VERIFICATION_FAILED = "generation_verification_failed"
GENERATION_EXPORTED = "generation_exported"
CONFIG_IMPORTED = "config_imported"
CONFIG_EXPORTED = "config_exported"

ACTIONS = (
    PROVIDER_ADDED,
    PROVIDER_EDITED,
    PROVIDER_ENABLED,
    PROVIDER_DISABLED,
    PROVIDER_DELETED,
    UPDATE_STARTED,
    UPDATE_SUCCEEDED,
    UPDATE_FAILED,
    MERGE_COMPLETED,
    GENERATION_RESTORED,
    GENERATION_VERIFICATION_FAILED,
    GENERATION_EXPORTED,
    CONFIG_IMPORTED,
    CONFIG_EXPORTED,
)

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_FAILED_ACTIONS = {
    UPDATE_FAILED,
    GENERATION_VERIFICATION_FAILED,
}

_LOCK = threading.Lock()


def default_path() -> Path:
    return app_data_dir() / "sources" / HISTORY_FILE_NAME


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sanitize_detail(value: Any, *, limit: int = 300) -> str:
    """One line, no URLs/paths, bounded.

    Reuses the merge engine's scrubbing so a source URL (which may carry a
    token) or an absolute path never lands in the user-visible history.
    """
    if value is None:
        return ""
    from .sources.merge import safe_error_text

    text = value if isinstance(value, str) else str(value)
    text = safe_error_text(text, default="")
    # Authentication headers are not URLs, so the URL scrubber leaves them
    # alone; mask them explicitly before an entry reaches disk.
    text = re.sub(
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", "Bearer [secret]", text
    )
    text = re.sub(
        r"(?i)\b(api[_-]?token|access[_-]?token|subscription[_-]?token)"
        r"\s*[:=]\s*[^\s,;]+",
        r"\1=[secret]",
        text,
    )
    return text[:limit]


class SourceHistory:
    """Read/write access to one history file."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        self.path = Path(path) if path is not None else default_path()
        self.max_entries = max(1, int(max_entries))
        self._lock = _LOCK

    # ------------------------------------------------------------------ write
    def record(
        self,
        action: str,
        *,
        profile: str = "",
        provider_id: str | None = None,
        detail: str = "",
        status: str | None = None,
        **data: Any,
    ) -> dict[str, Any]:
        """Append one entry; returns exactly what was stored.

        Any I/O failure is swallowed: history must never break provider CRUD or
        a scan.  The UI learns about the failure through an empty history, not
        through a crashed scan.
        """
        entry: dict[str, Any] = {
            "ts": _now(),
            "action": str(action),
            "profile": str(profile or ""),
            "status": status
            or ("failed" if action in _FAILED_ACTIONS else "ok"),
        }
        if provider_id:
            entry["provider_id"] = str(provider_id)
        cleaned = sanitize_detail(detail)
        if cleaned:
            entry["detail"] = cleaned
        for key, value in data.items():
            if value is None:
                continue
            key = str(key)
            if isinstance(value, (int, float, bool)):
                entry[key] = value
            elif key == "sha256":
                # A SHA-256 is an integrity value, not a secret.  Keep the full
                # digest, but never write an arbitrary token in its place.
                text = str(value).strip()
                entry[key] = text.lower() if _SHA256_RE.match(text) else "[invalid-sha256]"
            else:
                entry[key] = sanitize_detail(value)
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
                # Windows cannot replace a file that is still open; trim only
                # after the append handle has been closed.
                self._trim_locked()
            except OSError:
                pass
        return entry

    def _trim_locked(self) -> None:
        try:
            size = self.path.stat().st_size
            lines = [
                line
                for line in self.path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        except OSError:
            return
        if len(lines) <= self.max_entries and size < 256 * 1024:
            return
        trimmed = lines[-self.max_entries :]
        temporary = self.path.with_name(
            f".{self.path.name}.{uuid.uuid4().hex}.tmp"
        )
        try:
            temporary.write_text("\n".join(trimmed) + "\n", encoding="utf-8")
            os.replace(temporary, self.path)
        except OSError:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    # ------------------------------------------------------------------- read
    @staticmethod
    def _matches(
        item: dict[str, Any],
        *,
        action: str | None,
        profile: str | None,
        provider_id: str | None,
        status: str | None,
        since: str | None,
        until: str | None,
    ) -> bool:
        if action is not None and item.get("action") != action:
            return False
        if profile is not None and item.get("profile") != profile:
            return False
        if provider_id is not None and item.get("provider_id") != provider_id:
            return False
        if status is not None and item.get("status") != status:
            return False
        stamp = str(item.get("ts") or "")
        if since is not None and stamp < since:
            return False
        if until is not None and stamp > until:
            return False
        return True

    def entries(
        self,
        limit: int | None = None,
        *,
        action: str | None = None,
        profile: str | None = None,
        provider_id: str | None = None,
        status: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> list[dict[str, Any]]:
        """Valid entries, oldest first, optionally filtered.

        The file is streamed line by line so a large journal never has to be
        materialised as one string; with ``limit`` only the newest matching
        entries are retained.  One corrupt line is skipped, not fatal.
        """
        if limit is not None and limit < 0:
            limit = None
        result: deque[dict[str, Any]] | list[dict[str, Any]]
        result = deque(maxlen=limit) if limit is not None else []
        try:
            handle = self.path.open("r", encoding="utf-8")
        except OSError:
            return []
        with handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(item, dict) or not item.get("action"):
                    continue
                if not self._matches(
                    item,
                    action=action,
                    profile=profile,
                    provider_id=provider_id,
                    status=status,
                    since=since,
                    until=until,
                ):
                    continue
                result.append(item)
        if limit == 0:
            return []
        return list(result)

    def recent(self, limit: int = 50, **filters: Any) -> list[dict[str, Any]]:
        """Newest first, for the UI; accepts the same filters as ``entries``."""
        if limit <= 0:
            return []
        return list(reversed(self.entries(limit=limit, **filters)))

    def last_for(
        self, provider_id: str, *, profile: str | None = None
    ) -> dict[str, Any] | None:
        for entry in reversed(
            self.entries(profile=profile, provider_id=provider_id)
        ):
            return entry
        return None


def history_for_profile(profile_id: str) -> SourceHistory:
    """Per-profile history when the profile has its own store, else global."""
    if profile_id:
        return SourceHistory(app_data_dir() / "profiles" / profile_id / "sources" / HISTORY_FILE_NAME)
    return SourceHistory(default_path())


__all__ = [
    "ACTIONS",
    "CONFIG_EXPORTED",
    "CONFIG_IMPORTED",
    "GENERATION_EXPORTED",
    "GENERATION_RESTORED",
    "GENERATION_VERIFICATION_FAILED",
    "MERGE_COMPLETED",
    "PROVIDER_ADDED",
    "PROVIDER_DELETED",
    "PROVIDER_DISABLED",
    "PROVIDER_EDITED",
    "PROVIDER_ENABLED",
    "SourceHistory",
    "UPDATE_FAILED",
    "UPDATE_STARTED",
    "UPDATE_SUCCEEDED",
    "default_path",
    "history_for_profile",
    "sanitize_detail",
]
