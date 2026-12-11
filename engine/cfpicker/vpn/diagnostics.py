"""Engine diagnostics: bounded, secret-free evidence of what happened.

Every entry passes through a :class:`~.redact.Redactor` seeded with the active
identity's secrets, so a UUID or password cannot reach a log file, the GUI or a
support bundle even when Xray prints it in an error message.
"""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from .redact import MASK, Redactor, looks_secret_key

LEVELS = ("debug", "info", "warning", "error", "critical")
DEFAULT_LIMIT = 500


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class DiagnosticEntry:
    level: str
    kind: str
    message: str
    at: str
    fields: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "kind": self.kind,
            "message": self.message,
            "at": self.at,
            "fields": dict(self.fields),
        }


class EngineDiagnostics:
    """Ring buffer of events plus a structured report."""

    def __init__(
        self,
        *,
        limit: int = DEFAULT_LIMIT,
        redactor: Redactor | None = None,
        clock: Callable[[], str] = _now,
    ) -> None:
        self._entries: deque[DiagnosticEntry] = deque(maxlen=max(10, int(limit)))
        self._lock = threading.RLock()
        self._redactor = redactor or Redactor()
        self._clock = clock
        self._counters: dict[str, int] = {}
        self._last_error: dict[str, Any] = {}

    # ------------------------------------------------------------------ secrets
    def register_secrets(self, values: Iterable[str]) -> None:
        self._redactor.extend(values)

    @property
    def redactor(self) -> Redactor:
        return self._redactor

    # ------------------------------------------------------------------ events
    def record(
        self,
        level: str,
        kind: str,
        message: str,
        **fields: Any,
    ) -> DiagnosticEntry:
        level_name = level if level in LEVELS else "info"
        safe_fields: dict[str, Any] = {}
        for key, value in fields.items():
            if key in {"kind", "level", "message"}:
                # Never shadow the positional arguments of this method.
                key = f"{key}_value"
            if looks_secret_key(key):
                safe_fields[str(key)] = MASK
            else:
                safe_fields[str(key)] = self._redactor.structure(value)
        entry = DiagnosticEntry(
            level=level_name,
            kind=str(kind or "event"),
            message=self._redactor.text(message)[:800],
            at=self._clock(),
            fields=safe_fields,
        )
        with self._lock:
            self._entries.append(entry)
            self._counters[entry.kind] = self._counters.get(entry.kind, 0) + 1
            if level_name in {"error", "critical"}:
                self._last_error = entry.to_dict()
        return entry

    def debug(self, kind: str, message: str, **fields: Any) -> DiagnosticEntry:
        return self.record("debug", kind, message, **fields)

    def info(self, kind: str, message: str, **fields: Any) -> DiagnosticEntry:
        return self.record("info", kind, message, **fields)

    def warning(self, kind: str, message: str, **fields: Any) -> DiagnosticEntry:
        return self.record("warning", kind, message, **fields)

    def error(self, kind: str, message: str, **fields: Any) -> DiagnosticEntry:
        return self.record("error", kind, message, **fields)

    # ------------------------------------------------------------------ report
    def entries(self, limit: int = 100, *, level: str = "") -> list[dict[str, Any]]:
        with self._lock:
            rows = list(self._entries)
        if level:
            rows = [item for item in rows if item.level == level]
        return [item.to_dict() for item in rows[-max(1, int(limit)) :]]

    @property
    def last_error(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._last_error)

    def report(
        self,
        *,
        status: dict[str, Any] | None = None,
        stats: dict[str, Any] | None = None,
        runtime: dict[str, Any] | None = None,
        platform: dict[str, Any] | None = None,
        checks: Iterable[dict[str, Any]] = (),
        limit: int = 40,
    ) -> dict[str, Any]:
        with self._lock:
            counters = dict(self._counters)
            last_error = dict(self._last_error)
        return {
            "generated_at": self._clock(),
            "redaction": {
                "secrets_registered": len(self._redactor.values),
                "mask": MASK,
            },
            "status": self._redactor.structure(status or {}),
            "stats": self._redactor.structure(stats or {}),
            "runtime": self._redactor.structure(runtime or {}),
            "platform": self._redactor.structure(platform or {}),
            "checks": self._redactor.structure(list(checks)),
            "counters": counters,
            "last_error": self._redactor.structure(last_error),
            "events": self.entries(limit),
        }

    def text_report(self, **kwargs: Any) -> str:
        """Human-readable report for a log file or a support bundle."""
        report = self.report(**kwargs)
        lines = [
            f"CFPicker VPN engine diagnostics {report['generated_at']}",
            f"redacted secrets: {report['redaction']['secrets_registered']}",
        ]
        for section in ("status", "runtime", "platform"):
            lines.append(f"[{section}]")
            for key, value in (report.get(section) or {}).items():
                lines.append(f"  {key}: {value}")
        last = report.get("last_error") or {}
        if last:
            lines.append("[last error]")
            lines.append(f"  {last.get('kind')}: {last.get('message')}")
        lines.append("[events]")
        for entry in report.get("events") or []:
            fields = " ".join(f"{key}={value}" for key, value in (entry.get("fields") or {}).items())
            lines.append(f"  {entry['at']} {entry['level']:<8} {entry['kind']}: {entry['message']} {fields}".rstrip())
        return "\n".join(lines) + "\n"


__all__ = ["DEFAULT_LIMIT", "DiagnosticEntry", "EngineDiagnostics", "LEVELS"]
