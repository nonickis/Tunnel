"""A single IP-source specification.

Nothing here touches the network, the filesystem or Stage 1: a ``SourceSpec`` is
only a validated description of where prefixes come from.  Invalid input is
rejected instead of being silently corrected.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

#: Allowed provider kinds.  ``api`` is deliberately not implemented yet.
SOURCE_TYPES = ("url", "file", "bundled")

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9:_-]{0,63}$")

_KNOWN_FIELDS = frozenset(
    {
        "id",
        "type",
        "title",
        "enabled",
        "url",
        "path",
        "ttl_hours",
        "min_prefixes",
        "priority",
        "bundled",
        "timeout",
    }
)


class SourceSpecError(ValueError):
    """A source specification is invalid; it is never auto-corrected."""


def is_valid_source_id(value: Any) -> bool:
    """True for a safe, stable provider id (no separators, no traversal)."""
    return isinstance(value, str) and _ID_RE.fullmatch(value) is not None


def _check_id(value: Any) -> str:
    if not is_valid_source_id(value):
        raise SourceSpecError(
            f"source id must match [a-z0-9][a-z0-9:_-]{{0,63}}, got {value!r}"
        )
    return value


def _check_bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise SourceSpecError(f"{field} must be a boolean, got {value!r}")
    return value


def _check_int(value: Any, field: str, *, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SourceSpecError(f"{field} must be an integer, got {value!r}")
    if minimum is not None and value < minimum:
        raise SourceSpecError(f"{field} must be >= {minimum}, got {value}")
    return value


def _check_timeout(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SourceSpecError(f"timeout must be a number, got {value!r}")
    number = float(value)
    if not 0 < number <= 3600:
        raise SourceSpecError(f"timeout must be > 0 and <= 3600, got {value!r}")
    return number


def _check_ttl(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SourceSpecError(f"ttl_hours must be a number, got {value!r}")
    number = float(value)
    if number <= 0:
        raise SourceSpecError(f"ttl_hours must be > 0, got {value!r}")
    return number


def _check_https_url(value: Any) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise SourceSpecError(f"url must be a non-empty string without spaces, got {value!r}")
    if any(char.isspace() for char in value):
        raise SourceSpecError(f"url must not contain whitespace: {value!r}")
    parts = urlsplit(value)
    if parts.scheme.lower() != "https":
        raise SourceSpecError(f"url provider requires https://, got {value!r}")
    if parts.username or parts.password or "@" in parts.netloc:
        raise SourceSpecError(f"url must not contain credentials: {value!r}")
    if not parts.hostname:
        raise SourceSpecError(f"url has no host: {value!r}")
    if parts.fragment:
        raise SourceSpecError(f"url must not contain a fragment: {value!r}")
    return value


def _check_local_path(value: Any) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise SourceSpecError(f"path must be a non-empty string, got {value!r}")
    candidate = Path(value)
    if not candidate.is_absolute():
        raise SourceSpecError(f"file provider requires an absolute path, got {value!r}")
    if ".." in candidate.parts:
        raise SourceSpecError(f"path traversal is not allowed: {value!r}")
    return str(candidate)


def _check_bundled(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise SourceSpecError(f"bundled must be a non-empty file name, got {value!r}")
    if Path(value).name != value or value in {".", ".."}:
        raise SourceSpecError(f"bundled must be a plain file name, got {value!r}")
    return value


@dataclass(frozen=True)
class SourceSpec:
    """Validated description of one prefix provider."""

    id: str
    type: str
    title: str = ""
    enabled: bool = True
    url: str | None = None
    path: str | None = None
    ttl_hours: float = 24.0
    min_prefixes: int = 100
    priority: int = 100
    bundled: str | None = None
    #: Per-provider network timeout in seconds; ``None`` uses the pipeline
    #: default.  Optional so every pre-existing sources.json still loads.
    timeout: float | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _check_id(self.id))
        if self.type not in SOURCE_TYPES:
            raise SourceSpecError(
                f"unknown source type {self.type!r}; expected one of {list(SOURCE_TYPES)}"
            )
        if not isinstance(self.title, str):
            raise SourceSpecError(f"title must be a string, got {self.title!r}")
        object.__setattr__(self, "enabled", _check_bool(self.enabled, "enabled"))
        object.__setattr__(self, "ttl_hours", _check_ttl(self.ttl_hours))
        object.__setattr__(
            self, "min_prefixes", _check_int(self.min_prefixes, "min_prefixes", minimum=0)
        )
        object.__setattr__(self, "priority", _check_int(self.priority, "priority"))
        object.__setattr__(self, "timeout", _check_timeout(self.timeout))

        if self.type == "url":
            if self.path is not None:
                raise SourceSpecError("url provider must not define path")
            object.__setattr__(self, "url", _check_https_url(self.url))
        elif self.type == "file":
            if self.url is not None:
                raise SourceSpecError("file provider must not define url")
            object.__setattr__(self, "path", _check_local_path(self.path))
        else:  # bundled
            if self.url is not None or self.path is not None:
                raise SourceSpecError("bundled provider must not define url or path")
            if self.bundled is None:
                raise SourceSpecError("bundled provider requires a bundled file name")
            object.__setattr__(self, "bundled", _check_bundled(self.bundled))

        if self.bundled is not None:
            object.__setattr__(self, "bundled", _check_bundled(self.bundled))

    def to_dict(self) -> dict[str, Any]:
        data = {
            "id": self.id,
            "type": self.type,
            "title": self.title,
            "enabled": self.enabled,
            "url": self.url,
            "path": self.path,
            "ttl_hours": self.ttl_hours,
            "min_prefixes": self.min_prefixes,
            "priority": self.priority,
            "bundled": self.bundled,
        }
        # Omit the default so configurations written by this build stay
        # readable by builds that predate the per-provider timeout.
        if self.timeout is not None:
            data["timeout"] = self.timeout
        return data

    @classmethod
    def from_dict(cls, data: Any) -> "SourceSpec":
        if not isinstance(data, dict):
            raise SourceSpecError(f"source spec must be a JSON object, got {type(data).__name__}")
        unknown = sorted(set(data) - _KNOWN_FIELDS)
        if unknown:
            raise SourceSpecError(f"unknown source field(s): {', '.join(unknown)}")
        for required in ("id", "type"):
            if required not in data:
                raise SourceSpecError(f"source spec is missing {required!r}")
        return cls(**data)
