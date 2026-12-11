"""Local source database for the DrunkLeen IPv4 prefix list.

This module only manages files on disk.  It never performs HTTP requests, never
touches the network, and never deletes or rewrites a user file during a
read/validation: a broken active database simply falls back to the backup and
then to the bundled snapshot.

Layout (per user data directory, never inside an install or ``_MEIPASS``)::

    <app data>/sources/drunkleen/
        drunkleen_ipv4.txt        active database
        drunkleen_ipv4.txt.bak    last known good copy
        metadata.json             download metadata (written by a later stage)
        .tmp/                     staging area for the future downloader

Selection order is active -> backup -> bundled.  A source is accepted only when
the existing Stage 1 parser finds at least ``MIN_PREFIXES`` usable, unique IPv4
prefixes with the project's own /16../24 constraints.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from .paths import app_data_dir, default_reference_source
from .stage1 import parse_networks

#: Upstream of the DrunkLeen prefix list (used only as metadata right now).
SOURCE_URL = "https://raw.githubusercontent.com/drunkleen/ip-scanner/master/assets/ipv4.txt"

#: A truncated or error-page response must never replace a working database.
MIN_PREFIXES = 100

#: How long a freshly fetched database counts as current (documented TTL).
TTL_HOURS = 24

#: Version of the ``metadata.json`` document written by this project.
SCHEMA_VERSION = 1

SOURCE_DIR_NAME = "drunkleen"
ACTIVE_NAME = "drunkleen_ipv4.txt"
BACKUP_NAME = "drunkleen_ipv4.txt.bak"
METADATA_NAME = "metadata.json"
TMP_DIR_NAME = ".tmp"

#: Fields that are always present in a loaded metadata document.
SOURCE_METADATA_FIELDS: tuple[str, ...] = (
    "schema_version",
    "source_url",
    "version",
    "sha256",
    "fetched_at",
    "checked_at",
    "etag",
    "last_modified",
    "bytes",
    "prefixes",
    "min_prefixes",
    "status",
    "fallback_reason",
    "previous",
)

_NULLABLE_TEXT = (
    "source_url",
    "version",
    "sha256",
    "fetched_at",
    "checked_at",
    "etag",
    "last_modified",
    "status",
    "fallback_reason",
)


class SourceUnavailableError(RuntimeError):
    """No usable base: active, backup and bundled all failed validation.

    ``failures`` maps the source kind to a machine-readable reason; ``reasons``
    is the same information in a human-readable form.
    """

    def __init__(self, failures: dict[str, str]) -> None:
        self.failures = dict(failures)
        self.reasons = [f"{kind}: {reason}" for kind, reason in self.failures.items()]
        super().__init__(
            "no usable DrunkLeen source database: " + "; ".join(self.reasons)
        )


@dataclass(frozen=True)
class SourcePaths:
    """Filesystem locations used by the source database."""

    directory: Path
    active: Path
    backup: Path
    metadata: Path
    tmp_dir: Path
    bundled: Path

    def to_dict(self) -> dict[str, str]:
        return {
            "directory": str(self.directory),
            "active": str(self.active),
            "backup": str(self.backup),
            "metadata": str(self.metadata),
            "tmp_dir": str(self.tmp_dir),
            "bundled": str(self.bundled),
        }


@dataclass(frozen=True)
class SourceInspection:
    """Result of validating one candidate file."""

    path: Path
    sha256: str | None
    prefixes: int
    bytes: int
    valid: bool
    error: str | None
    checked_at: str
    detail: str = ""

    @property
    def version(self) -> str | None:
        return f"sha256:{self.sha256}" if self.sha256 else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "sha256": self.sha256,
            "version": self.version,
            "prefixes": self.prefixes,
            "bytes": self.bytes,
            "valid": self.valid,
            "error": self.error,
            "detail": self.detail,
            "checked_at": self.checked_at,
        }


@dataclass(frozen=True)
class ResolvedSource:
    """The database that Stage 1 should read."""

    kind: str  # "active" | "backup" | "bundled"
    path: Path
    sha256: str
    prefixes: int
    bytes: int
    version: str
    checked_at: str
    fallback_reason: str | None = None
    failures: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "path": str(self.path),
            "sha256": self.sha256,
            "version": self.version,
            "prefixes": self.prefixes,
            "bytes": self.bytes,
            "checked_at": self.checked_at,
            "fallback_reason": self.fallback_reason,
            "failures": dict(self.failures),
        }


# ----------------------------------------------------------------------- paths
def get_source_paths(
    root: Path | None = None,
    bundled: Path | None = None,
) -> SourcePaths:
    """Locations of the writable source database.

    ``root`` overrides the user data directory (tests), ``bundled`` the
    read-only snapshot shipped with the engine.  No directory is created and no
    file is touched here.
    """
    base = Path(root) if root is not None else app_data_dir()
    directory = base / "sources" / SOURCE_DIR_NAME
    return SourcePaths(
        directory=directory,
        active=directory / ACTIVE_NAME,
        backup=directory / BACKUP_NAME,
        metadata=directory / METADATA_NAME,
        tmp_dir=directory / TMP_DIR_NAME,
        bundled=Path(bundled) if bundled is not None else default_reference_source(),
    )


# ------------------------------------------------------------------ inspection
def _now_iso(now: datetime | None = None) -> str:
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def inspect_source_file(
    path: Path | str,
    min_prefixes: int = MIN_PREFIXES,
    now: datetime | None = None,
) -> SourceInspection:
    """Validate one candidate database without modifying it.

    The existing :func:`cfpicker.stage1.parse_networks` parser (and therefore
    the project's /16../24 rules) is used, never a second implementation.
    """
    candidate = Path(path)
    checked_at = _now_iso(now)

    def invalid(reason: str, detail: str = "", **values: Any) -> SourceInspection:
        return SourceInspection(
            path=candidate,
            sha256=values.get("sha256"),
            prefixes=int(values.get("prefixes", 0)),
            bytes=int(values.get("bytes", 0)),
            valid=False,
            error=reason,
            checked_at=checked_at,
            detail=detail[:200],
        )

    if not candidate.is_file():
        return invalid("missing")
    try:
        data = candidate.read_bytes()
    except OSError as exc:
        return invalid("unreadable", f"{type(exc).__name__}: {exc}")
    if not data.strip():
        return invalid("empty", bytes=len(data))

    digest = _sha256_bytes(data)
    try:
        networks = parse_networks(candidate)
    except OSError as exc:
        return invalid("unreadable", f"{type(exc).__name__}: {exc}", sha256=digest, bytes=len(data))
    except Exception as exc:  # noqa: BLE001 - validation must not explode
        return invalid("parse_error", f"{type(exc).__name__}: {exc}", sha256=digest, bytes=len(data))

    if not networks:
        return invalid("no_prefixes", sha256=digest, bytes=len(data))
    if len(networks) < int(min_prefixes):
        return invalid(
            "below_min_prefixes",
            f"{len(networks)} < {int(min_prefixes)}",
            sha256=digest,
            bytes=len(data),
            prefixes=len(networks),
        )
    return SourceInspection(
        path=candidate,
        sha256=digest,
        prefixes=len(networks),
        bytes=len(data),
        valid=True,
        error=None,
        checked_at=checked_at,
    )


def inspect_source(paths: SourcePaths, min_prefixes: int = MIN_PREFIXES) -> dict[str, SourceInspection]:
    """Inspect active, backup and bundled databases in selection order."""
    return {
        "active": inspect_source_file(paths.active, min_prefixes),
        "backup": inspect_source_file(paths.backup, min_prefixes),
        "bundled": inspect_source_file(paths.bundled, min_prefixes),
    }


# -------------------------------------------------------------------- metadata
def default_source_metadata(source_url: str = SOURCE_URL, **overrides: Any) -> dict[str, Any]:
    """A complete metadata document with every field present (null by default)."""
    document: dict[str, Any] = {name: None for name in SOURCE_METADATA_FIELDS}
    document.update(
        schema_version=SCHEMA_VERSION,
        source_url=source_url,
        min_prefixes=MIN_PREFIXES,
        status="missing",
    )
    document.update({key: value for key, value in overrides.items() if key in document})
    return document


def _coerce_metadata(raw: Any) -> dict[str, Any]:
    document = default_source_metadata()
    if not isinstance(raw, dict):
        return document
    for name in SOURCE_METADATA_FIELDS:
        if name not in raw:
            continue
        value = raw[name]
        if name in {"schema_version", "bytes", "prefixes", "min_prefixes"}:
            try:
                document[name] = int(value) if value is not None else None
            except (TypeError, ValueError):
                document[name] = None
            continue
        if name == "previous":
            if isinstance(value, dict):
                document[name] = {
                    key: item for key, item in value.items() if isinstance(key, str)
                }
            elif value is None:
                document[name] = None
            continue
        if name in _NULLABLE_TEXT:
            document[name] = value if isinstance(value, str) and value else None
            continue
        document[name] = value
    if document.get("schema_version") is None:
        document["schema_version"] = SCHEMA_VERSION
    if document.get("min_prefixes") is None:
        document["min_prefixes"] = MIN_PREFIXES
    if document.get("source_url") is None:
        document["source_url"] = SOURCE_URL
    return document


def load_source_metadata(
    paths: SourcePaths | None = None,
    *,
    path: Path | None = None,
) -> dict[str, Any]:
    """Read ``metadata.json``; never raises, always returns every field.

    A missing file is reported as ``status="missing"``, unreadable or corrupt
    JSON as ``status="invalid"`` with ``fallback_reason`` explaining why.
    Partial documents are filled with defaults.
    """
    target = Path(path) if path is not None else (paths.metadata if paths else get_source_paths().metadata)
    document = default_source_metadata()
    if not target.is_file():
        return document
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        document["status"] = "invalid"
        document["fallback_reason"] = f"metadata_{'unreadable' if isinstance(exc, OSError) else 'corrupt'}: {type(exc).__name__}"
        return document
    if not isinstance(raw, dict):
        document["status"] = "invalid"
        document["fallback_reason"] = "metadata_corrupt: not a JSON object"
        return document
    return _coerce_metadata(raw)


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def is_source_update_due(
    metadata: dict[str, Any] | None,
    now: datetime | None = None,
    ttl_hours: float = TTL_HOURS,
) -> bool:
    """True when the database is missing, undated or older than the TTL.

    ``fetched_at`` is the age anchor; an unparseable or absent timestamp counts
    as due so a broken metadata file can never pin a stale database forever.
    Clock skew (a future timestamp) is not treated as due.
    """
    document = metadata if isinstance(metadata, dict) else {}
    fetched = _parse_timestamp(document.get("fetched_at"))
    if fetched is None:
        return True
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    age = moment.astimezone(timezone.utc) - fetched
    if age < timedelta(0):
        return False
    return age >= timedelta(hours=float(ttl_hours))


# ----------------------------------------------------------------- resolution
def resolve_source(
    paths: SourcePaths | None = None,
    min_prefixes: int = MIN_PREFIXES,
    now: datetime | None = None,
) -> ResolvedSource:
    """Pick active -> backup -> bundled, never modifying any file.

    Raises :class:`SourceUnavailableError` when no candidate validates; the
    error carries the per-source reasons.
    """
    paths = paths or get_source_paths()
    inspections: dict[str, SourceInspection] = {
        "active": inspect_source_file(paths.active, min_prefixes, now),
        "backup": inspect_source_file(paths.backup, min_prefixes, now),
        "bundled": inspect_source_file(paths.bundled, min_prefixes, now),
    }
    failures: dict[str, str] = {}

    for kind in ("active", "backup", "bundled"):
        inspection = inspections[kind]
        if not inspection.valid:
            failures[kind] = inspection.error or "invalid"
            continue
        if kind == "active":
            reason = None
        elif kind == "backup":
            reason = "active_missing" if failures.get("active") == "missing" else f"active_{failures.get('active')}"
        else:
            reason = "; ".join(f"{name}_{code}" for name, code in failures.items())
        return ResolvedSource(
            kind=kind,
            path=inspection.path,
            sha256=inspection.sha256 or "",
            prefixes=inspection.prefixes,
            bytes=inspection.bytes,
            version=inspection.version or "",
            checked_at=inspection.checked_at,
            fallback_reason=reason,
            failures=dict(failures),
        )

    raise SourceUnavailableError(failures)


def describe_sources(
    paths: SourcePaths | None = None,
    min_prefixes: int = MIN_PREFIXES,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Diagnostics for every candidate plus the resolved choice, never raising."""
    paths = paths or get_source_paths()
    inspections = inspect_source(paths, min_prefixes)
    result: dict[str, Any] = {
        "paths": paths.to_dict(),
        "candidates": {
            kind: {
                **inspection.to_dict(),
                "path": str(inspection.path),
            }
            for kind, inspection in inspections.items()
        },
        "metadata": load_source_metadata(paths),
    }
    try:
        resolved = resolve_source(paths, min_prefixes, now)
    except SourceUnavailableError as exc:
        result["resolved"] = None
        result["error"] = str(exc)
        result["failures"] = exc.failures
        return result
    result["resolved"] = resolved.to_dict()
    result["update_due"] = is_source_update_due(result["metadata"], now=now)
    return result


def iter_source_kinds() -> Iterable[str]:
    """Selection order, exposed so callers do not duplicate the policy."""
    return ("active", "backup", "bundled")
