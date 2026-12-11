"""Independent storage and retrieval for a single source provider.

Each provider owns its directory under ``<app data>/sources/<provider_id>/``::

    active.txt      current working copy   (DrunkLeen: drunkleen_ipv4.txt)
    backup.txt      previous working copy  (DrunkLeen: drunkleen_ipv4.txt.bak)
    metadata.json   download metadata
    .tmp/           staging area used by the URL updater

The URL kind delegates to :mod:`cfpicker.source_update` (no second downloader);
the file kind only *reads* the user's file; the bundled kind only reads a file
from the bundled resources directory.  Nothing here is wired into Stage 1, and
nothing merges prefixes.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from ..paths import app_data_dir, bundled_data_dir, default_reference_source
from ..source_db import (
    SourcePaths,
    SourceUnavailableError,
    inspect_source_file,
    is_source_update_due,
    load_source_metadata,
    resolve_source,
)
from ..source_update import (
    MAX_ATTEMPTS,
    MAX_BYTES,
    TIMEOUT_S,
    HttpClient,
    https_get,
    update_source,
)
from .spec import SourceSpec, is_valid_source_id

DRUNKLEEN_PROVIDER_ID = "drunkleen"

#: Universal file names for every provider except the legacy DrunkLeen one.
ACTIVE_NAME = "active.txt"
BACKUP_NAME = "backup.txt"
METADATA_NAME = "metadata.json"
TMP_DIR_NAME = ".tmp"

#: Existing DrunkLeen database: must keep working exactly where it is.
LEGACY_ACTIVE_NAME = "drunkleen_ipv4.txt"
LEGACY_BACKUP_NAME = "drunkleen_ipv4.txt.bak"

_NO_BUNDLED_NAME = ".no-bundled"


class ProviderStoreError(RuntimeError):
    """Base error for provider storage/retrieval failures."""


class ProviderUnavailableError(ProviderStoreError):
    """One provider has no usable copy; other providers are unaffected."""

    def __init__(
        self,
        provider_id: str,
        reason: str,
        *,
        failures: Mapping[str, str] | None = None,
    ) -> None:
        self.provider_id = provider_id
        self.reason = reason
        self.failures = dict(failures or {})
        super().__init__(f"provider {provider_id} unavailable: {reason}")


@dataclass(frozen=True)
class ResolvedProviderSource:
    """One provider's usable prefix file plus how it was obtained."""

    provider_id: str
    kind: str  # "url" | "file" | "bundled"
    path: Path
    sha256: str
    prefixes: int
    bytes: int
    version: str | None
    checked_at: str
    fetched_at: str | None = None
    stale: bool = False
    fallback: bool = False
    error: str | None = None
    #: Which stored copy was used: ``active``, ``backup`` or ``bundled``.
    storage: str = "active"
    #: Updater status: ``updated``/``not_modified``/``skipped``/``failed``/``ok``.
    status: str = "ok"
    fallback_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "kind": self.kind,
            "path": str(self.path),
            "sha256": self.sha256,
            "prefixes": self.prefixes,
            "bytes": self.bytes,
            "version": self.version,
            "checked_at": self.checked_at,
            "fetched_at": self.fetched_at,
            "stale": self.stale,
            "fallback": self.fallback,
            "error": self.error,
            "storage": self.storage,
            "status": self.status,
            "fallback_reason": self.fallback_reason,
        }


# ----------------------------------------------------------------------- paths
def directory_name(provider_id: str) -> str:
    """Filesystem-safe directory name for a provider id.

    ``:`` is valid in ids but illegal in Windows file names, so it is encoded
    reversibly (``%`` is never part of an id).  DrunkLeen's id is unchanged.
    """
    if not is_valid_source_id(provider_id):
        raise ProviderStoreError(f"unsafe provider id: {provider_id!r}")
    return provider_id.replace(":", "%3A")


def provider_directory(provider_id: str, root: Path | None = None) -> Path:
    """``<root>/sources/<provider_id>`` with traversal/symlink protection."""
    base = Path(root) if root is not None else app_data_dir()
    sources_root = base / "sources"
    directory = sources_root / directory_name(provider_id)
    resolved_root = sources_root.resolve()
    resolved_dir = directory.resolve()
    if resolved_dir.parent != resolved_root:
        raise ProviderStoreError(
            f"provider path escapes the sources directory: {directory}"
        )
    return directory


def bundled_file(name: str, bundled_dir: Path | None = None) -> Path:
    """A bundled resource path that cannot escape its directory."""
    if (
        not isinstance(name, str)
        or not name
        or Path(name).name != name
        or name in {".", ".."}
    ):
        raise ProviderStoreError(f"unsafe bundled file name: {name!r}")
    directory = Path(bundled_dir) if bundled_dir is not None else bundled_data_dir()
    candidate = directory / name
    if candidate.resolve().parent != directory.resolve():
        raise ProviderStoreError(f"bundled path escapes its directory: {candidate}")
    return candidate


def _provider_bundled_path(
    spec: SourceSpec, directory: Path, bundled_dir: Path | None
) -> Path:
    if spec.bundled is None:
        # Sentinel: never exists, so a URL/file provider has no bundled fallback.
        return directory / _NO_BUNDLED_NAME
    candidate = bundled_file(spec.bundled, bundled_dir)
    if (
        bundled_dir is None
        and not candidate.is_file()
        and spec.id == DRUNKLEEN_PROVIDER_ID
    ):
        # Legacy lookup used by source_db/paths before the sources package.
        return default_reference_source()
    return candidate


def provider_paths(
    spec: SourceSpec,
    root: Path | None = None,
    bundled_dir: Path | None = None,
) -> SourcePaths:
    """Storage locations for ``spec``; DrunkLeen keeps its legacy file names."""
    directory = provider_directory(spec.id, root)
    legacy = spec.id == DRUNKLEEN_PROVIDER_ID
    active_name = LEGACY_ACTIVE_NAME if legacy else ACTIVE_NAME
    backup_name = LEGACY_BACKUP_NAME if legacy else BACKUP_NAME
    return SourcePaths(
        directory=directory,
        active=directory / active_name,
        backup=directory / backup_name,
        metadata=directory / METADATA_NAME,
        tmp_dir=directory / TMP_DIR_NAME,
        bundled=_provider_bundled_path(spec, directory, bundled_dir),
    )


# ------------------------------------------------------------------- retrieval
def _checked_at(now: datetime | None) -> str:
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _resolved_from_update(
    spec: SourceSpec,
    paths: SourcePaths,
    result: Any,
    now: datetime | None,
) -> ResolvedProviderSource:
    metadata = load_source_metadata(paths)
    resolved = result.resolved
    if not resolved:
        # The updater could not fetch *and* had no usable copy of its own.  Ask
        # the resolver which copies it rejected, so the failure says why instead
        # of only repeating the HTTP error.
        try:
            resolve_source(paths, spec.min_prefixes, now)
        except SourceUnavailableError as exc:
            detail = "; ".join(f"{kind}: {code}" for kind, code in exc.failures.items())
            # Both halves matter: why each copy was rejected *and* why the
            # refresh failed.  Neither replaces the other.
            if detail and result.reason:
                reason = f"{detail} [{result.reason}]"
            else:
                reason = detail or result.reason or "no usable local copy"
            raise ProviderUnavailableError(
                spec.id, reason, failures=exc.failures
            ) from None
        raise ProviderUnavailableError(
            spec.id, result.reason or "no usable local copy"
        )
    return ResolvedProviderSource(
        provider_id=spec.id,
        kind=spec.type,
        path=Path(resolved["path"]),
        sha256=str(resolved.get("sha256") or ""),
        prefixes=int(resolved.get("prefixes") or 0),
        bytes=int(resolved.get("bytes") or 0),
        version=resolved.get("version"),
        checked_at=str(resolved.get("checked_at") or metadata.get("checked_at") or _checked_at(now)),
        fetched_at=metadata.get("fetched_at"),
        stale=result.status == "failed",
        fallback=resolved.get("kind") != "active",
        error=result.reason if result.status == "failed" else None,
        storage=str(resolved.get("kind") or "active"),
        status=str(result.status),
        fallback_reason=resolved.get("fallback_reason"),
    )


def _resolved_from_local_store(
    spec: SourceSpec, paths: SourcePaths, now: datetime | None
) -> ResolvedProviderSource:
    """Offline resolution of a ``url`` provider: the stored copies only.

    No updater and no HTTP client is involved: the copies that are already on
    disk are inspected in the usual ``active`` -> ``backup`` -> ``bundled``
    order with the provider's own ``min_prefixes``.  Every file is only read;
    ``metadata.json`` is read for ``fetched_at`` and never written, and a
    missing directory is not created.

    TTL never gates *resolution* here, but it still describes the copy: ``stale``
    is the project's own age rule (:func:`is_source_update_due`, anchored on
    ``fetched_at``), so an absent, unparseable or expired timestamp makes any
    stored copy stale and only a genuinely fresh one is reported fresh.
    """
    try:
        resolved = resolve_source(paths, spec.min_prefixes, now)
    except SourceUnavailableError as exc:
        reason = "; ".join(f"{kind}: {code}" for kind, code in exc.failures.items())
        raise ProviderUnavailableError(
            spec.id, reason or "no usable local copy", failures=exc.failures
        ) from None
    metadata = load_source_metadata(paths)
    return ResolvedProviderSource(
        provider_id=spec.id,
        kind=spec.type,
        path=resolved.path,
        sha256=resolved.sha256 or "",
        prefixes=resolved.prefixes,
        bytes=resolved.bytes,
        version=resolved.version or None,
        checked_at=resolved.checked_at,
        fetched_at=metadata.get("fetched_at"),
        # TTL is not enforced offline, but it still grades the stored copy: the
        # same age rule the updater uses, never a second TTL implementation.
        stale=is_source_update_due(metadata, now, spec.ttl_hours),
        fallback=resolved.kind != "active",
        error=None,
        storage=resolved.kind,
        status="offline",
        fallback_reason=resolved.fallback_reason,
    )


def _resolve_url(
    spec: SourceSpec,
    *,
    root: Path | None,
    bundled_dir: Path | None,
    now: datetime | None,
    client: HttpClient | None,
    sleep: Callable[[float], None],
    force: bool,
    timeout: float,
    max_bytes: int,
    attempts: int,
    ca_bundle: str | Path | None,
    offline: bool = False,
) -> ResolvedProviderSource:
    paths = provider_paths(spec, root, bundled_dir)
    if offline:
        return _resolved_from_local_store(spec, paths, now)
    result = update_source(
        paths,
        url=spec.url or "",
        ttl_hours=spec.ttl_hours,
        min_prefixes=spec.min_prefixes,
        force=force,
        now=now,
        client=client,
        sleep=sleep,
        timeout=timeout,
        max_bytes=max_bytes,
        attempts=attempts,
        ca_bundle=ca_bundle,
    )
    return _resolved_from_update(spec, paths, result, now)


def _resolved_from_local(
    spec: SourceSpec, path: Path, now: datetime | None
) -> ResolvedProviderSource:
    inspection = inspect_source_file(path, spec.min_prefixes, now)
    if not inspection.valid:
        reason = inspection.error or "invalid"
        if inspection.detail:
            reason = f"{reason}: {inspection.detail}"
        raise ProviderUnavailableError(spec.id, reason)
    return ResolvedProviderSource(
        provider_id=spec.id,
        kind=spec.type,
        path=inspection.path,
        sha256=inspection.sha256 or "",
        prefixes=inspection.prefixes,
        bytes=inspection.bytes,
        version=inspection.version,
        checked_at=inspection.checked_at,
        fetched_at=None,
        stale=False,
        fallback=False,
        error=None,
        storage=spec.type,
        status="ok",
        fallback_reason=None,
    )


def _resolve_file(spec: SourceSpec, now: datetime | None) -> ResolvedProviderSource:
    # Read-only: the user's file is never copied, moved, rewritten or deleted.
    return _resolved_from_local(spec, Path(spec.path or ""), now)


def _resolve_bundled(
    spec: SourceSpec,
    *,
    bundled_dir: Path | None,
    now: datetime | None,
) -> ResolvedProviderSource:
    if spec.bundled is None:
        raise ProviderUnavailableError(spec.id, "no bundled file name")
    path = bundled_file(spec.bundled, bundled_dir)
    return _resolved_from_local(spec, path, now)


def resolve_provider_source(
    spec: SourceSpec,
    *,
    root: Path | None = None,
    bundled_dir: Path | None = None,
    now: datetime | None = None,
    client: HttpClient | None = None,
    sleep: Callable[[float], None] = time.sleep,
    force: bool = False,
    timeout: float = TIMEOUT_S,
    max_bytes: int = MAX_BYTES,
    attempts: int = MAX_ATTEMPTS,
    ca_bundle: str | Path | None = None,
    offline: bool = False,
) -> ResolvedProviderSource:
    """Obtain one provider's prefixes without touching any other provider.

    ``url`` delegates to :func:`cfpicker.source_update.update_source`; a failed
    refresh still returns the last usable local copy with ``stale=True`` and
    ``error`` set.  Only when no copy validates does it raise
    :class:`ProviderUnavailableError`.

    ``offline=True`` (only meaningful for ``url``) skips the updater entirely:
    no HTTP request, no metadata write, no reordering of fallbacks.  The
    provider is resolved from its own stored copies (``active`` -> ``backup``
    -> ``bundled``) and the result carries ``status="offline"``.  TTL does not
    gate that resolution, but it still grades the copy: ``stale`` follows the
    updater's own age rule on ``fetched_at`` (absent or expired is stale).
    ``file`` and ``bundled`` providers never touch the network and ignore the
    flag.
    """
    if not spec.enabled:
        raise ProviderStoreError(f"provider {spec.id} is disabled")

    if spec.type == "url":
        return _resolve_url(
            spec,
            root=root,
            bundled_dir=bundled_dir,
            now=now,
            client=client,
            sleep=sleep,
            force=force,
            timeout=timeout,
            max_bytes=max_bytes,
            attempts=attempts,
            ca_bundle=ca_bundle,
            offline=offline,
        )
    if spec.type == "file":
        return _resolve_file(spec, now)
    if spec.type == "bundled":
        return _resolve_bundled(spec, bundled_dir=bundled_dir, now=now)
    raise ProviderStoreError(f"unsupported provider type: {spec.type!r}")


__all__ = [
    "ACTIVE_NAME",
    "BACKUP_NAME",
    "DRUNKLEEN_PROVIDER_ID",
    "LEGACY_ACTIVE_NAME",
    "LEGACY_BACKUP_NAME",
    "METADATA_NAME",
    "ProviderStoreError",
    "ProviderUnavailableError",
    "ResolvedProviderSource",
    "TMP_DIR_NAME",
    "bundled_file",
    "directory_name",
    "provider_directory",
    "provider_paths",
    "resolve_provider_source",
]
