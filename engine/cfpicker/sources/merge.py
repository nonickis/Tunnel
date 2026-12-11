"""Deterministic union of several provider prefix files (merge engine).

The merge engine takes the :class:`~cfpicker.sources.store.ResolvedProviderSource`
objects of the successfully resolved providers, re-reads each provider's file
with the *existing* :func:`cfpicker.stage1.parse_networks` parser, and builds one
canonical prefix list that remembers where every prefix came from.

Design rules:

* a prefix that appears in several providers becomes one entry whose
  ``providers`` tuple lists every provider id (sorted);
* overlapping prefixes with different masks are kept as separate entries -
  ``collapse_addresses`` and friends are never used;
* output is sorted by (numeric network address, prefix length) and the provider
  ids are sorted, so the result does not depend on the input order at all;
* one broken provider never stops the others: it is reported in ``errors`` and
  the result is marked partial;
* when no provider is usable, or the union is empty, :class:`MergeUnavailableError`
  is raised instead of returning an empty "successful" result;
* every provider file is read exactly once: the bytes that are hashed are the
  bytes that are parsed, so ``sha256`` and the CIDRs it describes can never
  come from two different versions of a file;
* the digest read from disk must equal ``ResolvedProviderSource.sha256``; a
  file that changed after it was resolved is reported as ``source_changed``
  and its prefixes are kept out of the union instead of being merged as if
  they were the resolved version;
* provider files are only read, never written; the merge owns
  ``<app data>/sources/_merged/`` (``active.txt`` + ``manifest.json``);
* the directory has a single writer: one in-process mutex plus a non-blocking
  operating-system lock (``flock`` on POSIX, a byte-range lock on Windows) on
  the constant ``merge.lock`` file, kept open for the whole ownership.  The OS
  drops that lock when the owner dies, so stale-lock takeover, renaming and
  deleting the file no longer exist; the pid/host/token written into it are
  diagnostics, never proof of ownership.

Nothing here is wired into Stage 1, Stage 2, the pool or the uploader.
"""

from __future__ import annotations

import errno
import hashlib
import ipaddress
import json
import os
import re
import socket
import threading
import time
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from ..paths import app_data_dir
from ..stage1 import parse_networks_bytes
from .spec import SOURCE_TYPES, is_valid_source_id
from .store import ResolvedProviderSource

#: Version of the ``manifest.json`` document written by this code.
SCHEMA_VERSION = 1

#: ``<app data>/sources/_merged/`` - the only directory this module writes to.
MERGED_DIR_NAME = "_merged"
ACTIVE_NAME = "active.txt"
MANIFEST_NAME = "manifest.json"

#: Previous consistent generation, kept for rollback/recovery.
PREVIOUS_SUFFIX = ".prev"

#: Present only while a two-file replacement is in flight.
JOURNAL_NAME = "_pending.json"

#: Exclusive single-writer marker for the merge directory.  A plain name (no
#: leading dot, no ``.tmp``) so :func:`cleanup_merged_temp` never sees it as a
#: leftover of an interrupted transaction.  It is a **constant** file: it is
#: never renamed, restored or deleted, so the OS lock always refers to one file.
LOCK_NAME = "merge.lock"


class MergeError(RuntimeError):
    """Base error for merge failures."""


class MergeUnavailableError(MergeError):
    """No provider was usable, or the union would be empty.

    ``failures`` maps provider id to a machine-readable reason (``no_prefixes``,
    ``missing`` ...); ``reason`` is the human-readable summary.
    """

    def __init__(
        self,
        failures: dict[str, str] | None = None,
        *,
        reason: str | None = None,
    ) -> None:
        self.failures = dict(failures or {})
        self.reason = reason or self._summarise()
        super().__init__(self.reason)

    def _summarise(self) -> str:
        if not self.failures:
            return "no usable provider source to merge: the source list is empty"
        parts = ", ".join(f"{pid}: {code}" for pid, code in sorted(self.failures.items()))
        return f"no usable provider source to merge ({parts})"


class MergeSaveError(MergeError):
    """Writing the merged generation failed.

    ``rollback`` describes what happened to the previous generation:
    ``previous_generation_restored`` or ``rollback_failed: ...``.
    """

    def __init__(
        self,
        message: str,
        *,
        rollback: str | None = None,
        active_sha256: str | None = None,
    ) -> None:
        self.rollback = rollback
        self.active_sha256 = active_sha256
        super().__init__(message)


class MergeBusyError(MergeError):
    """Another writer owns the merge directory: ``merge is busy``.

    Raised for a concurrent thread in this process or for another process that
    currently holds the operating-system lock on ``merge.lock``.  Nothing else
    - the file's age, its contents or a leftover document - can produce it.
    """

    def __init__(
        self,
        message: str,
        *,
        pid: int | None = None,
        created_at: str | None = None,
    ) -> None:
        self.pid = pid
        self.created_at = created_at
        super().__init__(message)


class MergeLockError(MergeError):
    """The lock file could not be opened or locked on this machine.

    This is *not* contention: it means the merge directory cannot be used
    safely right now (permissions, a read-only volume, a filesystem without the
    needed locking primitive).  It never means "acquired".
    """


class _ReadFailure(Exception):
    """Internal: one provider file could not be turned into prefixes."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail[:200]


# ------------------------------------------------------------------ scrubbing
#: Any URI, with or without credentials, query string or token.
_URI_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s;,)]*")

#: Windows drive paths and UNC shares.
_WINDOWS_PATH_RE = re.compile(r"(?:[A-Za-z]:[\\/]|\\\\)[^\s;,)]*")

#: POSIX absolute paths (a ``/`` that does not follow a word character).
_POSIX_PATH_RE = re.compile(r"(?<![\w:])/[^\s;,)]*")

#: UUIDs and long hex blobs (tokens, digests, device ids).
_TOKEN_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
    r"|\b[0-9a-fA-F]{32,}\b"
)


def safe_error_text(text: Any, *, default: str = "provider_unavailable") -> str:
    """A manifest-safe one-line reason.

    ``errors[]`` reaches ``manifest.json``, which is copied around and shown in
    the UI, so URLs (they may carry credentials or tokens), local absolute
    paths and long identifiers are replaced before anything is stored.  The
    result is single-line, never empty (``default`` is used instead) and
    bounded to 200 characters.
    """
    if not isinstance(text, str):
        return default
    cleaned = _URI_RE.sub("[url]", text)
    cleaned = _WINDOWS_PATH_RE.sub("[path]", cleaned)
    cleaned = _POSIX_PATH_RE.sub("[path]", cleaned)
    cleaned = _TOKEN_RE.sub("[id]", cleaned)
    cleaned = " ".join(cleaned.split())
    if not cleaned:
        return default
    return cleaned[:200]


# ----------------------------------------------------------------------- model
@dataclass(frozen=True)
class MergedPrefix:
    """One CIDR of the union plus every provider it was taken from."""

    cidr: str
    providers: tuple[str, ...]

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(self.cidr)

    @property
    def sort_key(self) -> tuple[int, int]:
        net = self.network
        return (int(net.network_address), net.prefixlen)

    def to_dict(self) -> dict[str, Any]:
        return {"cidr": self.cidr, "providers": list(self.providers)}


@dataclass(frozen=True)
class MergedProviderInfo:
    """Manifest entry for one provider that took part in the union."""

    provider_id: str
    kind: str
    sha256: str
    prefixes: int
    version: str | None = None
    stale: bool = False
    status: str = "ok"
    fallback: bool = False
    #: True when the read digest matched the resolver's digest.  ``version`` is
    #: resolve-time metadata; only this flag says it belongs to ``sha256``.
    sha_verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "kind": self.kind,
            "sha256": self.sha256,
            "sha_verified": self.sha_verified,
            "prefixes": self.prefixes,
            "version": self.version,
            "stale": self.stale,
            "status": self.status,
            "fallback": self.fallback,
        }


@dataclass(frozen=True)
class MergeSourceError:
    """One provider that could not be merged, and why."""

    provider_id: str
    reason: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "reason": self.reason,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class MergedSourceResult:
    """The canonical union: prefixes, provenance, statistics and errors."""

    prefixes: tuple[MergedPrefix, ...]
    providers: tuple[MergedProviderInfo, ...]
    errors: tuple[MergeSourceError, ...]
    generated_at: str
    schema_version: int = SCHEMA_VERSION

    @property
    def complete(self) -> bool:
        """True only when every requested provider was merged."""
        return not self.errors

    @property
    def partial(self) -> bool:
        return bool(self.errors)

    @property
    def unique_prefixes(self) -> int:
        return len(self.prefixes)

    @property
    def source_count(self) -> int:
        return len(self.providers)

    def text(self) -> str:
        """The merged list: one prefix per line, newline terminated."""
        return "".join(f"{prefix.cidr}\n" for prefix in self.prefixes)

    @property
    def active_bytes(self) -> bytes:
        return self.text().encode("utf-8")

    @property
    def sha256(self) -> str:
        """SHA-256 of exactly the bytes written to ``active.txt``."""
        return hashlib.sha256(self.active_bytes).hexdigest()

    def providers_for(self, cidr: str) -> tuple[str, ...]:
        for prefix in self.prefixes:
            if prefix.cidr == cidr:
                return prefix.providers
        raise KeyError(cidr)

    def to_manifest(self) -> dict[str, Any]:
        """Deterministic manifest (only ``generated_at`` varies between runs)."""
        payload = self.active_bytes
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "result": "complete" if self.complete else "partial",
            "complete": self.complete,
            "active_sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload),
            "unique_prefixes": len(self.prefixes),
            "source_count": len(self.providers),
            "error_count": len(self.errors),
            "sources": [provider.to_dict() for provider in self.providers],
            "provenance": {
                prefix.cidr: list(prefix.providers) for prefix in self.prefixes
            },
            "errors": [error.to_dict() for error in self.errors],
        }


# ------------------------------------------------------------------ merging
def _now_iso(now: datetime | None) -> str:
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _source_networks(
    source: ResolvedProviderSource,
) -> tuple[list[str], str, bool]:
    """Read one provider's file exactly once and parse those same bytes.

    Returns normalised, de-duplicated CIDR strings, the SHA-256 of the bytes
    that produced them, and whether that digest matched the digest recorded by
    the resolver.  Only raises :class:`_ReadFailure`.

    A file whose digest no longer matches ``ResolvedProviderSource.sha256`` was
    modified after it was resolved: it is reported as ``source_changed`` and
    its prefixes never enter the union as if they were the resolved version.
    An empty resolve-time digest cannot be confirmed; such a source is still
    self-consistent (the digest and the CIDRs come from the same bytes) but is
    marked ``sha_verified=False`` instead of pretending the version matches.
    """
    path = Path(source.path)
    if not path.is_file():
        raise _ReadFailure("missing")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise _ReadFailure("unreadable", f"{type(exc).__name__}: {exc}") from None
    if not data.strip():
        raise _ReadFailure("empty")

    digest = hashlib.sha256(data).hexdigest()
    declared = source.sha256.strip().lower() if isinstance(source.sha256, str) else ""
    if declared and declared != digest:
        raise _ReadFailure(
            "source_changed",
            f"resolved {declared[:12]} != read {digest[:12]}",
        )

    try:
        # The parser only ever sees the snapshot hashed above: no second read.
        networks = parse_networks_bytes(data)
    except Exception as exc:  # noqa: BLE001 - one bad provider must not explode
        raise _ReadFailure("parse_error", f"{type(exc).__name__}: {exc}") from None
    if not networks:
        raise _ReadFailure("no_prefixes")

    # parse_networks already normalises host bits and drops duplicates; repeat
    # it explicitly so the merge contract does not depend on parser internals.
    unique: dict[str, None] = {}
    for network in networks:
        if network.version != 4:
            continue
        unique.setdefault(str(ipaddress.IPv4Network(str(network))), None)
    if not unique:
        raise _ReadFailure("no_prefixes")
    return list(unique), digest, bool(declared)


def _supplied_failures(failures: Mapping[str, str] | None) -> dict[str, str]:
    """Validate and scrub the resolution failures handed in by the caller."""
    if not failures:
        return {}
    if not isinstance(failures, Mapping):
        raise MergeError(
            f"failures must be a mapping of provider id to reason, got {type(failures).__name__}"
        )
    supplied: dict[str, str] = {}
    for provider_id, reason in failures.items():
        if not is_valid_source_id(provider_id):
            raise MergeError(f"invalid provider id in failures: {provider_id!r}")
        supplied[provider_id] = safe_error_text(reason)
    return supplied


def merge_sources(
    sources: Sequence[ResolvedProviderSource],
    *,
    now: datetime | None = None,
    failures: Mapping[str, str] | None = None,
) -> MergedSourceResult:
    """Union ``sources`` without collapsing overlapping networks.

    Every provider is read independently and from a single snapshot: a
    missing, unreadable, empty, unparsable or changed file (digest no longer
    equal to ``source.sha256``) lands in ``errors`` and the rest continue.
    Raises :class:`MergeUnavailableError` when nothing usable is left.

    ``failures`` reports providers that never reached this function because
    they could not be resolved at all (unavailable, disabled, unparsable
    download ...).  They become ordinary ``errors`` entries, so a provider can
    never disappear from the report and a result that lost one is ``partial``
    rather than ``complete``.  A provider that is already known here - resolved
    or failed while being read - is never reported twice, and its reported
    reason wins.  Reason text is scrubbed with :func:`safe_error_text` because
    it is stored in ``manifest.json``.
    """
    entries = list(sources)
    supplied = _supplied_failures(failures)
    if not entries:
        if supplied:
            raise MergeUnavailableError(supplied)
        raise MergeUnavailableError(reason="no provider sources to merge")

    by_cidr: dict[str, set[str]] = {}
    providers: list[MergedProviderInfo] = []
    errors: list[MergeSourceError] = []
    seen_ids: set[str] = set()

    for source in entries:
        provider_id = source.provider_id
        if provider_id in seen_ids:
            errors.append(
                MergeSourceError(
                    provider_id, "duplicate_provider", "the same provider was passed twice"
                )
            )
            continue
        seen_ids.add(provider_id)
        try:
            cidrs, digest, verified = _source_networks(source)
        except _ReadFailure as exc:
            errors.append(
                MergeSourceError(
                    provider_id,
                    safe_error_text(exc.reason),
                    safe_error_text(exc.detail, default=""),
                )
            )
            continue
        for cidr in cidrs:
            by_cidr.setdefault(cidr, set()).add(provider_id)
        providers.append(
            MergedProviderInfo(
                provider_id=provider_id,
                kind=source.kind,
                sha256=digest,
                prefixes=len(cidrs),
                version=source.version,
                stale=source.stale,
                status=source.status,
                fallback=source.fallback,
                sha_verified=verified,
            )
        )

    for provider_id, reason in sorted(supplied.items()):
        if provider_id in seen_ids:
            continue
        seen_ids.add(provider_id)
        errors.append(
            MergeSourceError(
                provider_id, reason, "the provider could not be resolved"
            )
        )

    if not by_cidr or not providers:
        raise MergeUnavailableError(
            {error.provider_id: error.reason for error in errors}
        )

    prefixes = tuple(
        sorted(
            (
                MergedPrefix(cidr=cidr, providers=tuple(sorted(provider_ids)))
                for cidr, provider_ids in by_cidr.items()
            ),
            key=lambda prefix: prefix.sort_key,
        )
    )
    if not prefixes:
        raise MergeUnavailableError(
            {error.provider_id: error.reason for error in errors},
            reason="merged prefix list would be empty",
        )

    return MergedSourceResult(
        prefixes=prefixes,
        providers=tuple(sorted(providers, key=lambda info: info.provider_id)),
        errors=tuple(sorted(errors, key=lambda error: error.provider_id)),
        generated_at=_now_iso(now),
    )


# --------------------------------------------------------------- single writer
#: One in-process mutex per merge directory, keyed by the resolved path.
_THREAD_LOCKS: dict[str, threading.Lock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


def _thread_mutex(key: str) -> threading.Lock:
    with _THREAD_LOCKS_GUARD:
        return _THREAD_LOCKS.setdefault(key, threading.Lock())


def _lock_metadata(pid: int, created_at: str, token: str) -> bytes:
    """Diagnostic record written *after* the lock is taken.

    These fields describe the holder for humans and logs.  They never decide
    ownership: that is the operating-system lock alone.
    """
    document = {
        "pid": pid,
        "host": socket.gethostname(),
        "created_at": created_at,
        "token": token,
    }
    return (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


#: ``errno`` values a non-blocking lock reports when the file is already held.
_CONTENTION_ERRNOS = frozenset(
    {
        errno.EACCES,
        errno.EAGAIN,
        getattr(errno, "EWOULDBLOCK", errno.EAGAIN),
        getattr(errno, "EDEADLK", errno.EACCES),
        getattr(errno, "EDEADLOCK", errno.EACCES),
        getattr(errno, "ENOLCK", errno.EAGAIN),
    }
)


def _open_lock_file(path: Path) -> int:
    """``O_RDWR`` handle on the constant lock file, created if absent.

    No truncation and no ``O_EXCL``: the file is shared by every writer, and
    the OS lock on this very handle is what makes a writer exclusive.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    return os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)


def _take_os_lock(descriptor: int, *, platform: str | None = None) -> None:
    """Non-blocking exclusive lock on the file behind ``descriptor``.

    ``platform`` (``"nt"``/``"posix"``) exists only so both branches can be
    exercised on one host; production calls always use ``os.name``.
    """
    system = os.name if platform is None else platform
    if system == "nt":
        import msvcrt

        os.lseek(descriptor, 0, os.SEEK_SET)
        try:
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        except OSError:
            if os.fstat(descriptor).st_size:
                raise
            # Windows cannot range-lock a byte that does not exist yet: create
            # it and retry once.  The metadata write replaces it afterwards.
            os.lseek(descriptor, 0, os.SEEK_SET)
            os.write(descriptor, b"\n")
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        return
    import fcntl

    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _drop_os_lock(descriptor: int, *, platform: str | None = None) -> None:
    """Best effort explicit unlock; closing the handle does this anyway."""
    system = os.name if platform is None else platform
    if system == "nt":
        import msvcrt

        try:
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        except OSError:  # pragma: no cover - closing releases it regardless
            pass
        return
    import fcntl

    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    except OSError:  # pragma: no cover - closing releases it regardless
        pass


def _acquire_os_lock(descriptor: int) -> None:
    """Take the lock, or turn the failure into a controllable error."""
    try:
        _take_os_lock(descriptor)
    except OSError as exc:
        if getattr(exc, "errno", None) in _CONTENTION_ERRNOS:
            raise MergeBusyError(
                "merge is busy: another process holds the merge directory"
            ) from None
        raise MergeLockError(
            f"cannot lock {LOCK_NAME}: {type(exc).__name__}: {exc}"
        ) from None


class MergedLock:
    """Exclusive writer for one merge directory (in-process and cross-process).

    Ownership is decided by the operating system: one open handle carries an
    exclusive ``flock`` (POSIX) or a one-byte range lock (Windows).  The handle
    stays open for the whole ownership, so closing it - or the death of the
    process - releases the lock.  ``release`` never touches the file: only this
    handle and its own lock are dropped.
    """

    def __init__(
        self,
        paths: MergedPaths,
        *,
        token: str,
        pid: int,
        created_at: str,
        stale_takeover: bool = False,
    ) -> None:
        self.paths = paths
        self.path = paths.directory / LOCK_NAME
        self.token = token
        self.pid = pid
        self.created_at = created_at
        self.acquired_at = time.time()
        #: Kept for callers of the previous contract.  A stale takeover no
        #: longer exists, so it is always ``False``.
        self.stale_takeover = stale_takeover
        #: The diagnostic record this handle wrote (never used for ownership).
        self.metadata: dict[str, Any] = {}
        self._descriptor: int | None = None
        self._mutex: threading.Lock | None = None
        self._released = False

    @property
    def released(self) -> bool:
        return self._released

    @property
    def descriptor(self) -> int | None:
        """The open handle carrying the OS lock (``None`` once released)."""
        return self._descriptor

    def _record_metadata(self) -> None:
        """Write the diagnostic record; the OS lock alone decides ownership."""
        descriptor = self._descriptor
        if descriptor is None:
            raise MergeLockError(
                "the lock handle was closed before its metadata was written"
            )
        payload = _lock_metadata(self.pid, self.created_at, self.token)
        try:
            os.lseek(descriptor, 0, os.SEEK_SET)
            written = 0
            while written < len(payload):
                written += os.write(descriptor, payload[written:])
            os.ftruncate(descriptor, written)
            os.fsync(descriptor)
        except OSError as exc:
            raise MergeLockError(
                f"cannot record lock metadata: {type(exc).__name__}: {exc}"
            ) from None
        self.metadata = {
            "pid": self.pid,
            "host": socket.gethostname(),
            "created_at": self.created_at,
            "token": self.token,
        }

    def release(self) -> bool:
        """Drop this handle's OS lock and close it; never touches the file."""
        if self._released:
            return False
        self._released = True
        held = False
        descriptor, self._descriptor = self._descriptor, None
        if descriptor is not None:
            _drop_os_lock(descriptor)
            try:
                os.close(descriptor)
            except OSError:  # pragma: no cover - a failing close still ends it
                held = False
            else:
                held = True
        mutex, self._mutex = self._mutex, None
        if mutex is not None:
            try:
                mutex.release()
            except RuntimeError:  # pragma: no cover - defensive
                pass
        return held

    def __enter__(self) -> "MergedLock":
        return self

    def __exit__(self, *_exc_info: Any) -> None:
        self.release()

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "pid": self.pid,
            "created_at": self.created_at,
            "stale_takeover": self.stale_takeover,
            "released": self.released,
            "held": self._descriptor is not None,
        }


def acquire_merged_lock(
    paths: MergedPaths | None = None,
    *,
    root: Path | str | None = None,
    now: datetime | None = None,
    takeover_stale: bool = True,
) -> MergedLock:
    """Take the merge directory for this thread and process, or raise.

    Two layers: a per-directory :class:`threading.Lock` (non-blocking, so a
    concurrent thread is refused immediately) and a non-blocking exclusive lock
    on the constant ``merge.lock`` file, carried by an open handle for the whole
    ownership.  The file is never renamed, restored or deleted, so the lock
    always refers to the same file; a process that dies drops the lock in the
    kernel and the next writer acquires it straight away.

    ``takeover_stale`` is accepted for compatibility with the previous contract
    and has no effect: there is no stale takeover any more.
    """
    target = paths or merged_paths(root)
    directory = target.directory
    try:
        directory.mkdir(parents=True, exist_ok=True)
        key = str(directory.resolve())
    except OSError as exc:
        raise MergeLockError(
            f"cannot prepare the merge directory: {type(exc).__name__}: {exc}"
        ) from None

    mutex = _thread_mutex(key)
    if not mutex.acquire(blocking=False):
        raise MergeBusyError(
            "merge is busy: another operation in this process is preparing the source"
        )

    try:
        descriptor = _open_lock_file(directory / LOCK_NAME)
    except OSError as exc:
        mutex.release()
        raise MergeLockError(
            f"cannot open {LOCK_NAME}: {type(exc).__name__}: {exc}"
        ) from None

    try:
        _acquire_os_lock(descriptor)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:  # pragma: no cover - closing twice is harmless
            pass
        mutex.release()
        raise

    handle = MergedLock(
        target,
        token=uuid.uuid4().hex,
        pid=os.getpid(),
        created_at=_now_iso(now),
    )
    handle._descriptor = descriptor
    handle._mutex = mutex
    try:
        handle._record_metadata()
    except BaseException:
        handle.release()
        raise
    return handle


# ------------------------------------------------------------------- storage
@dataclass(frozen=True)
class MergedPaths:
    """Locations written by the merge engine (never a provider directory)."""

    directory: Path
    active: Path
    manifest: Path
    journal: Path
    previous_active: Path
    previous_manifest: Path

    def to_dict(self) -> dict[str, str]:
        return {
            "directory": str(self.directory),
            "active": str(self.active),
            "manifest": str(self.manifest),
            "journal": str(self.journal),
            "previous_active": str(self.previous_active),
            "previous_manifest": str(self.previous_manifest),
        }


def merged_paths(root: Path | str | None = None) -> MergedPaths:
    """``<root>/sources/_merged``; no directory is created here."""
    base = Path(root) if root is not None else app_data_dir()
    directory = base / "sources" / MERGED_DIR_NAME
    return MergedPaths(
        directory=directory,
        active=directory / ACTIVE_NAME,
        manifest=directory / MANIFEST_NAME,
        journal=directory / JOURNAL_NAME,
        previous_active=directory / f"{ACTIVE_NAME}{PREVIOUS_SUFFIX}",
        previous_manifest=directory / f"{MANIFEST_NAME}{PREVIOUS_SUFFIX}",
    )


def _write_synced(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _fsync_directory(directory: Path) -> None:
    """Best effort directory sync; Windows cannot open directories this way."""
    if os.name == "nt":
        return
    try:
        descriptor = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def _replace(source: Path, target: Path) -> None:
    """Single seam over ``os.replace`` so tests can inject failures."""
    os.replace(source, target)


def _temp_sibling(path: Path, suffix: str) -> Path:
    """``.NAME.<nonce>.tmp`` in the same directory - the only temp name used."""
    return path.parent / f".{path.name}.{suffix}.tmp"


def _copy_atomically(source: Path, target: Path) -> None:
    """Replace ``target`` with a copy of ``source`` without truncating it.

    The bytes are written to a temporary sibling, ``fsync``-ed and published
    with ``os.replace``, so an interrupted copy can never leave a half-written
    rollback file behind under the final name.
    """
    temporary = _temp_sibling(target, uuid.uuid4().hex)
    try:
        _write_synced(temporary, source.read_bytes())
        _replace(temporary, target)
    except OSError:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _remove_journal(target: MergedPaths) -> bool:
    """Delete the in-flight marker; ``False`` when that is not possible."""
    try:
        target.journal.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _previous_generation(target: MergedPaths) -> MergedVerification:
    """Strict verification of the ``.prev`` pair, on its own merits."""
    return _verify_pair(target.previous_active, target.previous_manifest)


def _previous_generation_ready(target: MergedPaths) -> bool:
    return _previous_generation(target).ok


def verify_previous_generation(
    paths: MergedPaths | None = None,
) -> MergedVerification:
    """Strict verification of the saved rollback pair (``active.txt.prev``)."""
    return _previous_generation(paths or merged_paths())


#: Safety copies taken before an explicit restore, so a failed restore can put
#: the working generation back.  They are only written when the live pair is
#: itself valid.
RESTORE_ACTIVE_BACKUP = "active.txt.before-restore"
RESTORE_MANIFEST_BACKUP = "manifest.json.before-restore"


def restore_previous_generation(
    paths: MergedPaths | None = None,
) -> tuple[MergedPaths, MergedVerification]:
    """Atomically publish the saved ``.prev`` pair over the live generation.

    The rollback pair is verified *before* anything is touched and never
    consumed.  A valid live pair is first copied to ``active.txt.before-restore``
    / ``manifest.json.before-restore``; if publishing or the final verification
    fails, those copies are put back.  The merge lock serialises this with
    scans and other restores, so two writers can never interleave.

    Returns the paths and the verification of the restored pair.  Raises
    :class:`MergeError` when there is no valid backup, and lets
    :class:`MergeBusyError` through when another writer owns the directory.
    """
    target = paths or merged_paths()
    lock = acquire_merged_lock(target)
    try:
        source = _previous_generation(target)
        if not source.ok:
            raise MergeError(
                "the backup generation is not usable: "
                f"{source.reason}"
            )
        current = verify_merged(target)
        safety_active = target.directory / RESTORE_ACTIVE_BACKUP
        safety_manifest = target.directory / RESTORE_MANIFEST_BACKUP
        took_safety_copy = False
        if current.ok:
            _copy_atomically(target.active, safety_active)
            _copy_atomically(target.manifest, safety_manifest)
            took_safety_copy = True
        try:
            _copy_atomically(target.previous_active, target.active)
            _copy_atomically(target.previous_manifest, target.manifest)
            _fsync_directory(target.directory)
            restored = verify_merged(target)
            if not restored.ok:
                raise MergeError(
                    "the restored generation did not verify: " f"{restored.reason}"
                )
            if restored.active_sha256 != source.active_sha256:
                raise MergeError(
                    "the restored generation is not the verified backup "
                    f"({restored.active_sha256} != {source.active_sha256})"
                )
        except Exception:
            if took_safety_copy:
                try:
                    _copy_atomically(safety_active, target.active)
                    _copy_atomically(safety_manifest, target.manifest)
                except OSError:
                    pass
            raise
        return target, restored
    finally:
        lock.release()


def _snapshot_previous(target: MergedPaths) -> None:
    """Copy the (already verified) live pair to ``.prev``.

    Both copies are written to temporary siblings and ``fsync``-ed first, so a
    failure while writing never touches the existing ``.prev`` files.  A crash
    between the two ``os.replace`` calls leaves an asymmetric pair, which
    strict verification rejects instead of accepting as rollback material;
    :func:`recover_merged` then repairs it from the verified live pair with
    this same safe write path.
    """
    suffix = uuid.uuid4().hex
    plan = (
        (
            _temp_sibling(target.previous_active, suffix),
            target.active,
            target.previous_active,
        ),
        (
            _temp_sibling(target.previous_manifest, suffix),
            target.manifest,
            target.previous_manifest,
        ),
    )
    try:
        for temporary, source, _destination in plan:
            _write_synced(temporary, source.read_bytes())
    except OSError:
        for temporary, _source, _destination in plan:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    try:
        for temporary, _source, destination in plan:
            _replace(temporary, destination)
        _fsync_directory(target.directory)
    finally:
        for temporary, _source, _destination in plan:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def _republish_previous(target: MergedPaths) -> bool:
    """Copy a verified ``.prev`` pair back over the live pair.

    ``.prev`` is never consumed: an interrupted recovery must stay repeatable,
    so the rollback material stays available until a later save replaces it.
    """
    try:
        _copy_atomically(target.previous_active, target.active)
        _copy_atomically(target.previous_manifest, target.manifest)
        _fsync_directory(target.directory)
    except OSError:
        return False
    return True


def _quarantine(path: Path) -> Path | None:
    """Move one generation file aside so it can never be read as a generation."""
    isolated = path.with_name(f"{path.name}.orphan")
    try:
        _replace(path, isolated)
    except OSError:
        return None
    return isolated


def _isolate_orphans(target: MergedPaths) -> list[Path]:
    """A file whose partner is missing cannot be a generation: isolate it.

    Nothing is removed: the bytes are kept under ``<name>.orphan`` for
    inspection, and a second recovery run finds nothing left to move.
    """
    moved: list[Path] = []
    has_active = target.active.is_file()
    has_manifest = target.manifest.is_file()
    if has_active == has_manifest:
        return moved
    lonely = target.active if has_active else target.manifest
    isolated = _quarantine(lonely)
    if isolated is not None:
        moved.append(isolated)
    return moved


def _rollback_after_failed_publish(
    target: MergedPaths, *, had_active: bool, had_manifest: bool
) -> str:
    """Best effort undo of a half-published generation; returns the outcome.

    Only a verified ``.prev`` pair is ever published back.  Without one, files
    that did not exist before this save are removed so a lone ``active.txt``
    cannot pass for a generation, and the marker is kept for recovery.
    """
    if _previous_generation_ready(target):
        if _republish_previous(target) and verify_merged(target).ok:
            _remove_journal(target)
            return "previous_generation_restored"
        return "rollback_failed: previous generation could not be republished"
    removed = False
    try:
        if not had_active:
            target.active.unlink(missing_ok=True)
            removed = True
        if not had_manifest:
            target.manifest.unlink(missing_ok=True)
            removed = True
    except OSError as exc:
        return f"rollback_failed: {type(exc).__name__}: {exc}"
    if removed:
        return "partial_generation_removed"
    return "rollback_unavailable: no consistent previous generation"


def save_merged_result(
    result: MergedSourceResult,
    *,
    paths: MergedPaths | None = None,
    root: Path | str | None = None,
) -> MergedPaths:
    """Write ``active.txt`` and ``manifest.json`` as one guarded generation.

    Two separate ``os.replace`` calls cannot be atomic together, so the pair is
    handled as a *transaction with a commit record*:

    1. both new files are written to ``.tmp`` siblings and ``fsync``-ed;
    2. if the current pair verifies, it is copied to ``active.txt.prev`` /
       ``manifest.json.prev`` through temporary files and ``os.replace``
       (a damaged current pair never overwrites the existing ``.prev``);
    3. ``_pending.json`` is published atomically (the in-flight marker);
    4. ``active.txt`` is replaced, then ``manifest.json`` (the commit record);
    5. the previous copies are kept, the marker is removed.

    ``manifest.json`` carries the SHA-256 of exactly the ``active.txt`` bytes, so
    a reader can always detect the small window between steps 4a and 4b.  If a
    replacement fails, the verified ``.prev`` pair is published back and
    :class:`MergeSaveError` is raised; if that is not possible the marker is
    left behind for :func:`recover_merged`.
    """
    target = paths or merged_paths(root)
    directory = target.directory
    directory.mkdir(parents=True, exist_ok=True)

    active_bytes = result.active_bytes
    manifest_bytes = (
        json.dumps(result.to_manifest(), ensure_ascii=False, indent=2) + "\n"
    ).encode("utf-8")

    suffix = uuid.uuid4().hex
    active_tmp = directory / f".{ACTIVE_NAME}.{suffix}.tmp"
    manifest_tmp = directory / f".{MANIFEST_NAME}.{suffix}.tmp"
    journal_tmp = directory / f".{JOURNAL_NAME}.{suffix}.tmp"

    had_active = target.active.is_file()
    had_manifest = target.manifest.is_file()

    # Only a pair that fully verifies may become rollback material: a damaged
    # previous generation must never replace a good ``.prev`` copy.
    current = verify_merged(target)

    try:
        _write_synced(active_tmp, active_bytes)
        _write_synced(manifest_tmp, manifest_bytes)

        if current.ok:
            _snapshot_previous(target)

        journal = {
            "schema_version": SCHEMA_VERSION,
            "active_sha256": hashlib.sha256(active_bytes).hexdigest(),
            "active": ACTIVE_NAME,
            "manifest": MANIFEST_NAME,
        }
        _write_synced(
            journal_tmp,
            (json.dumps(journal, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        )
        _replace(journal_tmp, target.journal)
    except OSError as exc:
        for leftover in (active_tmp, manifest_tmp, journal_tmp):
            try:
                leftover.unlink(missing_ok=True)
            except OSError:
                pass
        raise MergeSaveError(
            f"cannot stage merged generation: {type(exc).__name__}: {exc}"
        ) from None

    try:
        _replace(active_tmp, target.active)
        _replace(manifest_tmp, target.manifest)
        _fsync_directory(directory)
    except OSError as exc:
        detail = _rollback_after_failed_publish(
            target, had_active=had_active, had_manifest=had_manifest
        )
        raise MergeSaveError(
            f"cannot publish merged generation: {type(exc).__name__}: {exc}",
            rollback=detail,
            active_sha256=hashlib.sha256(active_bytes).hexdigest(),
        ) from None
    finally:
        for leftover in (active_tmp, manifest_tmp, journal_tmp):
            try:
                leftover.unlink(missing_ok=True)
            except OSError:
                pass

    try:
        target.journal.unlink(missing_ok=True)
        _fsync_directory(directory)
    except OSError:
        # The generation itself is complete; a stale marker is harmless because
        # verify_merged/recover_merged compare hashes, not the marker alone.
        pass
    return target


def merge_and_save(
    sources: Sequence[ResolvedProviderSource],
    *,
    root: Path | str | None = None,
    paths: MergedPaths | None = None,
    now: datetime | None = None,
    failures: Mapping[str, str] | None = None,
) -> MergedSourceResult:
    """Merge ``sources`` and store the result under ``sources/_merged/``."""
    result = merge_sources(sources, now=now, failures=failures)
    save_merged_result(result, paths=paths, root=root)
    return result


# ---------------------------------------------------------------- verification
#: Values of :attr:`MergedVerification.manifest_state`.  Recovery must tell
#: these three failures apart: a manifest written by a newer build is not
#: damage and must never be "repaired" by overwriting it.
MANIFEST_STATE_OK = "ok"
MANIFEST_STATE_MISSING = "missing"
MANIFEST_STATE_DAMAGED = "damaged"
MANIFEST_STATE_UNSUPPORTED = "unsupported_schema_version"


@dataclass(frozen=True)
class MergedVerification:
    """Consistency report for the stored pair."""

    ok: bool
    reason: str
    active_sha256: str | None = None
    manifest_sha256: str | None = None
    manifest: dict[str, Any] | None = None
    pending: bool = False
    #: Every structural/consistency problem found, most important first.
    problems: tuple[str, ...] = ()
    #: ``manifest["result"]`` when it is a valid value, otherwise ``None``.
    result: str | None = None
    #: ``manifest["complete"]`` when it is a boolean, otherwise ``None``.
    #: ``ok`` describes the stored pair; ``complete`` describes the generation.
    complete: bool | None = None
    #: Why the pair is not usable: ``ok``, ``missing`` (one of the two files is
    #: absent), ``damaged`` (unreadable, not JSON or not structurally valid) or
    #: ``unsupported_schema_version`` (written by a newer build, which this one
    #: neither repairs nor overwrites).
    manifest_state: str = MANIFEST_STATE_OK
    #: ``manifest["schema_version"]`` when it is a real integer, else ``None``.
    schema_version: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "reason": self.reason,
            "active_sha256": self.active_sha256,
            "manifest_sha256": self.manifest_sha256,
            "pending": self.pending,
            "result": self.result,
            "complete": self.complete,
            "manifest_state": self.manifest_state,
            "schema_version": self.schema_version,
            "problems": list(self.problems),
        }


def _read_manifest(path: Path) -> dict[str, Any] | None:
    """``None`` when ``path`` is absent, unreadable or not a JSON object."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return raw if isinstance(raw, dict) else None


def load_merged_manifest(paths: MergedPaths | None = None) -> dict[str, Any] | None:
    """Read ``manifest.json``; ``None`` when it is absent or not a JSON object."""
    target = paths or merged_paths()
    return _read_manifest(target.manifest)


#: SHA-256 as written into the manifest: lowercase hex, 64 characters.
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

#: The only allowed ``result`` values.
_RESULT_VALUES = ("complete", "partial")

#: Fields every ``sources[]`` entry must carry (see :class:`MergedProviderInfo`).
_SOURCE_FIELDS = (
    "provider_id",
    "kind",
    "sha256",
    "sha_verified",
    "prefixes",
    "version",
    "stale",
    "status",
    "fallback",
)

#: Fields every ``errors[]`` entry must carry (see :class:`MergeSourceError`).
_ERROR_FIELDS = ("provider_id", "reason", "detail")


def _is_int(value: Any) -> bool:
    """``True`` for a real integer; ``bool`` is not a count."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _is_canonical_prefix(value: Any) -> bool:
    """True for a CIDR exactly in the form the merge engine writes."""
    if not isinstance(value, str):
        return False
    try:
        network = ipaddress.IPv4Network(value)
    except ValueError:
        return False
    return 16 <= network.prefixlen <= 24 and str(network) == value


def _sources_problems(sources: Any, problems: list[str]) -> set[str]:
    """Validate ``sources[]``; return the provider ids the entries declare."""
    known: set[str] = set()
    if not isinstance(sources, list):
        problems.append("sources must be a list of provider records")
        return known
    if not sources:
        problems.append("sources must not be empty")
        return known
    for index, entry in enumerate(sources):
        where = f"sources[{index}]"
        if not isinstance(entry, dict):
            problems.append(f"{where} must be a JSON object")
            continue
        missing = [field for field in _SOURCE_FIELDS if field not in entry]
        if missing:
            problems.append(f"{where} is missing {', '.join(missing)}")
            continue
        provider_id = entry["provider_id"]
        if not is_valid_source_id(provider_id):
            problems.append(f"{where}.provider_id is not a valid provider id: {provider_id!r}")
        elif provider_id in known:
            problems.append(f"{where}.provider_id {provider_id!r} is duplicated")
        else:
            known.add(provider_id)
        kind = entry["kind"]
        if not isinstance(kind, str) or kind not in SOURCE_TYPES:
            problems.append(f"{where}.kind must be one of {list(SOURCE_TYPES)}, got {kind!r}")
        sha = entry["sha256"]
        if not isinstance(sha, str) or (sha and not _is_sha256(sha)):
            problems.append(f"{where}.sha256 must be empty or a 64-character SHA-256")
        if not isinstance(entry["sha_verified"], bool):
            problems.append(f"{where}.sha_verified must be a boolean")
        if not _is_int(entry["prefixes"]) or entry["prefixes"] < 0:
            problems.append(f"{where}.prefixes must be a non-negative integer")
        version = entry["version"]
        if version is not None and not isinstance(version, str):
            problems.append(f"{where}.version must be a string or null")
        for flag in ("stale", "fallback"):
            if not isinstance(entry[flag], bool):
                problems.append(f"{where}.{flag} must be a boolean")
        status = entry["status"]
        if not isinstance(status, str) or not status:
            problems.append(f"{where}.status must be a non-empty string")
    return known


def _provenance_problems(
    provenance: Any, parsed_cidrs: set[str], known: set[str], problems: list[str]
) -> None:
    """Every CIDR of ``active.txt`` must be attributed, and only to real sources."""
    if not isinstance(provenance, dict):
        problems.append("provenance must be an object keyed by CIDR")
        return
    for cidr, declared in provenance.items():
        where = f"provenance[{cidr!r}]"
        if not _is_canonical_prefix(cidr):
            problems.append(f"{where} is not a canonical IPv4 /16../24 prefix")
        elif cidr not in parsed_cidrs:
            problems.append(f"{where} refers to a prefix that is not in active.txt")
        if not isinstance(declared, list) or not declared:
            problems.append(f"{where} must be a non-empty list of provider ids")
            continue
        seen: set[str] = set()
        for provider_id in declared:
            if not is_valid_source_id(provider_id):
                problems.append(f"{where} lists an invalid provider id: {provider_id!r}")
                continue
            if provider_id in seen:
                problems.append(f"{where} lists {provider_id!r} twice")
                continue
            seen.add(provider_id)
            if provider_id not in known:
                problems.append(f"{where} references unknown provider {provider_id!r}")
    for cidr in sorted(parsed_cidrs):
        if cidr not in provenance:
            problems.append(f"provenance has no entry for {cidr} from active.txt")


def _errors_problems(errors: Any, problems: list[str]) -> None:
    """Validate ``errors[]`` records."""
    if not isinstance(errors, list):
        problems.append("errors must be a list of error records")
        return
    for index, entry in enumerate(errors):
        where = f"errors[{index}]"
        if not isinstance(entry, dict):
            problems.append(f"{where} must be a JSON object")
            continue
        missing = [field for field in _ERROR_FIELDS if field not in entry]
        if missing:
            problems.append(f"{where} is missing {', '.join(missing)}")
            continue
        if not is_valid_source_id(entry["provider_id"]):
            problems.append(f"{where}.provider_id is not a valid provider id")
        if not isinstance(entry["reason"], str) or not entry["reason"]:
            problems.append(f"{where}.reason must be a non-empty string")
        if not isinstance(entry["detail"], str):
            problems.append(f"{where}.detail must be a string")


def _generation_problems(
    manifest: dict[str, Any], payload: bytes, parsed_cidrs: set[str]
) -> list[str]:
    """Every structural and cross-field problem of one stored generation."""
    problems: list[str] = []

    schema = manifest.get("schema_version")
    if not _is_int(schema):
        problems.append("schema_version must be an integer")
    elif schema != SCHEMA_VERSION:
        problems.append(
            f"unsupported schema_version {schema!r}; this build reads {SCHEMA_VERSION}"
        )

    generated_at = manifest.get("generated_at")
    if not isinstance(generated_at, str) or not generated_at.strip():
        problems.append("generated_at must be a non-empty ISO-8601 string")
    else:
        try:
            datetime.fromisoformat(generated_at)
        except ValueError:
            problems.append(f"generated_at is not a valid timestamp: {generated_at!r}")

    result = manifest.get("result")
    if not isinstance(result, str) or result not in _RESULT_VALUES:
        problems.append(f"result must be one of {list(_RESULT_VALUES)}, got {result!r}")

    complete = manifest.get("complete")
    if not isinstance(complete, bool):
        problems.append(f"complete must be a boolean, got {complete!r}")

    declared_sha = manifest.get("active_sha256")
    if not _is_sha256(declared_sha):
        problems.append("active_sha256 must be a lowercase 64-character SHA-256")
    elif declared_sha != hashlib.sha256(payload).hexdigest():
        problems.append("active.txt does not match manifest.active_sha256")

    size = manifest.get("bytes")
    if not _is_int(size) or size < 0:
        problems.append(f"bytes must be a non-negative integer, got {size!r}")
    elif size != len(payload):
        problems.append(f"bytes is {size} but active.txt has {len(payload)} bytes")

    unique = manifest.get("unique_prefixes")
    if not _is_int(unique) or unique < 0:
        problems.append(f"unique_prefixes must be a non-negative integer, got {unique!r}")
    elif unique != len(parsed_cidrs):
        problems.append(
            f"unique_prefixes is {unique} but active.txt has {len(parsed_cidrs)} prefixes"
        )

    sources = manifest.get("sources")
    known = _sources_problems(sources, problems)

    source_count = manifest.get("source_count")
    if not _is_int(source_count) or source_count < 0:
        problems.append(
            f"source_count must be a non-negative integer, got {source_count!r}"
        )
    elif isinstance(sources, list) and source_count != len(sources):
        problems.append(
            f"source_count is {source_count} but sources has {len(sources)} entries"
        )

    _provenance_problems(manifest.get("provenance"), parsed_cidrs, known, problems)

    errors = manifest.get("errors")
    _errors_problems(errors, problems)

    error_count = manifest.get("error_count")
    if not _is_int(error_count) or error_count < 0:
        problems.append(f"error_count must be a non-negative integer, got {error_count!r}")
    elif isinstance(errors, list) and error_count != len(errors):
        problems.append(
            f"error_count is {error_count} but errors has {len(errors)} entries"
        )

    if isinstance(result, str) and result in _RESULT_VALUES and isinstance(complete, bool):
        if complete != (result == "complete"):
            problems.append(f"result {result!r} contradicts complete={complete}")
    if isinstance(complete, bool):
        if complete and isinstance(errors, list) and errors:
            problems.append("a complete generation must not list source errors")
        if not complete and isinstance(errors, list) and not errors:
            problems.append("a partial generation must explain what is missing in errors")

    return problems


def _verify_pair(active: Path, manifest_path: Path) -> MergedVerification:
    """Strict verification of one ``active``/``manifest`` pair of files.

    Used for the live generation and for the ``.prev`` pair alike; ``pending``
    is always ``False`` here because it describes the directory, not the pair.

    ``manifest_state`` separates the three failures recovery must not confuse:
    ``missing`` (a file is absent), ``damaged`` (unreadable, not JSON, or not
    structurally valid) and ``unsupported_schema_version`` (the manifest was
    written by a newer build; this one must never overwrite or restore over it).
    """
    if not active.is_file() or not manifest_path.is_file():
        missing = active.name if not active.is_file() else manifest_path.name
        problem = f"missing {missing}"
        return MergedVerification(
            False,
            problem,
            problems=(problem,),
            manifest_state=MANIFEST_STATE_MISSING,
        )
    try:
        payload = active.read_bytes()
    except OSError as exc:
        problem = f"unreadable {active.name}: {type(exc).__name__}"
        return MergedVerification(
            False,
            problem,
            problems=(problem,),
            manifest_state=MANIFEST_STATE_DAMAGED,
        )
    active_sha = hashlib.sha256(payload).hexdigest()
    manifest = _read_manifest(manifest_path)
    if manifest is None:
        problem = "manifest is missing or not valid JSON"
        return MergedVerification(
            False,
            problem,
            active_sha256=active_sha,
            problems=(problem,),
            manifest_state=MANIFEST_STATE_DAMAGED,
        )

    declared = manifest.get("active_sha256")
    result = manifest.get("result")
    complete = manifest.get("complete")
    schema = manifest.get("schema_version")
    common: dict[str, Any] = {
        "active_sha256": active_sha,
        "manifest_sha256": declared if isinstance(declared, str) else None,
        "manifest": manifest,
        "result": result if isinstance(result, str) and result in _RESULT_VALUES else None,
        "complete": complete if isinstance(complete, bool) else None,
        "schema_version": schema if _is_int(schema) else None,
    }

    # A newer schema is not damage: the build that wrote it knows how to read
    # it, this one does not, so it is reported as its own state and left alone.
    if _is_int(schema) and schema > SCHEMA_VERSION:
        problem = f"unsupported schema_version {schema!r}; this build reads {SCHEMA_VERSION}"
        return MergedVerification(
            False,
            problem,
            problems=(problem,),
            manifest_state=MANIFEST_STATE_UNSUPPORTED,
            **common,
        )

    parsed_cidrs = {str(network) for network in parse_networks_bytes(payload)}
    problems = _generation_problems(manifest, payload, parsed_cidrs)
    if problems:
        return MergedVerification(
            False,
            problems[0],
            problems=tuple(problems),
            manifest_state=MANIFEST_STATE_DAMAGED,
            **common,
        )
    return MergedVerification(True, "consistent", **common)


def verify_merged(
    paths: MergedPaths | None = None, *, root: Path | str | None = None
) -> MergedVerification:
    """Check that ``manifest.json`` fully describes the ``active.txt`` next to it.

    ``ok`` means "this stored generation is structurally valid and internally
    consistent"; it says nothing about how many providers contributed.  A
    correctly stored *partial* generation is ``ok=True`` with
    ``complete=False`` and ``result="partial"``, so callers must read those
    fields to tell a full generation from an incomplete one.

    ``active.txt`` is read exactly once: that snapshot is hashed, counted and
    parsed, so the three checks can never describe two different versions of
    the file.  Every problem found is listed in ``problems``; ``reason`` is the
    first of them.  ``_pending.json`` is reported through ``pending`` and is
    neither treated as damage on its own nor removed here.
    """
    target = paths or merged_paths(root)
    return replace(_verify_pair(target.active, target.manifest), pending=target.journal.exists())


#: Statuses returned by :func:`recover_merged`.
RECOVER_CONSISTENT = "consistent"
RECOVER_RESTORED = "restored"
RECOVER_INCONSISTENT = "inconsistent"
RECOVER_UNSUPPORTED_SCHEMA = "unsupported_schema_version"


@dataclass(frozen=True)
class RecoveryReport:
    """Outcome of one :func:`recover_merged_report` call.

    ``status`` is exactly what :func:`recover_merged` returns, so the plain
    string API keeps working; the remaining fields only add diagnostics.
    """

    status: str
    detail: str = ""
    #: True when an unusable ``.prev`` pair was replaced by the live pair.
    previous_refreshed: bool = False
    #: :attr:`MergedVerification.manifest_state` of the live pair, or the
    #: ``unsupported_schema_version`` state when recovery refused to touch it.
    manifest_state: str = MANIFEST_STATE_OK
    #: ``manifest["schema_version"]`` of the live manifest, when it is an int.
    schema_version: int | None = None
    #: Every problem that kept the state from being repaired.
    problems: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "detail": self.detail,
            "previous_refreshed": self.previous_refreshed,
            "manifest_state": self.manifest_state,
            "schema_version": self.schema_version,
            "problems": list(self.problems),
        }


def _unsupported_manifest_version(target: MergedPaths) -> int | None:
    """The live manifest's ``schema_version`` when it is newer than this build.

    Read from the file itself, so a pair whose ``active.txt`` is missing or
    damaged is still recognised as belonging to a newer build and left alone.
    """
    manifest = _read_manifest(target.manifest)
    if manifest is None:
        return None
    schema = manifest.get("schema_version")
    if _is_int(schema) and schema > SCHEMA_VERSION:
        return schema
    return None


def _previous_pair_present(target: MergedPaths) -> bool:
    """True when at least one ``.prev`` file exists (any shape)."""
    return target.previous_active.exists() or target.previous_manifest.exists()


def _refresh_previous(target: MergedPaths) -> bool:
    """Republish a verified live pair as the ``.prev`` pair.

    Only called for a live pair that just passed :func:`verify_merged`, and only
    through :func:`_snapshot_previous` (temporary siblings, ``fsync``,
    ``os.replace``) - the final ``.prev`` files are never written in place.
    The result is reported as healthy only when the same strict check used
    everywhere else accepts it, so a crash in the middle is never mistaken for
    success.
    """
    try:
        _snapshot_previous(target)
    except OSError:
        return False
    return _previous_generation_ready(target)


def recover_merged_report(
    paths: MergedPaths | None = None, *, root: Path | str | None = None
) -> RecoveryReport:
    """Bring the pair back to a consistent state after an interrupted save.

    Returns a :class:`RecoveryReport` whose ``status`` is ``consistent`` (the
    live pair verifies; a leftover marker is finished and removed, and an
    unusable ``.prev`` pair is rebuilt from that verified live pair),
    ``restored`` (a verified ``.prev`` pair was published back and the result
    verified), ``inconsistent`` (nothing could be repaired - the cause is in
    ``problems``) or ``unsupported_schema_version`` (the manifest was written by
    a newer build; nothing at all is touched).

    Two ``os.replace`` calls are not one atomic operation, so the pair is
    treated as a transaction: the marker is only removed once the live pair has
    been verified, ``.prev`` is only published when it passes the same strict
    check, and a newer schema is never overwritten by older rollback material.
    Repeated calls on one state return the same answer.
    """
    target = paths or merged_paths(root)

    # F2: a generation written by a newer build is not damage.  Refuse before
    # removing the marker, quarantining a lone file or republishing ``.prev``:
    # any of those could hide or destroy the only copy of that generation.
    newer = _unsupported_manifest_version(target)
    if newer is not None:
        return RecoveryReport(
            RECOVER_UNSUPPORTED_SCHEMA,
            detail=(
                f"manifest.json declares schema_version {newer} but this build reads "
                f"{SCHEMA_VERSION}; nothing was changed"
            ),
            manifest_state=MANIFEST_STATE_UNSUPPORTED,
            schema_version=newer,
        )

    live = verify_merged(target)

    # A: nothing to do.  B: the publication is complete, the marker is stale.
    if live.ok:
        _remove_journal(target)
        if _previous_pair_present(target) and not _previous_generation_ready(target):
            # F1: an interrupted ``.prev`` update left a pair that cannot be
            # used for rollback.  The live pair is verified, so it - not the
            # half-written old generation - becomes the new ``.prev``.
            if _refresh_previous(target):
                return RecoveryReport(
                    RECOVER_CONSISTENT,
                    detail="the previous generation was rebuilt from the live pair",
                    previous_refreshed=True,
                    manifest_state=live.manifest_state,
                    schema_version=live.schema_version,
                )
            return RecoveryReport(
                RECOVER_INCONSISTENT,
                detail=(
                    "the live pair is consistent but the previous generation could "
                    "not be rebuilt from it"
                ),
                manifest_state=live.manifest_state,
                schema_version=live.schema_version,
                problems=live.problems + _previous_generation(target).problems,
            )
        return RecoveryReport(
            RECOVER_CONSISTENT,
            manifest_state=live.manifest_state,
            schema_version=live.schema_version,
        )

    # C: a verified previous generation exists - publish it as one pair.
    if _previous_generation_ready(target):
        if _republish_previous(target) and verify_merged(target).ok:
            _remove_journal(target)
            return RecoveryReport(
                RECOVER_RESTORED,
                detail="the previous generation was republished and verified",
                manifest_state=MANIFEST_STATE_DAMAGED,
                schema_version=live.schema_version,
                problems=live.problems,
            )
        return RecoveryReport(
            RECOVER_INCONSISTENT,
            detail="the previous generation could not be republished; nothing was consumed",
            manifest_state=live.manifest_state,
            schema_version=live.schema_version,
            problems=live.problems,
        )

    # D: no usable rollback; E: a lone file is not a generation - isolate it.
    _isolate_orphans(target)
    return RecoveryReport(
        RECOVER_INCONSISTENT,
        detail=live.reason,
        manifest_state=live.manifest_state,
        schema_version=live.schema_version,
        problems=live.problems,
    )


def recover_merged(
    paths: MergedPaths | None = None, *, root: Path | str | None = None
) -> str:
    """Status of :func:`recover_merged_report` (``consistent``/``restored``/
    ``inconsistent``/``unsupported_schema_version``)."""
    return recover_merged_report(paths=paths, root=root).status


#: Base names of every temporary file this module creates (``.<base>.<hex>.tmp``).
_TEMP_BASENAMES = (
    ACTIVE_NAME,
    MANIFEST_NAME,
    JOURNAL_NAME,
    f"{ACTIVE_NAME}{PREVIOUS_SUFFIX}",
    f"{MANIFEST_NAME}{PREVIOUS_SUFFIX}",
)

_TEMP_NAME_RE = re.compile(
    r"^\.(?:"
    + "|".join(re.escape(name) for name in _TEMP_BASENAMES)
    + r")\.[0-9a-f]{32}\.tmp$"
)


def cleanup_merged_temp(
    paths: MergedPaths | None = None,
    *,
    root: Path | str | None = None,
    min_age: float = 60.0,
    now: float | None = None,
) -> list[Path]:
    """Remove stale temporary files left behind by an interrupted transaction.

    Only names this module itself creates are touched (``.<base>.<32 hex>.tmp``
    for ``active.txt``, ``manifest.json``, ``_pending.json`` and the two
    ``.prev`` files), only as regular files inside the merge directory, and only
    when older than ``min_age`` seconds so a running operation keeps its own
    files.  The directory itself must be a real directory, not a symlink, and
    every candidate is resolved before deletion, so nothing outside the merge
    directory can be reached.  Everything else is left alone and reported by
    omission; the returned list holds exactly the files that were removed.
    """
    target = paths or merged_paths(root)
    directory = target.directory
    removed: list[Path] = []
    if directory.is_symlink() or not directory.is_dir():
        return removed
    try:
        resolved_directory = directory.resolve()
    except OSError:
        return removed
    moment = time.time() if now is None else now
    try:
        candidates = sorted(directory.iterdir())
    except OSError:
        return removed
    for candidate in candidates:
        if _TEMP_NAME_RE.fullmatch(candidate.name) is None:
            continue
        if candidate.is_symlink() or not candidate.is_file():
            continue
        try:
            if candidate.resolve().parent != resolved_directory:
                continue
            age = moment - candidate.stat().st_mtime
        except OSError:
            continue
        if age < min_age:
            continue
        try:
            candidate.unlink()
        except OSError:
            continue
        removed.append(candidate)
    return removed


__all__ = [
    "ACTIVE_NAME",
    "JOURNAL_NAME",
    "MANIFEST_NAME",
    "MANIFEST_STATE_DAMAGED",
    "MANIFEST_STATE_MISSING",
    "MANIFEST_STATE_OK",
    "MANIFEST_STATE_UNSUPPORTED",
    "MERGED_DIR_NAME",
    "LOCK_NAME",
    "MergeBusyError",
    "MergeError",
    "MergeLockError",
    "MergeSaveError",
    "MergeSourceError",
    "MergeUnavailableError",
    "MergedLock",
    "MergedPaths",
    "MergedPrefix",
    "MergedProviderInfo",
    "MergedSourceResult",
    "MergedVerification",
    "PREVIOUS_SUFFIX",
    "RECOVER_CONSISTENT",
    "RECOVER_INCONSISTENT",
    "RECOVER_RESTORED",
    "RECOVER_UNSUPPORTED_SCHEMA",
    "RecoveryReport",
    "SCHEMA_VERSION",
    "acquire_merged_lock",
    "cleanup_merged_temp",
    "load_merged_manifest",
    "merge_and_save",
    "merge_sources",
    "merged_paths",
    "recover_merged",
    "recover_merged_report",
    "safe_error_text",
    "save_merged_result",
    "verify_merged",
]
