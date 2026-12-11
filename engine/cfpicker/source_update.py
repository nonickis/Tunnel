"""Safe download and atomic update of the local DrunkLeen prefix database.

The module is standalone on purpose: nothing here is wired into ``Scanner``,
Stage 1, the CLI or the GUI.  It reuses :mod:`cfpicker.source_db` for paths,
validation and metadata, and keeps every network operation behind an injectable
HTTP client so tests never touch the internet.

Safety rules:

* HTTPS only, certificate verification always on, redirects may not downgrade;
* request timeout 10 s, response capped at 8 MiB;
* the download is written to ``.tmp`` and validated *before* anything is
  replaced; a failed download, validation or write leaves the active database,
  the backup and the metadata untouched;
* the previous active database is copied to ``.bak`` only when it is valid;
* files are replaced with ``os.replace`` after ``fsync``;
* HTTP 304 only updates ``checked_at`` (and validators) when the active database
  is valid; otherwise a full unconditional download is performed.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urljoin, urlsplit

from . import USER_AGENT
from .source_db import (
    MIN_PREFIXES,
    SOURCE_URL,
    TTL_HOURS,
    SourcePaths,
    SourceUnavailableError,
    default_source_metadata,
    get_source_paths,
    inspect_source_file,
    is_source_update_due,
    load_source_metadata,
    resolve_source,
)

#: Hard limits; the caller cannot raise them, only lower them via arguments.
TIMEOUT_S = 10.0
MAX_BYTES = 8 * 1024 * 1024
MAX_ATTEMPTS = 3
BACKOFF_S = 0.5
RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}


class SourceUpdateError(RuntimeError):
    """Base error for update failures."""


class HttpFetchError(SourceUpdateError):
    def __init__(self, message: str, status: int | None = None, retryable: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.retryable = retryable


class InvalidSourceError(SourceUpdateError):
    """The downloaded content is not a usable database."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes
    url: str
    headers: dict[str, str]

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        for key, value in self.headers.items():
            if str(key).lower() != wanted:
                continue
            if isinstance(value, bytes):
                value = value.decode("latin-1", "replace")
            return value or None
        return None


HttpClient = Callable[[str, Mapping[str, str], float], HttpResponse]


@dataclass(frozen=True)
class UpdateResult:
    status: str  # "updated" | "not_modified" | "skipped" | "failed"
    metadata: dict[str, Any]
    resolved: dict[str, Any] | None = None
    http_status: int | None = None
    reason: str | None = None
    attempts: int = 0
    #: Outcome of a recovery after a failed metadata write:
    #: ``previous_active_restored``, ``new_active_removed`` or ``rollback_failed: …``.
    rollback: str | None = None

    @property
    def changed(self) -> bool:
        return self.status == "updated"

    @property
    def ok(self) -> bool:
        return self.status in {"updated", "not_modified", "skipped"}


# ----------------------------------------------------------------------- HTTP
def require_https(url: str) -> str:
    """Return ``url`` if it is an absolute HTTPS URL with a host."""
    parts = urlsplit(str(url))
    if parts.scheme.lower() != "https":
        raise SourceUpdateError(f"refusing non-HTTPS URL: {url}")
    if not parts.hostname:
        raise SourceUpdateError(f"URL has no host: {url}")
    return str(url)


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse scheme downgrades and verify the final URL after a redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        target = urljoin(req.full_url, newurl)
        require_https(target)
        return super().redirect_request(req, fp, code, msg, headers, target)


def _is_android() -> bool:
    """python-for-android sets ``sys.getandroidapilevel``."""
    return hasattr(sys, "getandroidapilevel")


def certifi_bundle() -> Path | None:
    """The certifi CA bundle when it is actually present on disk."""
    try:
        import certifi  # optional dependency; not needed on every platform
    except Exception:  # noqa: BLE001 - any import problem means "unavailable"
        return None
    try:
        path = Path(certifi.where())
        if path.is_file() and path.stat().st_size > 0:
            return path
    except (OSError, TypeError, ValueError):
        pass
    return None


def ssl_context(ca_bundle: str | Path | None = None) -> ssl.SSLContext:
    """A verifying TLS context; never falls back to an insecure one.

    Mood: prefer certifi (works inside the Android APK where the OpenSSL
    default CA paths are empty), fall back to the platform store on desktop.
    On Android a missing bundle is a hard error instead of an unverified
    request, and hostname/chain checks are always on.
    """
    if ca_bundle is not None:
        path = Path(ca_bundle)
        if not path.is_file() or path.stat().st_size == 0:
            raise SourceUpdateError(f"CA bundle is missing or empty: {path}")
        context = ssl.create_default_context(cafile=str(path))
    else:
        bundle = certifi_bundle()
        if bundle is not None:
            context = ssl.create_default_context(cafile=str(bundle))
        elif _is_android():
            raise SourceUpdateError(
                "no CA bundle available on Android: add the certifi package to the APK"
            )
        else:
            context = ssl.create_default_context()
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    return context


def _read_capped(response: Any, limit: int) -> bytes:
    declared = response.headers.get("Content-Length")
    if declared:
        try:
            if int(declared) > limit:
                raise InvalidSourceError("response_too_large", f"{declared} > {limit}")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise InvalidSourceError("response_too_large", f"> {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def https_get(
    url: str,
    headers: Mapping[str, str] | None = None,
    timeout: float = TIMEOUT_S,
    *,
    max_bytes: int = MAX_BYTES,
    ca_bundle: str | Path | None = None,
) -> HttpResponse:
    """Default client: HTTPS GET with a strict redirect policy and size cap."""
    target = require_https(url)
    context = ssl_context(ca_bundle)
    request = urllib.request.Request(
        target,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/plain, */*",
            "Cache-Control": "no-cache",
            **{k: v for k, v in (headers or {}).items() if v},
        },
    )
    opener = urllib.request.build_opener(
        _HttpsOnlyRedirectHandler(),
        urllib.request.HTTPSHandler(context=context),
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            final = require_https(response.geturl())
            raw_headers = {key.lower(): value for key, value in response.headers.items()}
            return HttpResponse(
                status=int(response.status),
                body=_read_capped(response, max_bytes),
                url=final,
                headers=raw_headers,
            )
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            headers_304 = {key.lower(): value for key, value in (exc.headers or {}).items()}
            return HttpResponse(304, b"", str(exc.geturl() or target), headers_304)
        raise HttpFetchError(
            f"HTTP {exc.code}", status=exc.code, retryable=exc.code in RETRYABLE_STATUS
        ) from None
    except InvalidSourceError:
        raise
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
        raise HttpFetchError(f"network error: {exc}", retryable=True) from None


def _fetch(
    client: HttpClient,
    url: str,
    headers: Mapping[str, str],
    timeout: float,
    attempts: int,
    sleep: Callable[[float], None],
) -> tuple[HttpResponse, int]:
    """One request with bounded retries for transient failures."""
    last: HttpFetchError | None = None
    for attempt in range(1, max(1, attempts) + 1):
        try:
            response = client(url, headers, timeout)
        except HttpFetchError as exc:
            last = exc
            if not exc.retryable or attempt >= attempts:
                raise
            sleep(BACKOFF_S * (2 ** (attempt - 1)))
            continue
        if response.status in RETRYABLE_STATUS:
            last = HttpFetchError(f"HTTP {response.status}", response.status, retryable=True)
            if attempt >= attempts:
                raise last
            sleep(BACKOFF_S * (2 ** (attempt - 1)))
            continue
        if response.status >= 400 and response.status != 304:
            raise HttpFetchError(f"HTTP {response.status}", response.status, retryable=False)
        return response, attempt
    raise last or HttpFetchError("request failed", retryable=False)


# ------------------------------------------------------------------ file I/O
def _now_iso(now: datetime | None) -> str:
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _write_synced(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _copy_synced(source: Path, target: Path) -> None:
    with source.open("rb") as reader, target.open("wb") as writer:
        shutil.copyfileobj(reader, writer)
        writer.flush()
        os.fsync(writer.fileno())


# ------------------------------------------------------------------- updates
def _previous_block(metadata: Mapping[str, Any], current: Any) -> dict[str, Any] | None:
    sha = metadata.get("sha256") or (current.sha256 if current is not None else None)
    if not isinstance(sha, str) or not sha:
        return None
    return {
        "sha256": sha,
        "fetched_at": metadata.get("fetched_at"),
        "prefixes": metadata.get("prefixes")
        if isinstance(metadata.get("prefixes"), int)
        else (current.prefixes if current is not None else None),
    }


def _write_metadata(paths: SourcePaths, document: dict[str, Any]) -> None:
    tmp = paths.tmp_dir / f"metadata-{uuid.uuid4().hex}.json"
    try:
        _write_synced(tmp, json.dumps(document, ensure_ascii=False, indent=2).encode("utf-8"))
        os.replace(tmp, paths.metadata)
    finally:
        tmp.unlink(missing_ok=True)


def _restore_active(paths: SourcePaths, had_previous: bool) -> tuple[bool, str]:
    """Undo a just-installed active database after a metadata failure.

    With a previous working database the backup copy is atomically restored;
    on a first install the new file is removed so the state matches the old
    metadata ("no database").  Never raises: the caller reports the outcome.
    """
    rollback_tmp = paths.tmp_dir / f"rollback-{uuid.uuid4().hex}.part"
    try:
        if had_previous:
            _copy_synced(paths.backup, rollback_tmp)
            os.replace(rollback_tmp, paths.active)
            return True, "previous_active_restored"
        paths.active.unlink(missing_ok=True)
        return True, "new_active_removed"
    except OSError as exc:
        return False, f"rollback_failed: {type(exc).__name__}: {exc}"
    finally:
        try:
            rollback_tmp.unlink(missing_ok=True)
        except OSError:
            pass


def _cleanup(paths: SourcePaths, created: list[Path]) -> None:
    for path in created:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def _resolved(paths: SourcePaths, min_prefixes: int, now: datetime | None) -> dict[str, Any] | None:
    try:
        return resolve_source(paths, min_prefixes, now).to_dict()
    except SourceUnavailableError:
        return None


def update_source(
    paths: SourcePaths | None = None,
    *,
    url: str = SOURCE_URL,
    ttl_hours: float = TTL_HOURS,
    min_prefixes: int = MIN_PREFIXES,
    force: bool = False,
    now: datetime | None = None,
    client: HttpClient | None = None,
    sleep: Callable[[float], None] = time.sleep,
    timeout: float = TIMEOUT_S,
    max_bytes: int = MAX_BYTES,
    attempts: int = MAX_ATTEMPTS,
    ca_bundle: str | Path | None = None,
) -> UpdateResult:
    """Refresh the local database, never risking the last working copy.

    Returns an :class:`UpdateResult` with ``status`` one of ``updated``,
    ``not_modified``, ``skipped`` or ``failed``; expected failures (network,
    bad HTTP status, invalid content, I/O) never raise and never modify the
    active database, the backup or the metadata.
    """
    paths = paths or get_source_paths()
    min_prefixes = max(1, int(min_prefixes))
    checked_at = _now_iso(now)
    if client is None:
        client = lambda u, h, t: https_get(u, h, t, max_bytes=max_bytes, ca_bundle=ca_bundle)  # noqa: E731
    metadata = load_source_metadata(paths)
    current = inspect_source_file(paths.active, min_prefixes, now)

    if (
        not force
        and current.valid
        and not is_source_update_due(metadata, now=now, ttl_hours=ttl_hours)
    ):
        return UpdateResult(
            status="skipped",
            metadata=metadata,
            resolved=_resolved(paths, min_prefixes, now),
            reason="fresh",
        )

    headers: dict[str, str] = {}
    if current.valid:
        if isinstance(metadata.get("etag"), str) and metadata["etag"]:
            headers["If-None-Match"] = metadata["etag"]
        if isinstance(metadata.get("last_modified"), str) and metadata["last_modified"]:
            headers["If-Modified-Since"] = metadata["last_modified"]

    try:
        response, used_attempts = _fetch(client, url, headers, timeout, attempts, sleep)
    except InvalidSourceError as exc:
        return UpdateResult(
            status="failed",
            metadata=metadata,
            resolved=_resolved(paths, min_prefixes, now),
            reason=f"{type(exc).__name__}: {exc}",
        )
    except SourceUpdateError as exc:
        return UpdateResult(
            status="failed",
            metadata=metadata,
            resolved=_resolved(paths, min_prefixes, now),
            reason=f"{type(exc).__name__}: {exc}",
        )

    if response.status == 304 and not current.valid:
        # No usable active body: a 304 cannot be trusted, so repeat the request
        # unconditionally before giving up.
        try:
            response, extra_attempts = _fetch(client, url, {}, timeout, attempts, sleep)
            used_attempts += extra_attempts
        except SourceUpdateError as exc:
            return UpdateResult(
                status="failed",
                metadata=metadata,
                resolved=_resolved(paths, min_prefixes, now),
                http_status=304,
                reason=f"unconditional_retry_failed: {type(exc).__name__}: {exc}",
                attempts=used_attempts,
            )
        if response.status == 304:
            return UpdateResult(
                status="failed",
                metadata=metadata,
                resolved=_resolved(paths, min_prefixes, now),
                http_status=304,
                reason="unexpected_304",
                attempts=used_attempts,
            )

    if response.status == 304:
        updated = dict(metadata)
        updated["status"] = "ok"
        updated["checked_at"] = checked_at
        for name in ("sha256",):
            if not updated.get(name):
                updated[name] = current.sha256
        updated["version"] = updated.get("version") or current.version
        updated["bytes"] = updated.get("bytes") or current.bytes
        updated["prefixes"] = updated.get("prefixes") or current.prefixes
        updated["min_prefixes"] = min_prefixes
        updated["source_url"] = updated.get("source_url") or url
        if not updated.get("fetched_at"):
            # Nothing recorded before, and this body is confirmed current now.
            updated["fetched_at"] = checked_at
        etag = response.header("etag")
        if etag:
            updated["etag"] = etag
        last_modified = response.header("last-modified")
        if last_modified:
            updated["last_modified"] = last_modified
        updated["fallback_reason"] = None
        try:
            _write_metadata(paths, updated)
        except OSError as exc:
            return UpdateResult(
                status="failed",
                metadata=metadata,
                resolved=_resolved(paths, min_prefixes, now),
                http_status=304,
                reason=f"metadata_write_failed: {type(exc).__name__}: {exc}",
                attempts=used_attempts,
            )
        return UpdateResult(
            status="not_modified",
            metadata=load_source_metadata(paths),
            resolved=_resolved(paths, min_prefixes, now),
            http_status=304,
            attempts=used_attempts,
        )

    body = response.body or b""
    if len(body) > max_bytes:
        return UpdateResult(
            status="failed",
            metadata=metadata,
            resolved=_resolved(paths, min_prefixes, now),
            http_status=response.status,
            reason=f"response_too_large: {len(body)} > {max_bytes}",
            attempts=used_attempts,
        )
    if not body.strip():
        return UpdateResult(
            status="failed",
            metadata=metadata,
            resolved=_resolved(paths, min_prefixes, now),
            http_status=response.status,
            reason="empty_response",
            attempts=used_attempts,
        )

    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.tmp_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []
    part = paths.tmp_dir / f"drunkleen-{uuid.uuid4().hex}.part"
    created.append(part)
    try:
        _write_synced(part, body)
    except OSError as exc:
        _cleanup(paths, created)
        return UpdateResult(
            status="failed",
            metadata=metadata,
            resolved=_resolved(paths, min_prefixes, now),
            http_status=response.status,
            reason=f"write_failed: {type(exc).__name__}: {exc}",
            attempts=used_attempts,
        )

    inspection = inspect_source_file(part, min_prefixes, now)
    if not inspection.valid:
        _cleanup(paths, created)
        return UpdateResult(
            status="failed",
            metadata=metadata,
            resolved=_resolved(paths, min_prefixes, now),
            http_status=response.status,
            reason=f"invalid_source: {inspection.error}"
            + (f" ({inspection.detail})" if inspection.detail else ""),
            attempts=used_attempts,
        )

    updated = default_source_metadata(
        url=url,
        schema_version=metadata.get("schema_version") or 1,
        version=inspection.version,
        sha256=inspection.sha256,
        fetched_at=checked_at,
        checked_at=checked_at,
        etag=response.header("etag"),
        last_modified=response.header("last-modified"),
        bytes=inspection.bytes,
        prefixes=inspection.prefixes,
        min_prefixes=min_prefixes,
        status="ok",
        fallback_reason=None,
        previous=_previous_block(metadata, current if current.valid else None),
    )
    metadata_tmp = paths.tmp_dir / f"metadata-{uuid.uuid4().hex}.json"
    created.append(metadata_tmp)
    active_replaced = False
    try:
        # Metadata is fully written before the active database is touched, so a
        # failure here leaves everything as it was.
        _write_synced(
            metadata_tmp,
            json.dumps(updated, ensure_ascii=False, indent=2).encode("utf-8"),
        )
        if current.valid:
            backup_tmp = paths.tmp_dir / f"backup-{uuid.uuid4().hex}.part"
            created.append(backup_tmp)
            _copy_synced(paths.active, backup_tmp)
            os.replace(backup_tmp, paths.backup)
        os.replace(part, paths.active)
        active_replaced = True
        os.replace(metadata_tmp, paths.metadata)
    except OSError as exc:
        reason = f"{type(exc).__name__}: {exc}"
        rollback: str | None = None
        if active_replaced:
            restored, detail = _restore_active(paths, current.valid)
            rollback = detail
            if restored:
                reason = f"metadata_write_failed: {reason}; {detail}"
            else:
                new_sha = inspect_source_file(paths.active, min_prefixes, now).sha256
                reason = (
                    f"metadata_write_failed: {reason}; {detail}; "
                    f"active_sha256={new_sha or 'unknown'}"
                )
        _cleanup(paths, created)
        return UpdateResult(
            status="failed",
            metadata=load_source_metadata(paths),
            resolved=_resolved(paths, min_prefixes, now),
            http_status=response.status,
            reason=reason,
            attempts=used_attempts,
            rollback=rollback,
        )
    finally:
        _cleanup(paths, created)

    return UpdateResult(
        status="updated",
        metadata=load_source_metadata(paths),
        resolved=_resolved(paths, min_prefixes, now),
        http_status=response.status,
        attempts=used_attempts,
    )


def should_check_for_update(
    paths: SourcePaths | None = None,
    now: datetime | None = None,
    ttl_hours: float = TTL_HOURS,
) -> bool:
    """TTL gate only: True when the local metadata says a check is due."""
    paths = paths or get_source_paths()
    return is_source_update_due(load_source_metadata(paths), now=now, ttl_hours=ttl_hours)


def describe_update(paths: SourcePaths | None = None) -> dict[str, Any]:
    """Secret-free diagnostics for the update state (no network)."""
    paths = paths or get_source_paths()
    metadata = load_source_metadata(paths)
    return {
        "paths": paths.to_dict(),
        "metadata": metadata,
        "update_due": is_source_update_due(metadata),
        "active": inspect_source_file(paths.active).to_dict(),
        "backup": inspect_source_file(paths.backup).to_dict(),
    }

