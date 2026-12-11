"""Safe DrunkLeen update: HTTP contract, validation, atomic replacement.

Every test uses a fake client and temporary directories; there is no network.
"""

from __future__ import annotations

import email.message
import hashlib
import io
import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cfpicker.source_db import (
    MIN_PREFIXES,
    SOURCE_URL,
    default_source_metadata,
    get_source_paths,
    load_source_metadata,
)
from cfpicker import source_update
from cfpicker.source_update import (
    MAX_ATTEMPTS,
    MAX_BYTES,
    TIMEOUT_S,
    HttpFetchError,
    HttpResponse,
    SourceUpdateError,
    _HttpsOnlyRedirectHandler,
    https_get,
    require_https,
    should_check_for_update,
    update_source,
)

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)


def prefixes(count: int) -> str:
    return "\n".join(f"1.{i // 250}.{i % 250}.0/24" for i in range(count)) + "\n"


NEW_BODY = prefixes(120).encode("utf-8")
OTHER_BODY = prefixes(140).encode("utf-8")


def response(body: bytes = NEW_BODY, status: int = 200, headers=None, url: str = SOURCE_URL) -> HttpResponse:
    return HttpResponse(status=status, body=body, url=url, headers=dict(headers or {}))


class FakeClient:
    def __init__(self, *responses) -> None:
        self.responses = list(responses)
        self.calls: list[dict] = []

    def __call__(self, url, headers, timeout):
        self.calls.append({"url": url, "headers": dict(headers), "timeout": timeout})
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, BaseException):
            raise item
        return item


def make_paths(tmp_path: Path, bundled: bytes | None = None):
    bundled_path = tmp_path / "bundled" / "drunkleen_ipv4.txt"
    if bundled is not None:
        bundled_path.parent.mkdir(parents=True, exist_ok=True)
        bundled_path.write_bytes(bundled)
    return get_source_paths(root=tmp_path / "appdata", bundled=bundled_path)


def write_active(paths, body: bytes = NEW_BODY) -> None:
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.active.write_bytes(body)


def write_metadata(paths, **values) -> dict:
    document = default_source_metadata(
        sha256=hashlib.sha256(NEW_BODY).hexdigest(),
        version=f"sha256:{hashlib.sha256(NEW_BODY).hexdigest()}",
        fetched_at=(NOW - timedelta(hours=30)).isoformat(),
        checked_at=(NOW - timedelta(hours=30)).isoformat(),
        bytes=len(NEW_BODY),
        prefixes=120,
        status="ok",
    )
    document.update(values)
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.metadata.write_text(json.dumps(document), encoding="utf-8")
    return document


def tmp_entries(paths) -> list[str]:
    if not paths.tmp_dir.exists():
        return []
    return sorted(p.name for p in paths.tmp_dir.iterdir())


# ------------------------------------------------------------------ fresh run
def test_first_install_downloads_and_validates(tmp_path):
    paths = make_paths(tmp_path)
    client = FakeClient(response(NEW_BODY, headers={"ETag": '"v1"', "Last-Modified": "Sat, 29 Nov 2026 02:12:00 GMT"}))

    result = update_source(paths, client=client, now=NOW)

    assert result.status == "updated" and result.changed and result.ok
    assert result.http_status == 200
    assert paths.active.read_bytes() == NEW_BODY
    assert tmp_entries(paths) == []

    metadata = load_source_metadata(paths)
    assert metadata["status"] == "ok"
    assert metadata["sha256"] == hashlib.sha256(NEW_BODY).hexdigest()
    assert metadata["version"] == f"sha256:{metadata['sha256']}"
    assert metadata["bytes"] == len(NEW_BODY)
    assert metadata["prefixes"] == 120
    assert metadata["fetched_at"] == "2026-11-30T12:00:00+00:00"
    assert metadata["checked_at"] == metadata["fetched_at"]
    assert metadata["etag"] == '"v1"'
    assert metadata["last_modified"] == "Sat, 29 Nov 2026 02:12:00 GMT"
    assert metadata["fallback_reason"] is None
    assert metadata["previous"] is None
    assert result.resolved["kind"] == "active"

    call = client.calls[0]
    assert call["url"] == SOURCE_URL
    assert call["timeout"] == TIMEOUT_S
    assert "If-None-Match" not in call["headers"]


def test_fresh_database_skips_the_network(tmp_path):
    paths = make_paths(tmp_path)
    write_active(paths)
    write_metadata(paths, fetched_at=(NOW - timedelta(hours=2)).isoformat())
    client = FakeClient(response())

    result = update_source(paths, client=client, now=NOW)

    assert result.status == "skipped"
    assert result.reason == "fresh"
    assert client.calls == []
    assert paths.active.read_bytes() == NEW_BODY


def test_force_bypasses_the_ttl(tmp_path):
    paths = make_paths(tmp_path)
    write_active(paths)
    write_metadata(paths, fetched_at=(NOW - timedelta(hours=2)).isoformat())
    client = FakeClient(response(OTHER_BODY))

    result = update_source(paths, client=client, now=NOW, force=True)

    assert result.status == "updated"
    assert len(client.calls) == 1
    assert paths.active.read_bytes() == OTHER_BODY


def test_stale_database_sends_conditional_headers(tmp_path):
    paths = make_paths(tmp_path)
    write_active(paths)
    write_metadata(paths, etag='"v1"', last_modified="Sat, 29 Nov 2026 02:12:00 GMT")
    client = FakeClient(response(OTHER_BODY))

    result = update_source(paths, client=client, now=NOW)

    assert result.status == "updated"
    headers = client.calls[0]["headers"]
    assert headers["If-None-Match"] == '"v1"'
    assert headers["If-Modified-Since"] == "Sat, 29 Nov 2026 02:12:00 GMT"


# ------------------------------------------------------------------ HTTP 304
def test_304_updates_only_checked_at(tmp_path):
    paths = make_paths(tmp_path)
    write_active(paths)
    old = write_metadata(paths, etag='"v1"')
    client = FakeClient(response(b"", status=304, headers={"ETag": '"v2"'}))

    result = update_source(paths, client=client, now=NOW)

    assert result.status == "not_modified" and result.ok and not result.changed
    assert paths.active.read_bytes() == NEW_BODY
    metadata = load_source_metadata(paths)
    assert metadata["sha256"] == old["sha256"]
    assert metadata["version"] == old["version"]
    assert metadata["fetched_at"] == old["fetched_at"]
    assert metadata["bytes"] == old["bytes"]
    assert metadata["prefixes"] == old["prefixes"]
    assert metadata["checked_at"] == "2026-11-30T12:00:00+00:00"
    assert metadata["etag"] == '"v2"'
    assert metadata["status"] == "ok"
    assert tmp_entries(paths) == []


def test_304_without_active_database_retries_unconditionally(tmp_path):
    paths = make_paths(tmp_path)
    write_metadata(paths, etag='"v1"')  # metadata exists, active does not
    client = FakeClient(
        response(b"", status=304, headers={"ETag": '"v1"'}),
        response(NEW_BODY, headers={"ETag": '"v2"'}),
    )

    result = update_source(paths, client=client, now=NOW)

    assert result.status == "updated"
    assert len(client.calls) == 2
    assert "If-None-Match" not in client.calls[0]["headers"]
    assert client.calls[1]["headers"] == {}
    assert paths.active.read_bytes() == NEW_BODY


def test_304_with_invalid_active_database_is_not_trusted(tmp_path):
    paths = make_paths(tmp_path)
    write_active(paths, b"not a prefix list\n")
    metadata_before = write_metadata(paths)
    active_before = paths.active.read_bytes()
    client = FakeClient(response(b"", status=304), response(b"", status=304))

    result = update_source(paths, client=client, now=NOW)

    assert result.status == "failed"
    assert result.reason == "unexpected_304"
    assert len(client.calls) == 2
    assert paths.active.read_bytes() == active_before
    assert load_source_metadata(paths)["sha256"] == metadata_before["sha256"]


# -------------------------------------------------------------- bad payloads
def test_too_few_prefixes_never_replaces_the_database(tmp_path):
    paths = make_paths(tmp_path)
    write_active(paths)
    old = write_metadata(paths)
    old_active = paths.active.read_bytes()
    small = prefixes(MIN_PREFIXES - 1).encode()

    result = update_source(paths, client=FakeClient(response(small)), now=NOW)

    assert result.status == "failed"
    assert result.reason.startswith("invalid_source: below_min_prefixes")
    assert paths.active.read_bytes() == old_active
    assert load_source_metadata(paths) == old
    assert not paths.backup.exists()
    assert tmp_entries(paths) == []


def test_garbage_payload_is_rejected(tmp_path):
    paths = make_paths(tmp_path)
    result = update_source(paths, client=FakeClient(response(b"<html>error</html>\n")), now=NOW)
    assert result.status == "failed"
    assert result.reason.startswith("invalid_source: no_prefixes")
    assert not paths.active.exists()


def test_empty_payload_is_rejected(tmp_path):
    paths = make_paths(tmp_path)
    result = update_source(paths, client=FakeClient(response(b"\n\n")), now=NOW)
    assert result.status == "failed"
    assert result.reason == "empty_response"
    assert not paths.active.exists()


def test_oversized_payload_is_rejected(tmp_path):
    paths = make_paths(tmp_path)
    assert MAX_BYTES == 8 * 1024 * 1024
    result = update_source(
        paths,
        client=FakeClient(response(NEW_BODY * 10)),
        now=NOW,
        max_bytes=len(NEW_BODY) * 2,
    )
    assert result.status == "failed"
    assert result.reason.startswith("response_too_large")
    assert not paths.active.exists()


# ---------------------------------------------------------------- HTTP errors
def test_server_error_is_retried_then_reported(tmp_path):
    paths = make_paths(tmp_path)
    sleeps: list[float] = []
    client = FakeClient(HttpFetchError("HTTP 500", 500, retryable=True))

    result = update_source(paths, client=client, now=NOW, sleep=sleeps.append)

    assert result.status == "failed"
    assert result.http_status is None
    assert len(client.calls) == MAX_ATTEMPTS
    assert len(sleeps) == MAX_ATTEMPTS - 1
    assert not paths.active.exists()


def test_client_error_is_not_retried(tmp_path):
    paths = make_paths(tmp_path)
    client = FakeClient(HttpFetchError("HTTP 404", 404, retryable=False))
    result = update_source(paths, client=client, now=NOW, sleep=lambda _: None)
    assert result.status == "failed"
    assert len(client.calls) == 1


def test_network_error_is_retried(tmp_path):
    paths = make_paths(tmp_path)
    sleeps: list[float] = []
    client = FakeClient(HttpFetchError("network error", retryable=True), response(NEW_BODY))

    result = update_source(paths, client=client, now=NOW, sleep=sleeps.append)

    assert result.status == "updated"
    assert result.attempts == 2
    assert len(sleeps) == 1
    assert paths.active.read_bytes() == NEW_BODY


def test_retryable_status_returned_without_exception_is_retried(tmp_path):
    paths = make_paths(tmp_path)
    client = FakeClient(response(b"", status=503), response(NEW_BODY))
    result = update_source(paths, client=client, now=NOW, sleep=lambda _: None)
    assert result.status == "updated"
    assert len(client.calls) == 2


def test_http_500_on_last_attempt_fails_cleanly(tmp_path):
    paths = make_paths(tmp_path)
    write_active(paths)
    old = write_metadata(paths)
    client = FakeClient(response(b"", status=500))
    result = update_source(paths, client=client, now=NOW, sleep=lambda _: None)
    assert result.status == "failed"
    assert len(client.calls) == MAX_ATTEMPTS
    assert paths.active.read_bytes() == NEW_BODY
    assert load_source_metadata(paths) == old


# ------------------------------------------------------------------- TLS/URLs
def test_non_https_urls_are_refused():
    with pytest.raises(SourceUpdateError):
        require_https("http://example.test/db.txt")
    with pytest.raises(SourceUpdateError):
        require_https("ftp://example.test/db.txt")
    with pytest.raises(SourceUpdateError):
        require_https("https:///no-host")
    assert require_https("https://example.test/db.txt").startswith("https://")


def test_redirect_handler_refuses_scheme_downgrade():
    handler = _HttpsOnlyRedirectHandler()
    request = urllib.request.Request("https://example.test/db.txt")
    with pytest.raises(SourceUpdateError):
        handler.redirect_request(request, None, 302, "Found", {}, "http://example.test/db.txt")
    followed = handler.redirect_request(
        request, None, 302, "Found", {}, "https://cdn.example.test/db.txt"
    )
    assert followed.full_url == "https://cdn.example.test/db.txt"


def test_default_https_client_never_disables_tls():
    """The default client only uses https:// and verified TLS defaults."""
    import inspect

    from cfpicker import source_update

    source = inspect.getsource(source_update.https_get)
    module = inspect.getsource(source_update)
    assert "CERT_NONE" not in module
    assert "_create_unverified_context" not in module
    assert "check_hostname = False" not in module
    # urllib's default context verifies certificates; the client only accepts
    # absolute https URLs and refuses downgrades.
    assert "require_https(response.geturl())" in source


# ------------------------------------------------------- backup and previous
def test_previous_active_becomes_the_backup(tmp_path):
    paths = make_paths(tmp_path)
    write_active(paths, OTHER_BODY)
    old = write_metadata(
        paths,
        sha256=hashlib.sha256(OTHER_BODY).hexdigest(),
        version=f"sha256:{hashlib.sha256(OTHER_BODY).hexdigest()}",
        bytes=len(OTHER_BODY),
        prefixes=140,
        fetched_at=(NOW - timedelta(hours=40)).isoformat(),
    )

    result = update_source(paths, client=FakeClient(response(NEW_BODY)), now=NOW)

    assert result.status == "updated"
    assert paths.backup.read_bytes() == OTHER_BODY
    metadata = load_source_metadata(paths)
    assert metadata["sha256"] == hashlib.sha256(NEW_BODY).hexdigest()
    assert metadata["previous"] == {
        "sha256": old["sha256"],
        "fetched_at": old["fetched_at"],
        "prefixes": 140,
    }
    assert paths.active.read_bytes() == NEW_BODY


def test_corrupt_active_is_not_copied_over_a_good_backup(tmp_path):
    paths = make_paths(tmp_path)
    write_active(paths, b"garbage\n")
    paths.backup.write_bytes(OTHER_BODY)
    client = FakeClient(response(prefixes(10).encode()))

    result = update_source(paths, client=client, now=NOW)

    assert result.status == "failed"
    assert paths.backup.read_bytes() == OTHER_BODY
    assert paths.active.read_bytes() == b"garbage\n"
    assert result.resolved["kind"] == "backup"


def test_failed_update_keeps_every_working_file(tmp_path):
    paths = make_paths(tmp_path)
    write_active(paths)
    paths.backup.write_bytes(OTHER_BODY)
    old_metadata = write_metadata(paths)
    client = FakeClient(HttpFetchError("network error", retryable=True))

    result = update_source(paths, client=client, now=NOW, sleep=lambda _: None, attempts=1)

    assert result.status == "failed"
    assert paths.active.read_bytes() == NEW_BODY
    assert paths.backup.read_bytes() == OTHER_BODY
    assert load_source_metadata(paths) == old_metadata
    assert tmp_entries(paths) == []


def test_corrupt_metadata_is_repaired_by_a_successful_update(tmp_path):
    paths = make_paths(tmp_path)
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.metadata.write_text("{not json", encoding="utf-8")

    result = update_source(paths, client=FakeClient(response(NEW_BODY)), now=NOW)

    assert result.status == "updated"
    assert load_source_metadata(paths)["status"] == "ok"


# ------------------------------------------------------------------- helpers
def test_should_check_for_update_uses_the_ttl(tmp_path):
    paths = make_paths(tmp_path)
    assert should_check_for_update(paths, now=NOW) is True
    write_metadata(paths, fetched_at=(NOW - timedelta(hours=2)).isoformat())
    assert should_check_for_update(paths, now=NOW) is False
    assert should_check_for_update(paths, now=NOW + timedelta(hours=23)) is True


# ------------------------------------------------- urllib behaviour (faked)
class _FakeResponse:
    """Minimal stand-in for http.client.HTTPResponse used by urllib."""

    def __init__(self, status, body, url, headers=None) -> None:
        self.status = status
        self._body = io.BytesIO(body)
        self._url = url
        message = email.message.Message()
        for key, value in (headers or {}).items():
            message[key] = value
        self.headers = message

    def read(self, size: int = -1) -> bytes:
        return self._body.read(size)

    def geturl(self) -> str:
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, action) -> None:
        self.action = action
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        return self.action(request, timeout)


def http_error(code: int, headers=None, url: str = SOURCE_URL) -> urllib.error.HTTPError:
    message = email.message.Message()
    for key, value in (headers or {}).items():
        message[key] = value
    return urllib.error.HTTPError(url, code, f"HTTP {code}", message, None)


def patch_opener(monkeypatch, action) -> _FakeOpener:
    opener = _FakeOpener(action)
    monkeypatch.setattr(
        source_update.urllib.request, "build_opener", lambda *handlers: opener
    )
    return opener


def test_urllib_304_arrives_as_httperror_and_becomes_a_response(monkeypatch):
    """Real urllib raises HTTPError for 304; https_get must return it as data."""
    patch_opener(
        monkeypatch,
        lambda request, timeout: (_ for _ in ()).throw(
            http_error(304, {"ETag": '"v7"', "Last-Modified": "Sat, 29 Nov 2026 02:12:00 GMT"})
        ),
    )
    result = https_get(SOURCE_URL)
    assert isinstance(result, HttpResponse)
    assert result.status == 304
    assert result.body == b""
    assert result.header("etag") == '"v7"'
    assert result.header("last-modified") == "Sat, 29 Nov 2026 02:12:00 GMT"
    assert result.url == SOURCE_URL


def test_urllib_304_is_not_treated_as_a_4xx_error(monkeypatch):
    patch_opener(
        monkeypatch,
        lambda request, timeout: (_ for _ in ()).throw(http_error(304)),
    )
    # No HttpFetchError, and no retryable/4xx classification.
    result = https_get(SOURCE_URL)
    assert result.status == 304


def test_urllib_4xx_and_5xx_are_classified(monkeypatch):
    patch_opener(
        monkeypatch,
        lambda request, timeout: (_ for _ in ()).throw(http_error(404)),
    )
    with pytest.raises(HttpFetchError) as not_found:
        https_get(SOURCE_URL)
    assert not_found.value.status == 404
    assert not_found.value.retryable is False

    patch_opener(
        monkeypatch,
        lambda request, timeout: (_ for _ in ()).throw(http_error(503)),
    )
    with pytest.raises(HttpFetchError) as busy:
        https_get(SOURCE_URL)
    assert busy.value.status == 503
    assert busy.value.retryable is True


def test_urllib_network_error_is_retryable(monkeypatch):
    patch_opener(
        monkeypatch,
        lambda request, timeout: (_ for _ in ()).throw(
            urllib.error.URLError("connection refused")
        ),
    )
    with pytest.raises(HttpFetchError) as exc:
        https_get(SOURCE_URL)
    assert exc.value.retryable is True


def test_urllib_200_returns_body_headers_and_final_url(monkeypatch):
    url = "https://cdn.example.test/ipv4.txt"
    opener = patch_opener(
        monkeypatch,
        lambda request, timeout: _FakeResponse(
            200, NEW_BODY, url, {"ETag": '"v3"', "Content-Length": str(len(NEW_BODY))}
        ),
    )
    result = https_get(SOURCE_URL)
    assert result.status == 200
    assert result.body == NEW_BODY
    assert result.url == url
    assert result.header("etag") == '"v3"'
    assert result.headers["content-length"] == str(len(NEW_BODY))
    assert opener.requests and opener.requests[0].full_url == SOURCE_URL


def test_urllib_200_redirected_to_http_is_refused(monkeypatch):
    patch_opener(
        monkeypatch,
        lambda request, timeout: _FakeResponse(200, NEW_BODY, "http://evil.test/db.txt"),
    )
    with pytest.raises(SourceUpdateError):
        https_get(SOURCE_URL)


def test_update_source_304_through_the_real_client(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    write_active(paths)
    write_metadata(paths, etag='"v1"')
    patch_opener(
        monkeypatch,
        lambda request, timeout: (_ for _ in ()).throw(
            http_error(304, {"ETag": '"v2"', "Last-Modified": "Sun, 30 Nov 2026 10:00:00 GMT"})
        ),
    )

    result = update_source(paths, now=NOW)

    assert result.status == "not_modified"
    assert result.http_status == 304
    assert paths.active.read_bytes() == NEW_BODY
    metadata = load_source_metadata(paths)
    assert metadata["checked_at"] == "2026-11-30T12:00:00+00:00"
    assert metadata["etag"] == '"v2"'
    assert metadata["last_modified"] == "Sun, 30 Nov 2026 10:00:00 GMT"
    assert metadata["sha256"] == hashlib.sha256(NEW_BODY).hexdigest()


def test_update_source_304_without_active_retries_unconditionally_through_urllib(
    tmp_path, monkeypatch
):
    paths = make_paths(tmp_path)
    write_metadata(paths, etag='"v1"')
    calls: list[object] = []

    def action(request, timeout):
        calls.append(request)
        if len(calls) == 1:
            raise http_error(304)
        return _FakeResponse(200, NEW_BODY, SOURCE_URL, {"ETag": '"v2"'})

    patch_opener(monkeypatch, action)

    result = update_source(paths, now=NOW)

    assert result.status == "updated"
    assert len(calls) == 2
    assert calls[0].get_header("If-none-match") is None
    assert calls[1].get_header("If-none-match") is None
    assert paths.active.read_bytes() == NEW_BODY


# ------------------------------------- metadata write failure and rollback
def fail_metadata_replace(monkeypatch, paths, also_rollback: bool = False) -> None:
    real_replace = os.replace

    def fake_replace(src, dst):
        target = Path(dst)
        if target == paths.metadata:
            raise OSError("metadata disk full")
        if also_rollback and target == paths.active and Path(src).name.startswith("rollback-"):
            raise OSError("rollback denied")
        return real_replace(src, dst)

    monkeypatch.setattr(source_update.os, "replace", fake_replace)


def test_metadata_write_failure_before_active_replace(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    write_active(paths)
    old_metadata = write_metadata(paths)
    real_write = source_update._write_synced

    def fake_write(path, data):
        if Path(path).name.startswith("metadata-"):
            raise OSError("no space for metadata")
        return real_write(path, data)

    monkeypatch.setattr(source_update, "_write_synced", fake_write)

    result = update_source(paths, client=FakeClient(response(OTHER_BODY)), now=NOW)

    assert result.status == "failed"
    assert "no space for metadata" in result.reason
    assert result.rollback is None
    assert paths.active.read_bytes() == NEW_BODY
    assert load_source_metadata(paths) == old_metadata
    assert not paths.backup.exists()
    assert tmp_entries(paths) == []


def test_metadata_replace_failure_rolls_back_active(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    write_active(paths)
    old_metadata = write_metadata(paths)
    fail_metadata_replace(monkeypatch, paths)

    result = update_source(paths, client=FakeClient(response(OTHER_BODY)), now=NOW)

    assert result.status == "failed"
    assert result.http_status == 200
    assert result.rollback == "previous_active_restored"
    assert "metadata_write_failed" in result.reason
    assert paths.active.read_bytes() == NEW_BODY  # rolled back
    assert paths.backup.read_bytes() == NEW_BODY  # safe previous copy
    assert load_source_metadata(paths) == old_metadata  # old metadata kept
    assert result.resolved["kind"] == "active"
    assert result.resolved["sha256"] == hashlib.sha256(NEW_BODY).hexdigest()
    assert tmp_entries(paths) == []


def test_failed_rollback_is_reported_with_the_real_active_sha(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    write_active(paths)
    old_metadata = write_metadata(paths)
    fail_metadata_replace(monkeypatch, paths, also_rollback=True)
    new_sha = hashlib.sha256(OTHER_BODY).hexdigest()

    result = update_source(paths, client=FakeClient(response(OTHER_BODY)), now=NOW)

    assert result.status == "failed"
    assert result.rollback.startswith("rollback_failed")
    assert "rollback denied" in result.reason
    assert f"active_sha256={new_sha}" in result.reason
    assert paths.active.read_bytes() == OTHER_BODY  # new file stayed
    assert paths.backup.read_bytes() == NEW_BODY  # previous version preserved
    assert load_source_metadata(paths) == old_metadata
    assert result.resolved["sha256"] == new_sha  # version discoverable by sha
    assert tmp_entries(paths) == []


def test_metadata_replace_failure_on_first_install_restores_absence(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    fail_metadata_replace(monkeypatch, paths)

    result = update_source(paths, client=FakeClient(response(NEW_BODY)), now=NOW)

    assert result.status == "failed"
    assert result.rollback == "new_active_removed"
    assert not paths.active.exists()
    assert not paths.metadata.exists()
    assert tmp_entries(paths) == []


def test_never_reports_updated_when_metadata_is_not_written(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    write_active(paths)
    write_metadata(paths)
    fail_metadata_replace(monkeypatch, paths)

    result = update_source(paths, client=FakeClient(response(OTHER_BODY)), now=NOW)

    assert result.status != "updated"
    assert result.changed is False
    assert result.ok is False
    assert load_source_metadata(paths)["sha256"] == hashlib.sha256(NEW_BODY).hexdigest()
