"""TLS for the DrunkLeen updater: CA source, context verification, Android path.

No network: SSL contexts are created locally, HTTP is faked.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cfpicker import source_update
from cfpicker.source_db import default_source_metadata, get_source_paths
from cfpicker.source_update import (
    HttpFetchError,
    HttpResponse,
    SourceUpdateError,
    _HttpsOnlyRedirectHandler,
    https_get,
    ssl_context,
    update_source,
)

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
URL = "https://raw.githubusercontent.com/drunkleen/ip-scanner/master/assets/ipv4.txt"
BODY = ("\n".join(f"1.{i // 250}.{i % 250}.0/24" for i in range(120)) + "\n").encode()


def certifi_path() -> Path:
    certifi = pytest.importorskip("certifi")
    path = Path(certifi.where())
    if not path.is_file():
        pytest.skip("certifi CA bundle is not installed")
    return path


def spy_context(monkeypatch) -> list[str | None]:
    calls: list[str | None] = []
    real = ssl.create_default_context

    def fake(*args, **kwargs):
        calls.append(kwargs.get("cafile"))
        return real(*args, **kwargs)

    monkeypatch.setattr(source_update.ssl, "create_default_context", fake)
    return calls


def android(monkeypatch, value: bool = True) -> None:
    monkeypatch.setattr(source_update, "_is_android", lambda: value)


class FakeOpener:
    def __init__(self, action) -> None:
        self.action = action
        self.calls = 0

    def open(self, request, timeout=None):
        self.calls += 1
        return self.action(request, timeout)


class FakeResponse:
    def __init__(self, status, body, url, headers=None) -> None:
        self.status = status
        self._body = body
        self._url = url
        self.headers = headers or {}

    def read(self, size=-1):
        data, self._body = self._body, b""
        return data

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


# ------------------------------------------------------------------ CA source
def test_android_uses_certifi_bundle(monkeypatch):
    bundle = certifi_path()
    android(monkeypatch, True)
    monkeypatch.setattr(source_update, "certifi_bundle", lambda: bundle)
    calls = spy_context(monkeypatch)

    context = ssl_context()

    assert calls == [str(bundle)]
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_windows_keeps_the_platform_store(monkeypatch):
    android(monkeypatch, False)
    monkeypatch.setattr(source_update, "certifi_bundle", lambda: None)
    calls = spy_context(monkeypatch)

    context = ssl_context()

    assert calls == [None]  # default context, i.e. the platform store
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_desktop_uses_certifi_when_available(monkeypatch):
    bundle = certifi_path()
    android(monkeypatch, False)
    monkeypatch.setattr(source_update, "certifi_bundle", lambda: bundle)
    calls = spy_context(monkeypatch)

    context = ssl_context()

    assert calls == [str(bundle)]
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_android_without_bundle_fails_instead_of_disabling_tls(monkeypatch):
    android(monkeypatch, True)
    monkeypatch.setattr(source_update, "certifi_bundle", lambda: None)

    with pytest.raises(SourceUpdateError) as exc:
        ssl_context()

    assert "CA bundle" in str(exc.value)
    assert "Android" in str(exc.value)


def test_explicit_missing_ca_bundle_is_a_clear_error(tmp_path):
    missing = tmp_path / "no-such-ca.pem"
    with pytest.raises(SourceUpdateError) as exc:
        ssl_context(ca_bundle=missing)
    assert "CA bundle is missing or empty" in str(exc.value)

    empty = tmp_path / "empty.pem"
    empty.write_bytes(b"")
    with pytest.raises(SourceUpdateError):
        ssl_context(ca_bundle=empty)


def test_no_insecure_tls_anywhere_in_the_module():
    source = __import__("inspect").getsource(source_update)
    for forbidden in ("CERT_NONE", "_create_unverified_context", "check_hostname = False"):
        assert forbidden not in source


# --------------------------------------------------------------- HTTP client
def test_https_get_passes_a_verifying_context(monkeypatch):
    captured: dict = {}
    context = ssl_context()

    def fake_build_opener(*handlers):
        captured["handlers"] = handlers
        return FakeOpener(
            lambda request, timeout: FakeResponse(200, BODY, URL)
        )

    monkeypatch.setattr(source_update.urllib.request, "build_opener", fake_build_opener)
    monkeypatch.setattr(source_update, "ssl_context", lambda ca_bundle=None: context)

    result = https_get(URL)

    assert result.status == 200
    handlers = captured["handlers"]
    assert any(isinstance(h, _HttpsOnlyRedirectHandler) for h in handlers)
    https_handlers = [h for h in handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert len(https_handlers) == 1
    assert getattr(https_handlers[0], "_context", None) is context
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True


def test_https_get_uses_ca_bundle_argument(monkeypatch):
    bundle = certifi_path()
    seen: dict = {}

    def fake_ssl_context(ca_bundle=None):
        seen["ca_bundle"] = ca_bundle
        return ssl_context()

    monkeypatch.setattr(source_update, "ssl_context", fake_ssl_context)
    monkeypatch.setattr(
        source_update.urllib.request,
        "build_opener",
        lambda *handlers: FakeOpener(lambda request, timeout: FakeResponse(200, BODY, URL)),
    )

    https_get(URL, ca_bundle=bundle)
    assert seen["ca_bundle"] == bundle


def test_missing_ca_bundle_fails_the_update_without_network(tmp_path, monkeypatch):
    paths = get_source_paths(root=tmp_path / "appdata", bundled=tmp_path / "none.txt")
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.active.write_bytes(BODY)
    paths.metadata.write_text(
        json.dumps(
            default_source_metadata(
                fetched_at=(NOW - timedelta(hours=30)).isoformat(),
                status="ok",
            )
        ),
        encoding="utf-8",
    )

    def forbidden(*handlers):  # pragma: no cover - must not run
        raise AssertionError("no request may be attempted without a CA bundle")

    monkeypatch.setattr(source_update.urllib.request, "build_opener", forbidden)

    result = update_source(paths, ca_bundle=tmp_path / "missing.pem", now=NOW)

    assert result.status == "failed"
    assert "CA bundle" in result.reason
    assert paths.active.read_bytes() == BODY
    assert result.resolved["kind"] == "active"


def test_redirect_to_http_is_refused():
    handler = _HttpsOnlyRedirectHandler()
    request = urllib.request.Request(URL)
    with pytest.raises(SourceUpdateError):
        handler.redirect_request(request, None, 302, "Found", {}, "http://evil.test/db.txt")


def test_certificate_error_is_not_retried_without_verification(monkeypatch):
    calls = {"n": 0}

    def fake_build_opener(*handlers):
        calls["n"] += 1
        return FakeOpener(
            lambda request, timeout: (_ for _ in ()).throw(
                ssl.SSLCertVerificationError("certificate verify failed")
            )
        )

    monkeypatch.setattr(source_update.urllib.request, "build_opener", fake_build_opener)

    with pytest.raises(HttpFetchError) as exc:
        https_get(URL)

    assert exc.value.retryable is True
    assert calls["n"] == 1  # exactly one attempt, no insecure fallback
    # Verification settings were not touched by the failure.
    context = ssl_context()
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_304_and_rollback_still_work_with_the_tls_client(tmp_path, monkeypatch):
    paths = get_source_paths(root=tmp_path / "appdata", bundled=tmp_path / "none.txt")
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.active.write_bytes(BODY)
    paths.metadata.write_text(
        json.dumps(
            default_source_metadata(
                fetched_at=(NOW - timedelta(hours=30)).isoformat(),
                status="ok",
                etag='"v1"',
            )
        ),
        encoding="utf-8",
    )

    def fake_build_opener(*handlers):
        return FakeOpener(
            lambda request, timeout: (_ for _ in ()).throw(
                urllib.error.HTTPError(URL, 304, "Not Modified", _headers(), None)
            )
        )

    monkeypatch.setattr(source_update.urllib.request, "build_opener", fake_build_opener)

    result = update_source(paths, now=NOW)

    assert result.status == "not_modified"
    assert paths.active.read_bytes() == BODY


def _headers():  # small helper for the HTTPError above
    import email.message

    message = email.message.Message()
    message["ETag"] = '"v1"'
    return message
