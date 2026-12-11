"""Independent per-provider storage and retrieval (url/file/bundled)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cfpicker import source_update as source_update_module
from cfpicker.source_db import inspect_source_file
from cfpicker.source_update import HttpFetchError, HttpResponse
from cfpicker.sources import (
    ProviderStoreError,
    ProviderUnavailableError,
    SourceSpec,
    SourcesConfig,
    bundled_file,
    default_config,
    ordered_active_specs,
    provider_directory,
    provider_paths,
    resolve_provider_source,
)


def list_body(count: int = 120, second_octet: int = 0) -> bytes:
    lines = [f"10.{second_octet}.{index}.0/24" for index in range(count)]
    return ("\n".join(lines) + "\n").encode("utf-8")


URL = "https://example.test/ipv4.txt"


def url_spec(source_id: str = "url:a", **overrides) -> SourceSpec:
    values = dict(
        id=source_id,
        type="url",
        title="Test",
        url=URL,
        ttl_hours=24,
        min_prefixes=2,
        priority=100,
    )
    values.update(overrides)
    return SourceSpec(**values)


def response(body: bytes, status: int = 200, headers: dict | None = None) -> HttpResponse:
    return HttpResponse(status=status, body=body, url=URL, headers=headers or {})


class FakeClient:
    """Injected HTTP client; no socket is ever opened."""

    def __init__(self, *items):
        self.items = list(items)
        self.calls: list[tuple[str, dict, float]] = []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, dict(headers), timeout))
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def resolve(spec, root, client=None, **kwargs):
    kwargs.setdefault("sleep", lambda _seconds: None)
    kwargs.setdefault("attempts", 1)
    kwargs.setdefault("timeout", 0.1)
    return resolve_provider_source(spec, root=root, client=client, **kwargs)


# 1 ---------------------------------------------------------------------------
def test_two_providers_get_separate_directories(tmp_path):
    a = url_spec("url:a")
    b = url_spec("url:b")
    paths_a = provider_paths(a, root=tmp_path)
    paths_b = provider_paths(b, root=tmp_path)

    assert paths_a.directory != paths_b.directory
    assert paths_a.directory.parent == tmp_path / "sources"
    assert paths_a.active.name == "active.txt"
    assert paths_b.active.name == "active.txt"

    resolve(a, tmp_path, FakeClient(response(list_body(120, 1))), force=True)
    resolve(b, tmp_path, FakeClient(response(list_body(120, 2))), force=True)

    assert paths_a.active.read_bytes() == list_body(120, 1)
    assert paths_b.active.read_bytes() == list_body(120, 2)
    assert paths_a.metadata.read_bytes() != paths_b.metadata.read_bytes()


# 2 ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad_id", ["../evil", "..", "a/b", "", "CON:", "a" * 80])
def test_unsafe_provider_ids_cannot_escape_sources(tmp_path, bad_id):
    with pytest.raises(ProviderStoreError):
        provider_directory(bad_id, root=tmp_path)


def test_provider_directories_stay_under_sources(tmp_path):
    for source_id in ("url:a", "file:lab", "drunkleen", "x_y-z"):
        directory = provider_directory(source_id, root=tmp_path)
        assert directory.parent == tmp_path / "sources"
        assert directory.name not in {"", ".", ".."}


def test_bundled_names_cannot_escape_bundled_dir(tmp_path):
    bundled_dir = tmp_path / "bundled"
    bundled_dir.mkdir()
    (tmp_path / "secret.txt").write_text("secret", encoding="utf-8")
    for name in ("../secret.txt", "sub/secret.txt", "..", "", "/etc/passwd"):
        with pytest.raises(ProviderStoreError):
            bundled_file(name, bundled_dir)
    assert bundled_file("ok.txt", bundled_dir) == bundled_dir / "ok.txt"


# 3 ---------------------------------------------------------------------------
def test_url_source_updates_through_injected_client(tmp_path):
    spec = url_spec()
    client = FakeClient(response(list_body(120), headers={"ETag": '"v1"'}))
    resolved = resolve(spec, tmp_path, client, force=True)

    assert client.calls and client.calls[0][0] == URL
    assert resolved.provider_id == "url:a"
    assert resolved.kind == "url"
    assert resolved.storage == "active"
    assert resolved.status == "updated"
    assert resolved.stale is False
    assert resolved.fallback is False
    assert resolved.error is None
    assert resolved.prefixes == 120
    assert resolved.bytes == len(list_body(120))
    assert resolved.path == provider_paths(spec, root=tmp_path).active
    assert resolved.sha256 == inspect_source_file(resolved.path).sha256

    metadata = json.loads(provider_paths(spec, root=tmp_path).metadata.read_text("utf-8"))
    assert metadata["etag"] == '"v1"'
    assert metadata["sha256"] == resolved.sha256
    assert resolved.fetched_at == metadata["fetched_at"]


def test_second_update_moves_old_active_to_backup(tmp_path):
    spec = url_spec()
    resolve(spec, tmp_path, FakeClient(response(list_body(120, 1))), force=True)
    resolve(spec, tmp_path, FakeClient(response(list_body(130, 2))), force=True)

    paths = provider_paths(spec, root=tmp_path)
    assert paths.active.read_bytes() == list_body(130, 2)
    assert paths.backup.read_bytes() == list_body(120, 1)


# 4 ---------------------------------------------------------------------------
def test_url_source_handles_http_304(tmp_path):
    spec = url_spec()
    resolve(spec, tmp_path, FakeClient(response(list_body(120))), force=True)
    client = FakeClient(response(b"", status=304, headers={"ETag": '"same"'}))
    resolved = resolve(spec, tmp_path, client, force=True)

    assert resolved.status == "not_modified"
    assert resolved.stale is False
    assert resolved.sha256 == inspect_source_file(resolved.path).sha256
    assert resolved.prefixes == 120


# 5 ---------------------------------------------------------------------------
def test_failed_update_returns_valid_active_with_error(tmp_path):
    spec = url_spec()
    resolve(spec, tmp_path, FakeClient(response(list_body(120))), force=True)

    failing = FakeClient(HttpFetchError("HTTP 500", status=500, retryable=False))
    resolved = resolve(spec, tmp_path, failing, force=True)

    assert resolved.status == "failed"
    assert resolved.stale is True
    assert resolved.error and "HTTP 500" in resolved.error
    assert resolved.storage == "active"
    assert resolved.fallback is False
    assert resolved.path == provider_paths(spec, root=tmp_path).active
    assert resolved.prefixes == 120


# 6 ---------------------------------------------------------------------------
def test_failed_update_without_local_copy_raises(tmp_path):
    spec = url_spec()
    with pytest.raises(ProviderUnavailableError) as exc:
        resolve(spec, tmp_path, FakeClient(HttpFetchError("offline", retryable=False)), force=True)
    assert exc.value.provider_id == "url:a"
    assert "offline" in exc.value.reason


# 7 ---------------------------------------------------------------------------
def test_failed_update_keeps_active_and_backup_bytes(tmp_path):
    spec = url_spec()
    resolve(spec, tmp_path, FakeClient(response(list_body(120, 1))), force=True)
    resolve(spec, tmp_path, FakeClient(response(list_body(130, 2))), force=True)
    paths = provider_paths(spec, root=tmp_path)
    active_before = paths.active.read_bytes()
    backup_before = paths.backup.read_bytes()
    metadata_before = paths.metadata.read_bytes()

    resolve(spec, tmp_path, FakeClient(HttpFetchError("boom", retryable=False)), force=True)

    assert paths.active.read_bytes() == active_before
    assert paths.backup.read_bytes() == backup_before
    assert paths.metadata.read_bytes() == metadata_before


# 8 ---------------------------------------------------------------------------
def test_provider_metadata_is_independent(tmp_path):
    a = url_spec("url:a")
    b = url_spec("url:b")
    pa = provider_paths(a, root=tmp_path)
    pb = provider_paths(b, root=tmp_path)

    resolve(a, tmp_path, FakeClient(response(list_body(120, 1))), force=True)
    resolve(b, tmp_path, FakeClient(response(list_body(130, 2))), force=True)

    assert pa.metadata != pb.metadata
    assert json.loads(pa.metadata.read_text("utf-8"))["sha256"] != json.loads(
        pb.metadata.read_text("utf-8")
    )["sha256"]

    # Re-resolving provider A does not touch provider B.
    b_metadata_after_b = pb.metadata.read_bytes()
    b_active_after_b = pb.active.read_bytes()
    resolve(a, tmp_path, FakeClient(response(list_body(121, 3))), force=True)
    assert pb.metadata.read_bytes() == b_metadata_after_b
    assert pb.active.read_bytes() == b_active_after_b
    assert pa.active.read_bytes() == list_body(121, 3)


# 9 ---------------------------------------------------------------------------
def test_file_source_is_read_only(tmp_path):
    original = tmp_path / "external.txt"
    data = list_body(120)
    original.write_bytes(data)
    spec = SourceSpec(id="file:lab", type="file", path=str(original), min_prefixes=2)
    before_listing = sorted(p.name for p in tmp_path.iterdir())

    resolved = resolve(spec, tmp_path / "appdata")

    assert resolved.kind == "file"
    assert resolved.path == original
    assert resolved.sha256 == inspect_source_file(original).sha256
    assert resolved.prefixes == 120
    assert resolved.stale is False
    assert original.read_bytes() == data
    assert sorted(p.name for p in tmp_path.iterdir()) == before_listing
    assert not provider_directory(spec.id, root=tmp_path / "appdata").exists()


# 10 --------------------------------------------------------------------------
def test_file_source_change_is_detected_by_sha(tmp_path):
    original = tmp_path / "external.txt"
    original.write_bytes(list_body(120, 1))
    spec = SourceSpec(id="file:lab", type="file", path=str(original), min_prefixes=2)

    first = resolve(spec, tmp_path / "appdata")
    original.write_bytes(list_body(130, 2))
    second = resolve(spec, tmp_path / "appdata")

    assert first.sha256 != second.sha256
    assert first.prefixes == 120 and second.prefixes == 130
    assert second.sha256 == inspect_source_file(original).sha256


# 11 --------------------------------------------------------------------------
def test_bundled_source_is_read_only_and_contained(tmp_path):
    bundled_dir = tmp_path / "bundled"
    bundled_dir.mkdir()
    payload = list_body(120)
    (bundled_dir / "list.txt").write_bytes(payload)
    spec = SourceSpec(
        id="bundled:test", type="bundled", bundled="list.txt", min_prefixes=2
    )

    resolved = resolve(spec, tmp_path / "appdata", bundled_dir=bundled_dir)

    assert resolved.kind == "bundled"
    assert resolved.path == bundled_dir / "list.txt"
    assert resolved.prefixes == 120
    assert (bundled_dir / "list.txt").read_bytes() == payload
    assert not (tmp_path / "appdata" / "sources").exists()


def test_bundled_traversal_is_rejected_by_store(tmp_path):
    bundled_dir = tmp_path / "bundled"
    bundled_dir.mkdir()
    (tmp_path / "secret.txt").write_bytes(list_body(120))
    with pytest.raises(ProviderStoreError):
        bundled_file("../secret.txt", bundled_dir)
    with pytest.raises(ProviderStoreError):
        resolve(
            SourceSpec(id="bundled:test", type="bundled", bundled="list.txt", min_prefixes=2),
            tmp_path / "appdata",
            bundled_dir=bundled_dir,
        )


# 12 --------------------------------------------------------------------------
def test_drunkleen_keeps_legacy_paths_and_data(tmp_path):
    spec = default_config().active_sources()[0]
    directory = tmp_path / "sources" / "drunkleen"
    directory.mkdir(parents=True)
    legacy_active = directory / "drunkleen_ipv4.txt"
    legacy_backup = directory / "drunkleen_ipv4.txt.bak"
    legacy_active.write_bytes(list_body(120, 1))
    legacy_backup.write_bytes(list_body(120, 2))

    resolved = resolve(spec, tmp_path, FakeClient(HttpFetchError("offline", retryable=False)), force=True)

    assert resolved.path == legacy_active
    assert resolved.storage == "active"
    assert resolved.stale is True
    assert legacy_active.read_bytes() == list_body(120, 1)
    assert legacy_backup.read_bytes() == list_body(120, 2)
    assert not (directory / "active.txt").exists()
    assert not (directory / "backup.txt").exists()


def test_drunkleen_successful_update_uses_legacy_names(tmp_path):
    spec = default_config().active_sources()[0]
    resolve(spec, tmp_path, FakeClient(response(list_body(120, 1))), force=True)
    resolve(spec, tmp_path, FakeClient(response(list_body(121, 2))), force=True)

    paths = provider_paths(spec, root=tmp_path)
    assert paths.active.name == "drunkleen_ipv4.txt"
    assert paths.backup.name == "drunkleen_ipv4.txt.bak"
    assert paths.directory == tmp_path / "sources" / "drunkleen"
    assert paths.active.read_bytes() == list_body(121, 2)
    assert paths.backup.read_bytes() == list_body(120, 1)
    assert not (paths.directory / "active.txt").exists()


# 13 --------------------------------------------------------------------------
def test_active_ids_order_ignores_priority():
    low = url_spec("url:first", priority=999)
    high = url_spec("url:second", priority=-1)
    config = SourcesConfig(
        mode="merge", active_ids=("url:first", "url:second"), sources=(high, low)
    )
    assert [spec.id for spec in ordered_active_specs(config)] == ["url:first", "url:second"]


# 14 --------------------------------------------------------------------------
def test_one_provider_failure_does_not_affect_another(tmp_path):
    good = url_spec("url:good")
    bad = url_spec("url:bad")
    good_paths = provider_paths(good, root=tmp_path)
    bad_paths = provider_paths(bad, root=tmp_path)

    resolve(good, tmp_path, FakeClient(response(list_body(120))), force=True)
    good_metadata = good_paths.metadata.read_bytes()
    good_active = good_paths.active.read_bytes()

    with pytest.raises(ProviderUnavailableError):
        resolve(bad, tmp_path, FakeClient(HttpFetchError("offline", retryable=False)), force=True)

    assert good_paths.metadata.read_bytes() == good_metadata
    assert good_paths.active.read_bytes() == good_active
    assert not bad_paths.active.exists()
    assert not bad_paths.metadata.exists()


# 15 --------------------------------------------------------------------------
def test_network_client_is_always_injected(monkeypatch, tmp_path):
    calls: list[str] = []

    def fake_https_get(url, headers=None, timeout=0.0, **kwargs):
        calls.append(url)
        return HttpResponse(200, list_body(120), url, {"ETag": '"net"'})

    monkeypatch.setattr(source_update_module, "https_get", fake_https_get)
    resolved = resolve(url_spec(), tmp_path, client=None, force=True)

    assert calls == [URL]
    assert resolved.path.read_bytes() == list_body(120)

    # Local kinds never touch the HTTP client at all.
    external = tmp_path / "external.txt"
    external.write_bytes(list_body(120))
    file_spec = SourceSpec(id="file:lab", type="file", path=str(external), min_prefixes=2)
    calls.clear()
    resolve(file_spec, tmp_path / "appdata")
    assert calls == []
