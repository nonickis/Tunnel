"""Offline resolution of URL providers: local copies only, never the network.

Every test injects a client that raises on use and, where the updater itself
must never run, replaces ``store.update_source``/``store.https_get`` with a
function that fails the test.  Nothing here downloads, scans or starts Xray.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cfpicker.source_update import HttpResponse
from cfpicker.sources import (
    ProviderUnavailableError,
    SourceSpec,
    provider_paths,
    resolve_provider_source,
)
from cfpicker.sources import store as store_module
from cfpicker.sources.store import LEGACY_ACTIVE_NAME, LEGACY_BACKUP_NAME

URL = "https://example.test/ipv4.txt"
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


# --------------------------------------------------------------------- helpers
def list_body(count: int = 120, second_octet: int = 0) -> bytes:
    lines = [f"10.{second_octet}.{index}.0/24" for index in range(count)]
    return ("\n".join(lines) + "\n").encode("utf-8")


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


class ForbiddenClient:
    """Any HTTP attempt fails the test immediately."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, float]] = []

    def __call__(self, url, headers, timeout):  # pragma: no cover - must not run
        self.calls.append((url, dict(headers), timeout))
        raise AssertionError("no HTTP request expected")


class FakeClient:
    """Injected client used only by the ordinary (non-offline) mode."""

    def __init__(self, *items) -> None:
        self.items = list(items)
        self.calls: list[tuple[str, dict, float]] = []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, dict(headers), timeout))
        item = self.items.pop(0) if len(self.items) > 1 else self.items[0]
        if isinstance(item, BaseException):
            raise item
        return item


def forbid_updater(monkeypatch) -> None:
    """Make entering the updater (or the raw HTTPS helper) fail the test."""

    def explode(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("the updater must not run in offline mode")

    monkeypatch.setattr(store_module, "update_source", explode)
    monkeypatch.setattr(store_module, "https_get", explode)


def resolve(spec, root, client=None, *, offline: bool = False, bundled_dir=None, **kwargs):
    kwargs.setdefault("sleep", lambda _seconds: None)
    kwargs.setdefault("attempts", 1)
    kwargs.setdefault("timeout", 0.1)
    return resolve_provider_source(
        spec,
        root=root,
        client=client,
        bundled_dir=bundled_dir,
        offline=offline,
        **kwargs,
    )


def install_copies(paths, *, active: bytes | None = None, backup: bytes | None = None) -> None:
    paths.directory.mkdir(parents=True, exist_ok=True)
    if active is not None:
        paths.active.write_bytes(active)
    if backup is not None:
        paths.backup.write_bytes(backup)


def snapshot(paths) -> dict[str, bytes | None]:
    return {
        "active": paths.active.read_bytes() if paths.active.exists() else None,
        "backup": paths.backup.read_bytes() if paths.backup.exists() else None,
        "metadata": paths.metadata.read_bytes() if paths.metadata.exists() else None,
    }


# 1 ---------------------------------------------------------------------------
def test_offline_uses_the_active_copy_without_any_http(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    body = list_body(120)
    install_copies(paths, active=body)
    client = ForbiddenClient()

    resolved = resolve(spec, tmp_path, client, offline=True, now=NOW)

    assert client.calls == []
    assert resolved.storage == "active"
    assert resolved.status == "offline"
    assert resolved.fallback is False
    assert resolved.fallback_reason is None
    # No metadata file, so the copy has no age anchor and counts as stale.
    assert resolved.stale is True
    assert resolved.status == "offline"
    assert resolved.error is None
    assert resolved.kind == "url"
    assert Path(resolved.path) == paths.active
    assert resolved.prefixes == 120
    assert resolved.bytes == len(body)
    assert resolved.sha256 == hashlib.sha256(body).hexdigest()
    assert resolved.version == f"sha256:{resolved.sha256}"
    assert resolved.checked_at == NOW.isoformat(timespec="seconds")
    assert resolved.fetched_at is None  # no metadata file exists


# 2 ---------------------------------------------------------------------------
def test_offline_falls_back_to_the_backup_copy(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    backup = list_body(120, 1)
    install_copies(paths, backup=backup)

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert Path(resolved.path) == paths.backup
    assert resolved.storage == "backup"
    assert resolved.status == "offline"
    assert resolved.fallback is True
    assert resolved.fallback_reason == "active_missing"
    assert resolved.sha256 == hashlib.sha256(backup).hexdigest()
    assert resolved.prefixes == 120
    # A backup is never advertised as fresh without a usable timestamp.
    assert resolved.stale is True


# 3 ---------------------------------------------------------------------------
def test_offline_falls_back_to_the_bundled_snapshot(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    bundled_dir = tmp_path / "bundle"
    bundled_dir.mkdir()
    (bundled_dir / "list.txt").write_bytes(list_body(120, 2))
    spec = url_spec(bundled="list.txt")
    paths = provider_paths(spec, root=tmp_path, bundled_dir=bundled_dir)

    resolved = resolve(
        spec, tmp_path, ForbiddenClient(), offline=True, bundled_dir=bundled_dir, now=NOW
    )

    assert Path(resolved.path) == bundled_dir / "list.txt"
    assert resolved.storage == "bundled"
    assert resolved.fallback is True
    assert resolved.fallback_reason == "active_missing; backup_missing"
    assert resolved.prefixes == 120
    assert resolved.stale is True


# 4 ---------------------------------------------------------------------------
def test_offline_without_any_local_copy_raises_and_creates_nothing(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)

    with pytest.raises(ProviderUnavailableError) as exc:
        resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert exc.value.provider_id == "url:a"
    assert exc.value.failures == {
        "active": "missing",
        "backup": "missing",
        "bundled": "missing",
    }
    assert "active: missing" in str(exc.value)
    # Nothing was created: no directory, no files, no temp staging area.
    assert not paths.directory.exists()
    assert not (tmp_path / "sources").exists()


# 5 ---------------------------------------------------------------------------
def test_offline_rejects_every_copy_below_min_prefixes(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec(min_prefixes=50)
    paths = provider_paths(spec, root=tmp_path)
    tiny = list_body(1)
    install_copies(paths, active=tiny, backup=tiny)

    with pytest.raises(ProviderUnavailableError) as exc:
        resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert exc.value.failures["active"] == "below_min_prefixes"
    assert exc.value.failures["backup"] == "below_min_prefixes"
    assert paths.active.read_bytes() == tiny  # untouched


# 6 ---------------------------------------------------------------------------
def test_offline_uses_the_backup_when_active_is_corrupt(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    backup = list_body(120, 1)
    install_copies(paths, active=b"junk\n", backup=backup)

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.storage == "backup"
    assert resolved.fallback is True
    assert resolved.fallback_reason == "active_no_prefixes"
    assert paths.active.read_bytes() == b"junk\n"
    assert Path(resolved.path) == paths.backup


# 7/8 -------------------------------------------------------------------------
@pytest.mark.parametrize(
    "metadata, expected_stale",
    [
        (None, True),  # no metadata at all
        ({"fetched_at": NOW.isoformat(), "status": "ok"}, False),  # fresh
        (  # ancient
            {"fetched_at": (NOW - timedelta(days=30)).isoformat(), "status": "ok"},
            True,
        ),
    ],
    ids=["no_metadata", "fresh", "expired"],
)
def test_offline_never_runs_the_updater_for_any_ttl_state(
    tmp_path, monkeypatch, metadata, expected_stale
):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    body = list_body(120)
    install_copies(paths, active=body)
    if metadata is not None:
        paths.metadata.write_text(json.dumps(metadata), encoding="utf-8")
    before = snapshot(paths)

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.storage == "active"
    assert resolved.status == "offline"
    # TTL never gates offline resolution; it only grades the copy as stale.
    assert resolved.stale is expected_stale
    # metadata and every copy are byte-identical afterwards.
    assert snapshot(paths) == before
    assert not paths.tmp_dir.exists()
    assert not list(paths.directory.glob("*.tmp"))


def test_offline_reports_the_stored_fetched_at_without_rewriting_it(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))
    stamp = (NOW - timedelta(days=3)).isoformat()
    paths.metadata.write_text(
        json.dumps({"fetched_at": stamp, "status": "ok"}), encoding="utf-8"
    )
    before = paths.metadata.read_bytes()

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.fetched_at == stamp
    assert resolved.stale is True  # 3 days old with a 24 hour TTL
    assert paths.metadata.read_bytes() == before


# 9 ---------------------------------------------------------------------------
def test_offline_does_not_touch_the_user_copies(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120), backup=list_body(120, 1))
    listing = sorted(path.name for path in paths.directory.iterdir())
    before = snapshot(paths)

    resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert snapshot(paths) == before
    assert sorted(path.name for path in paths.directory.iterdir()) == listing


# 10 --------------------------------------------------------------------------
def test_normal_call_still_downloads_through_the_updater(tmp_path):
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    body = list_body(120)
    client = FakeClient(response(body))

    resolved = resolve(spec, tmp_path, client, force=True)

    assert len(client.calls) == 1 and client.calls[0][0] == URL
    assert resolved.status == "updated"
    assert resolved.storage == "active"
    assert resolved.stale is False
    assert paths.active.read_bytes() == body
    assert paths.metadata.exists()


def test_explicit_offline_false_is_the_default_behaviour(tmp_path):
    """A fresh database is still served by the updater's TTL gate."""
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))
    paths.metadata.write_text(
        json.dumps({"fetched_at": NOW.isoformat(), "status": "ok"}), encoding="utf-8"
    )
    client = ForbiddenClient()

    resolved = resolve(spec, tmp_path, client, offline=False, now=NOW)

    assert client.calls == []
    assert resolved.status == "skipped"
    assert resolved.storage == "active"


# 11 --------------------------------------------------------------------------
@pytest.mark.parametrize("offline", [False, True])
def test_file_provider_is_unaffected_by_the_flag(tmp_path, monkeypatch, offline):
    forbid_updater(monkeypatch)
    user_file = tmp_path / "my_list.txt"
    user_file.write_bytes(list_body(120))
    spec = SourceSpec(id="file:lab", type="file", path=str(user_file), min_prefixes=2)
    client = ForbiddenClient()

    resolved = resolve(spec, tmp_path, client, offline=offline, now=NOW)

    assert client.calls == []
    assert resolved.storage == "file"
    assert resolved.status == "ok"
    assert resolved.stale is False  # file providers have no TTL semantics
    assert resolved.kind == "file"
    assert Path(resolved.path) == user_file
    assert resolved.prefixes == 120
    # The user's file is only read.
    assert user_file.read_bytes() == list_body(120)


@pytest.mark.parametrize("offline", [False, True])
def test_bundled_provider_is_unaffected_by_the_flag(tmp_path, monkeypatch, offline):
    forbid_updater(monkeypatch)
    bundled_dir = tmp_path / "bundle"
    bundled_dir.mkdir()
    (bundled_dir / "builtin.txt").write_bytes(list_body(120, 3))
    spec = SourceSpec(
        id="bundled:core", type="bundled", bundled="builtin.txt", min_prefixes=2
    )
    client = ForbiddenClient()

    resolved = resolve(
        spec, tmp_path, client, offline=offline, bundled_dir=bundled_dir, now=NOW
    )

    assert client.calls == []
    assert resolved.storage == "bundled"
    assert resolved.status == "ok"
    assert Path(resolved.path) == bundled_dir / "builtin.txt"


# 12 --------------------------------------------------------------------------
def test_drunkleen_offline_keeps_its_legacy_file_names(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    bundled_dir = tmp_path / "bundle"
    spec = url_spec(
        "drunkleen", title="DrunkLeen", priority=0, bundled="drunkleen_ipv4.txt"
    )
    paths = provider_paths(spec, root=tmp_path, bundled_dir=bundled_dir)
    assert paths.active.name == LEGACY_ACTIVE_NAME
    assert paths.backup.name == LEGACY_BACKUP_NAME
    body = list_body(120)
    install_copies(paths, active=body)

    resolved = resolve(
        spec, tmp_path, ForbiddenClient(), offline=True, bundled_dir=bundled_dir, now=NOW
    )

    assert Path(resolved.path) == paths.active
    assert Path(resolved.path).name == LEGACY_ACTIVE_NAME
    assert resolved.storage == "active"
    assert resolved.prefixes == 120


def test_drunkleen_offline_uses_the_legacy_backup_and_bundled_names(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    bundled_dir = tmp_path / "bundle"
    bundled_dir.mkdir()
    (bundled_dir / "drunkleen_ipv4.txt").write_bytes(list_body(120, 4))
    spec = url_spec(
        "drunkleen", title="DrunkLeen", priority=0, bundled="drunkleen_ipv4.txt"
    )
    paths = provider_paths(spec, root=tmp_path, bundled_dir=bundled_dir)

    install_copies(paths, backup=list_body(120, 5))
    from_backup = resolve(
        spec, tmp_path, ForbiddenClient(), offline=True, bundled_dir=bundled_dir, now=NOW
    )
    assert Path(from_backup.path).name == LEGACY_BACKUP_NAME
    assert from_backup.storage == "backup"

    paths.backup.unlink()
    from_bundled = resolve(
        spec, tmp_path, ForbiddenClient(), offline=True, bundled_dir=bundled_dir, now=NOW
    )
    assert Path(from_bundled.path) == bundled_dir / "drunkleen_ipv4.txt"
    assert from_bundled.storage == "bundled"


# ----------------------------------------------------- stale semantics (21.5.1.1)
def write_metadata(paths, document) -> None:
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.metadata.write_text(json.dumps(document), encoding="utf-8")


def test_fresh_active_copy_is_offline_but_not_stale(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec(ttl_hours=24)
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))
    write_metadata(paths, {"fetched_at": (NOW - timedelta(hours=1)).isoformat()})

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.status == "offline"
    assert resolved.stale is False
    assert resolved.storage == "active"
    assert resolved.fallback is False


def test_expired_active_copy_is_offline_and_stale(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec(ttl_hours=24)
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))
    write_metadata(paths, {"fetched_at": (NOW - timedelta(hours=25)).isoformat()})

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    # Still served offline: expiration never blocks resolution.
    assert resolved.status == "offline"
    assert resolved.storage == "active"
    assert resolved.stale is True
    assert resolved.error is None


def test_metadata_without_fetched_at_is_stale(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))
    write_metadata(paths, {"status": "ok", "checked_at": NOW.isoformat()})

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.status == "offline"
    assert resolved.fetched_at is None
    assert resolved.stale is True


@pytest.mark.parametrize(
    "fetched_at",
    ["", "not-a-date", "2026-13-45T99:99:99", 12345, {"unexpected": 1}, None],
    ids=["empty", "garbage", "out_of_range", "number", "object", "null"],
)
def test_invalid_fetched_at_is_stale(tmp_path, monkeypatch, fetched_at):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))
    write_metadata(paths, {"fetched_at": fetched_at, "status": "ok"})

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.status == "offline"
    assert resolved.stale is True


def test_corrupt_metadata_makes_the_copy_stale(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))
    paths.metadata.write_text("}{ not json", encoding="utf-8")
    before = snapshot(paths)

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.status == "offline"
    assert resolved.stale is True
    assert snapshot(paths) == before


def test_ttl_boundary_follows_the_project_rule(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec(ttl_hours=24)
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))

    write_metadata(paths, {"fetched_at": (NOW - timedelta(hours=24)).isoformat()})
    exactly_due = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)
    assert exactly_due.stale is True

    write_metadata(
        paths, {"fetched_at": (NOW - timedelta(hours=23, minutes=59)).isoformat()}
    )
    just_inside = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)
    assert just_inside.stale is False


@pytest.mark.parametrize("ttl_hours, expected_stale", [(1, True), (72, False)])
def test_stale_honours_the_provider_ttl(tmp_path, monkeypatch, ttl_hours, expected_stale):
    forbid_updater(monkeypatch)
    spec = url_spec(ttl_hours=ttl_hours)
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))
    write_metadata(paths, {"fetched_at": (NOW - timedelta(hours=3)).isoformat()})

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.stale is expected_stale


def test_future_fetched_at_is_not_stale(tmp_path, monkeypatch):
    """Clock skew is not treated as due, exactly like the updater's TTL gate."""
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))
    write_metadata(paths, {"fetched_at": (NOW + timedelta(hours=2)).isoformat()})

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.status == "offline"
    assert resolved.stale is False


@pytest.mark.parametrize(
    "metadata, expected_stale",
    [
        (None, True),
        ({"fetched_at": NOW.isoformat()}, False),
        ({"fetched_at": (NOW - timedelta(days=30)).isoformat()}, True),
    ],
    ids=["no_metadata", "fresh", "expired"],
)
def test_backup_copy_never_claims_false_freshness(
    tmp_path, monkeypatch, metadata, expected_stale
):
    forbid_updater(monkeypatch)
    spec = url_spec(ttl_hours=24)
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=b"junk\n", backup=list_body(120, 1))
    if metadata is not None:
        write_metadata(paths, metadata)

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.storage == "backup"
    assert resolved.status == "offline"
    assert resolved.fallback is True
    assert resolved.stale is expected_stale


@pytest.mark.parametrize(
    "metadata, expected_stale",
    [
        (None, True),
        ({"fetched_at": NOW.isoformat()}, False),
        ({"fetched_at": (NOW - timedelta(days=30)).isoformat()}, True),
    ],
    ids=["no_metadata", "fresh", "expired"],
)
def test_bundled_copy_never_claims_false_freshness(
    tmp_path, monkeypatch, metadata, expected_stale
):
    forbid_updater(monkeypatch)
    bundled_dir = tmp_path / "bundle"
    bundled_dir.mkdir()
    (bundled_dir / "list.txt").write_bytes(list_body(120, 2))
    spec = url_spec(bundled="list.txt", ttl_hours=24)
    paths = provider_paths(spec, root=tmp_path, bundled_dir=bundled_dir)
    paths.directory.mkdir(parents=True, exist_ok=True)
    if metadata is not None:
        write_metadata(paths, metadata)

    resolved = resolve(
        spec, tmp_path, ForbiddenClient(), offline=True, bundled_dir=bundled_dir, now=NOW
    )

    assert resolved.storage == "bundled"
    assert resolved.status == "offline"
    assert resolved.fallback is True
    assert resolved.stale is expected_stale


def test_stale_does_not_change_status_fallback_or_the_files(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec(ttl_hours=24)
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120), backup=list_body(120, 1))
    write_metadata(paths, {"fetched_at": (NOW - timedelta(days=10)).isoformat()})
    before = snapshot(paths)

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.stale is True
    assert resolved.status == "offline"
    assert resolved.storage == "active"
    assert resolved.fallback is False
    assert resolved.fallback_reason is None
    assert snapshot(paths) == before
    assert not paths.tmp_dir.exists()


def test_no_now_uses_the_current_clock_for_the_age_check(tmp_path, monkeypatch):
    """Without an explicit ``now`` an ancient copy still counts as stale."""
    forbid_updater(monkeypatch)
    spec = url_spec(ttl_hours=24)
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))
    ancient = datetime.now(timezone.utc) - timedelta(days=400)
    write_metadata(paths, {"fetched_at": ancient.isoformat()})

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True)

    assert resolved.status == "offline"
    assert resolved.stale is True


# ------------------------------------------------------------------- contracts
def test_offline_is_a_keyword_only_opt_in_parameter(tmp_path):
    """The new parameter is keyword-only with a ``False`` default."""
    signature = inspect.signature(resolve_provider_source)
    parameter = signature.parameters["offline"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is False

    paths = provider_paths(url_spec(), root=tmp_path)
    install_copies(paths, active=list_body(120))
    paths.metadata.write_text(
        json.dumps({"fetched_at": NOW.isoformat(), "status": "ok"}), encoding="utf-8"
    )
    spec = url_spec()
    default = resolve_provider_source(spec, root=tmp_path, now=NOW)
    offline = resolve(spec, tmp_path, None, offline=True, now=NOW)
    assert default.storage == offline.storage == "active"
    assert default.status == "skipped"
    assert offline.status == "offline"


def test_offline_status_is_distinct_from_the_updater_statuses(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec()
    paths = provider_paths(spec, root=tmp_path)
    install_copies(paths, active=list_body(120))

    resolved = resolve(spec, tmp_path, ForbiddenClient(), offline=True, now=NOW)

    assert resolved.status == "offline"
    assert resolved.status not in {"updated", "not_modified", "skipped", "failed", "ok"}
