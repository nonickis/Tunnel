"""Local DrunkLeen source database: paths, validation, fallback, metadata, TTL.

Everything runs on temporary directories with fake data - no network, no
Stage 1, no real databases.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cfpicker import paths as paths_module
from cfpicker import source_db
from cfpicker.source_db import (
    BACKUP_NAME,
    METADATA_NAME,
    MIN_PREFIXES,
    SOURCE_METADATA_FIELDS,
    SOURCE_URL,
    TTL_HOURS,
    SourcePaths,
    SourceUnavailableError,
    get_source_paths,
    inspect_source_file,
    is_source_update_due,
    load_source_metadata,
    resolve_source,
)


def prefixes(count: int) -> str:
    return "\n".join(f"1.{i // 250}.{i % 250}.0/24" for i in range(count)) + "\n"


def make_paths(tmp_path: Path, bundled: Path | None = None) -> SourcePaths:
    return get_source_paths(
        root=tmp_path / "appdata",
        bundled=bundled if bundled is not None else tmp_path / "bundled" / "drunkleen_ipv4.txt",
    )


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# ---------------------------------------------------------------------- paths
def test_paths_are_per_os_and_outside_the_install(tmp_path, monkeypatch):
    monkeypatch.setattr(paths_module.sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    windows = get_source_paths()
    assert windows.directory == tmp_path / "local" / "CloudflarePicker" / "sources" / "drunkleen"
    assert windows.active.name == "drunkleen_ipv4.txt"
    assert windows.backup.name == BACKUP_NAME
    assert windows.metadata.name == METADATA_NAME
    assert windows.tmp_dir.name == ".tmp"

    monkeypatch.setattr(paths_module.sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    linux = get_source_paths()
    assert linux.directory == tmp_path / "xdg" / "CloudflarePicker" / "sources" / "drunkleen"

    monkeypatch.setattr(paths_module.sys, "platform", "darwin")
    macos = get_source_paths()
    assert str(macos.directory).endswith(
        f"Library{Path('/')}Application Support{Path('/')}CloudflarePicker{Path('/')}sources{Path('/')}drunkleen"
    )
    for candidate in (windows, linux, macos):
        assert "_MEIPASS" not in str(candidate.directory)
        assert "cfpicker/data" not in str(candidate.directory).replace("\\", "/")


def test_get_source_paths_does_not_create_anything(tmp_path):
    paths = make_paths(tmp_path)
    assert not paths.directory.exists()
    assert not paths.tmp_dir.exists()


# -------------------------------------------------------------- active source
def test_valid_active_database_is_used(tmp_path):
    paths = make_paths(tmp_path)
    write(paths.active, prefixes(120))
    resolved = resolve_source(paths)
    assert resolved.kind == "active"
    assert resolved.path == paths.active
    assert resolved.prefixes == 120
    assert resolved.fallback_reason is None
    assert resolved.failures == {}
    assert resolved.version.startswith("sha256:")


def test_missing_active_falls_back_to_backup(tmp_path):
    paths = make_paths(tmp_path)
    write(paths.backup, prefixes(150))
    resolved = resolve_source(paths)
    assert resolved.kind == "backup"
    assert resolved.path == paths.backup
    assert resolved.prefixes == 150
    assert resolved.fallback_reason == "active_missing"
    assert resolved.failures == {"active": "missing"}


def test_corrupt_active_falls_back_to_backup(tmp_path):
    paths = make_paths(tmp_path)
    write(paths.active, "this is not a prefix list\n")
    write(paths.backup, prefixes(110))
    resolved = resolve_source(paths)
    assert resolved.kind == "backup"
    assert resolved.fallback_reason == "active_no_prefixes"
    assert resolved.failures["active"] == "no_prefixes"


def test_too_small_active_falls_back_to_backup(tmp_path):
    paths = make_paths(tmp_path)
    write(paths.active, prefixes(MIN_PREFIXES - 1))
    write(paths.backup, prefixes(MIN_PREFIXES))
    resolved = resolve_source(paths)
    assert resolved.kind == "backup"
    assert resolved.fallback_reason == "active_below_min_prefixes"


def test_bundled_source_is_the_last_resort(tmp_path):
    bundled = write(tmp_path / "bundle" / "drunkleen_ipv4.txt", prefixes(200))
    paths = make_paths(tmp_path, bundled=bundled)
    resolved = resolve_source(paths)
    assert resolved.kind == "bundled"
    assert resolved.path == bundled
    assert resolved.fallback_reason == "active_missing; backup_missing"


def test_all_candidates_invalid_raises_with_reasons(tmp_path):
    bundled = write(tmp_path / "bundle" / "drunkleen_ipv4.txt", "")
    paths = make_paths(tmp_path, bundled=bundled)
    write(paths.active, "")
    write(paths.backup, "garbage\n")
    with pytest.raises(SourceUnavailableError) as exc:
        resolve_source(paths)
    assert set(exc.value.failures) == {"active", "backup", "bundled"}
    assert exc.value.failures["active"] == "empty"
    assert exc.value.failures["backup"] == "no_prefixes"
    assert exc.value.failures["bundled"] == "empty"
    assert len(exc.value.reasons) == 3
    assert "no usable DrunkLeen source database" in str(exc.value)


def test_missing_everything_reports_missing(tmp_path):
    paths = make_paths(tmp_path)
    with pytest.raises(SourceUnavailableError) as exc:
        resolve_source(paths)
    assert exc.value.failures == {
        "active": "missing",
        "backup": "missing",
        "bundled": "missing",
    }


# ---------------------------------------------------------------- validation
def test_min_prefix_threshold_is_enforced(tmp_path):
    below = tmp_path / "below.txt"
    exact = tmp_path / "exact.txt"
    write(below, prefixes(MIN_PREFIXES - 1))
    write(exact, prefixes(MIN_PREFIXES))
    rejected = inspect_source_file(below)
    assert rejected.valid is False
    assert rejected.error == "below_min_prefixes"
    assert rejected.prefixes == MIN_PREFIXES - 1
    accepted = inspect_source_file(exact)
    assert accepted.valid is True
    assert accepted.error is None
    assert accepted.prefixes == MIN_PREFIXES


def test_sha256_and_prefix_counts_come_from_the_content(tmp_path):
    text = prefixes(130) + "1.0.0.0/24\n1.0.5.0/24\n"  # duplicates are not counted
    path = write(tmp_path / "db.txt", text)
    inspection = inspect_source_file(path)
    assert inspection.valid is True
    assert inspection.prefixes == 130
    assert inspection.bytes == len(path.read_bytes())
    assert inspection.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert inspection.version == f"sha256:{inspection.sha256}"


def test_parse_rules_are_the_project_rules(tmp_path):
    path = write(
        tmp_path / "db.txt",
        "\n".join(
            ["// header", "# comment", "not-an-ip", "999.1.1.0/24", "2001:db8::/32"]
            + [f"2.{i // 250}.{i % 250}.0/24" for i in range(120)]
        ),
    )
    inspection = inspect_source_file(path)
    assert inspection.valid is True
    assert inspection.prefixes == 120


def test_missing_file_is_reported_not_created(tmp_path):
    path = tmp_path / "nope.txt"
    inspection = inspect_source_file(path)
    assert inspection.valid is False
    assert inspection.error == "missing"
    assert inspection.sha256 is None
    assert not path.exists()


def test_reading_never_deletes_or_rewrites_files(tmp_path):
    paths = make_paths(tmp_path)
    write(paths.active, "broken\n")
    write(paths.backup, prefixes(120))
    write(paths.metadata, '{"sha256": "abc"}')
    before = {
        path: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in (paths.active, paths.backup, paths.metadata)
    }
    listing = sorted(p.name for p in paths.directory.iterdir())

    resolved = resolve_source(paths)
    assert resolved.kind == "backup"
    load_source_metadata(paths)
    inspect_source_file(paths.active)

    after = {
        path: (path.read_bytes(), path.stat().st_mtime_ns)
        for path in before
    }
    assert after == before
    assert sorted(p.name for p in paths.directory.iterdir()) == listing
    assert not paths.tmp_dir.exists()


# ------------------------------------------------------------------ metadata
def test_missing_metadata_has_every_field(tmp_path):
    paths = make_paths(tmp_path)
    metadata = load_source_metadata(paths)
    assert set(metadata) == set(SOURCE_METADATA_FIELDS)
    assert metadata["status"] == "missing"
    assert metadata["source_url"] == SOURCE_URL
    assert metadata["min_prefixes"] == MIN_PREFIXES
    for name in ("version", "sha256", "fetched_at", "etag", "previous"):
        assert metadata[name] is None


def test_corrupt_metadata_does_not_raise(tmp_path):
    paths = make_paths(tmp_path)
    write(paths.metadata, "{not json")
    metadata = load_source_metadata(paths)
    assert metadata["status"] == "invalid"
    assert metadata["fallback_reason"].startswith("metadata_corrupt")
    assert set(metadata) == set(SOURCE_METADATA_FIELDS)

    write(paths.metadata, "[1, 2, 3]")
    metadata = load_source_metadata(paths)
    assert metadata["status"] == "invalid"

    write(paths.metadata, "")
    assert load_source_metadata(paths)["status"] == "invalid"


def test_partial_metadata_is_filled_with_defaults(tmp_path):
    paths = make_paths(tmp_path)
    write(
        paths.metadata,
        json.dumps({"sha256": "a" * 64, "prefixes": 4240, "fetched_at": "2026-11-29T02:12:00Z"}),
    )
    metadata = load_source_metadata(paths)
    assert metadata["sha256"] == "a" * 64
    assert metadata["prefixes"] == 4240
    assert metadata["fetched_at"] == "2026-11-29T02:12:00Z"
    assert metadata["schema_version"] == source_db.SCHEMA_VERSION
    assert metadata["source_url"] == SOURCE_URL
    assert metadata["min_prefixes"] == MIN_PREFIXES
    assert metadata["status"] == "missing"  # unknown, so not claimed as ok
    assert metadata["version"] is None


def test_odd_metadata_types_are_normalised(tmp_path):
    paths = make_paths(tmp_path)
    write(
        paths.metadata,
        json.dumps(
            {
                "bytes": "4242",
                "prefixes": "not-a-number",
                "previous": {"sha256": "x", "extra": 1},
                "etag": 123,
                "status": "ok",
            }
        ),
    )
    metadata = load_source_metadata(paths)
    assert metadata["bytes"] == 4242
    assert metadata["prefixes"] is None
    assert metadata["previous"] == {"sha256": "x", "extra": 1}
    assert metadata["etag"] is None
    assert metadata["status"] == "ok"


# ----------------------------------------------------------------------- TTL
def test_ttl_24h() -> None:
    now = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
    fresh = {"fetched_at": (now - timedelta(hours=23)).isoformat()}
    stale = {"fetched_at": (now - timedelta(hours=25)).isoformat()}
    aged = {"fetched_at": (now - timedelta(hours=TTL_HOURS)).isoformat()}
    assert is_source_update_due(fresh, now=now) is False
    assert is_source_update_due(stale, now=now) is True
    assert is_source_update_due(aged, now=now) is True


def test_ttl_missing_or_unparseable_counts_as_due() -> None:
    now = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
    assert is_source_update_due({}, now=now) is True
    assert is_source_update_due(None, now=now) is True
    assert is_source_update_due({"fetched_at": "yesterday"}, now=now) is True
    assert is_source_update_due({"fetched_at": ""}, now=now) is True


def test_ttl_accepts_z_suffix_and_naive_timestamps() -> None:
    now = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
    assert is_source_update_due({"fetched_at": "2026-11-30T00:00:00Z"}, now=now) is False
    assert is_source_update_due({"fetched_at": "2026-11-29T00:00:00"}, now=now) is True


def test_description_reports_every_candidate(tmp_path):
    bundled = write(tmp_path / "bundle" / "drunkleen_ipv4.txt", prefixes(120))
    paths = make_paths(tmp_path, bundled=bundled)
    write(paths.active, prefixes(130))
    description = source_db.describe_sources(paths)
    assert description["resolved"]["kind"] == "active"
    assert set(description["candidates"]) == {"active", "backup", "bundled"}
    assert description["candidates"]["backup"]["error"] == "missing"
    assert description["metadata"]["status"] == "missing"
    assert description["update_due"] is True

    write(paths.active, "broken\n")
    broken = source_db.describe_sources(paths)
    assert broken["resolved"]["kind"] == "bundled"


def test_import_does_not_touch_the_real_user_directory(monkeypatch, tmp_path):
    """Importing and asking for defaults must stay side-effect free."""
    monkeypatch.setattr(sys, "platform", "linux", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    paths = get_source_paths()
    assert paths.directory == tmp_path / "xdg" / "CloudflarePicker" / "sources" / "drunkleen"
    assert not paths.directory.exists()
