"""Crash-safe save/recovery of the merge generation.

Every crash is simulated by monkeypatching the module's own write/replace/fsync
seams - no process is ever killed.  Each recovery assertion is confirmed by an
independent ``verify_merged()`` call.  No network, scanning, Xray or VPS.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cfpicker.sources import (
    MergeSaveError,
    ResolvedProviderSource,
    merge_sources,
    merged_paths,
    recover_merged,
    save_merged_result,
    verify_merged,
)
from cfpicker.sources import merge as merge_module
from cfpicker.sources.merge import cleanup_merged_temp
from cfpicker.stage1 import parse_networks

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
CHECKED_AT = "2026-01-01T00:00:00+00:00"

GEN1 = ["192.0.2.0/24"]
GEN2 = ["198.51.100.0/24"]
GEN3 = ["203.0.113.0/24"]


# --------------------------------------------------------------------- helpers
def save_generation(
    tmp_path: Path,
    lines: list[str],
    *,
    provider_id: str = "src:a",
    paths=None,
):
    """Save one real generation and return the ``MergedPaths`` used."""
    inputs = tmp_path / "_inputs"
    inputs.mkdir(parents=True, exist_ok=True)
    source_path = inputs / f"{provider_id.replace(':', '_')}.txt"
    source_path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    data = source_path.read_bytes()
    source = ResolvedProviderSource(
        provider_id=provider_id,
        kind="file",
        path=source_path,
        sha256=hashlib.sha256(data).hexdigest(),
        prefixes=len(parse_networks(source_path)),
        bytes=len(data),
        version="v1",
        checked_at=CHECKED_AT,
    )
    target = paths or merged_paths(tmp_path / "app")
    save_merged_result(merge_sources([source], now=NOW), paths=target)
    return target


def damage(path: Path) -> None:
    path.write_bytes(b"{ not json")


def previous_pair_is_valid(paths) -> bool:
    """Independent check of the ``.prev`` pair (not via verify_merged)."""
    if not paths.previous_active.is_file() or not paths.previous_manifest.is_file():
        return False
    data = paths.previous_active.read_bytes()
    try:
        manifest = json.loads(paths.previous_manifest.read_text(encoding="utf-8"))
    except ValueError:
        return False
    return (
        manifest.get("active_sha256") == hashlib.sha256(data).hexdigest()
        and manifest.get("bytes") == len(data)
    )


def fail_replace_once(monkeypatch, destination_name: str) -> dict:
    """Make the next ``os.replace`` into ``destination_name`` fail once."""
    original = merge_module._replace
    state = {"failed": False}

    def failing_replace(source: Path, target: Path) -> None:
        if not state["failed"] and Path(target).name == destination_name:
            state["failed"] = True
            raise OSError("simulated crash")
        original(source, target)

    monkeypatch.setattr(merge_module, "_replace", failing_replace)
    return state


def stage_previous(paths) -> None:
    """Copy the live pair into ``.prev`` as a previous generation would be."""
    paths.previous_active.write_bytes(paths.active.read_bytes())
    paths.previous_manifest.write_bytes(paths.manifest.read_bytes())


# 1 ---------------------------------------------------------------------------
def test_first_generation_is_saved(tmp_path):
    paths = save_generation(tmp_path, GEN1)

    assert verify_merged(paths).ok is True
    assert paths.active.is_file() and paths.manifest.is_file()
    assert not paths.previous_active.exists()
    assert not paths.previous_manifest.exists()
    assert not paths.journal.exists()
    assert recover_merged(paths) == "consistent"


# 2 ---------------------------------------------------------------------------
def test_update_keeps_verified_previous_pair(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    first_active = paths.active.read_bytes()

    save_generation(tmp_path, GEN2, paths=paths)

    assert verify_merged(paths).ok is True
    assert paths.active.read_bytes() == b"198.51.100.0/24\n"
    assert paths.previous_active.read_bytes() == first_active
    assert previous_pair_is_valid(paths) is True
    assert not paths.journal.exists()
    assert not list(paths.directory.glob(".*.tmp"))


# 3 ---------------------------------------------------------------------------
def test_update_with_damaged_live_pair_keeps_backup(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    backup_active = paths.previous_active.read_bytes()
    backup_manifest = paths.previous_manifest.read_bytes()
    damage(paths.manifest)

    save_generation(tmp_path, GEN3, paths=paths)

    # The new generation is published ...
    assert verify_merged(paths).ok is True
    assert paths.active.read_bytes() == b"203.0.113.0/24\n"
    # ... and the damaged pair never overwrote the good rollback copy.
    assert paths.previous_active.read_bytes() == backup_active
    assert paths.previous_manifest.read_bytes() == backup_manifest
    assert previous_pair_is_valid(paths) is True


def test_update_with_damaged_backup_refreshes_it(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    damage(paths.previous_manifest)

    save_generation(tmp_path, GEN3, paths=paths)

    # The live pair verified, so the backup is refreshed from it.
    assert previous_pair_is_valid(paths) is True
    assert paths.previous_active.read_bytes() == b"198.51.100.0/24\n"


# 4 ---------------------------------------------------------------------------
def test_corrupt_previous_manifest_is_not_restored(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    damage(paths.previous_manifest)
    damage(paths.manifest)
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert recover_merged(paths) == "inconsistent"
    assert verify_merged(paths).ok is False
    assert paths.previous_manifest.read_bytes() == b"{ not json"
    assert paths.journal.exists()


# 5 ---------------------------------------------------------------------------
def test_missing_previous_active_blocks_restore(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    paths.previous_active.unlink()
    damage(paths.manifest)
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert recover_merged(paths) == "inconsistent"
    assert verify_merged(paths).ok is False
    assert not paths.previous_active.exists()


# 6 ---------------------------------------------------------------------------
def test_missing_previous_manifest_blocks_restore(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    paths.previous_manifest.unlink()
    damage(paths.manifest)
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert recover_merged(paths) == "inconsistent"
    assert verify_merged(paths).ok is False


# 7 ---------------------------------------------------------------------------
def test_corrupt_previous_active_is_not_restored(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    paths.previous_active.write_bytes(b"not-a-cidr\n")
    damage(paths.manifest)
    damaged_live = paths.active.read_bytes()
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert recover_merged(paths) == "inconsistent"
    assert verify_merged(paths).ok is False
    # The live file was not replaced with the corrupt backup.
    assert paths.active.read_bytes() == damaged_live
    assert paths.previous_active.read_bytes() == b"not-a-cidr\n"


# 8 ---------------------------------------------------------------------------
def test_previous_copy_failure_leaves_generation_untouched(tmp_path, monkeypatch):
    paths = save_generation(tmp_path, GEN1)
    before_active = paths.active.read_bytes()
    before_manifest = paths.manifest.read_bytes()

    original_write = merge_module._write_synced

    def failing_write(path: Path, data: bytes) -> None:
        if ".prev." in Path(path).name:
            raise OSError("simulated write failure")
        original_write(path, data)

    monkeypatch.setattr(merge_module, "_write_synced", failing_write)

    with pytest.raises(MergeSaveError):
        save_generation(tmp_path, GEN2, paths=paths)

    assert paths.active.read_bytes() == before_active
    assert paths.manifest.read_bytes() == before_manifest
    assert not paths.previous_active.exists()
    assert not paths.journal.exists()
    assert verify_merged(paths).ok is True
    assert not list(paths.directory.glob(".*.tmp"))


# 9 ---------------------------------------------------------------------------
def test_failure_before_pending_leaves_pair_untouched(tmp_path, monkeypatch):
    paths = save_generation(tmp_path, GEN1)
    before_active = paths.active.read_bytes()
    fail_replace_once(monkeypatch, merge_module.JOURNAL_NAME)

    with pytest.raises(MergeSaveError):
        save_generation(tmp_path, GEN2, paths=paths)

    assert paths.active.read_bytes() == before_active
    assert not paths.journal.exists()
    assert verify_merged(paths).ok is True
    assert recover_merged(paths) == "consistent"
    assert not list(paths.directory.glob(".*.tmp"))


# 10 --------------------------------------------------------------------------
def test_failure_after_pending_before_active_replace(tmp_path, monkeypatch):
    paths = save_generation(tmp_path, GEN1)
    before_manifest = paths.manifest.read_bytes()
    fail_replace_once(monkeypatch, merge_module.ACTIVE_NAME)

    with pytest.raises(MergeSaveError) as exc:
        save_generation(tmp_path, GEN2, paths=paths)

    assert exc.value.rollback == "previous_generation_restored"
    assert paths.manifest.read_bytes() == before_manifest
    assert verify_merged(paths).ok is True
    assert not paths.journal.exists()
    assert recover_merged(paths) == "consistent"


# 11 --------------------------------------------------------------------------
def test_failure_after_active_replace_before_manifest(tmp_path, monkeypatch):
    paths = save_generation(tmp_path, GEN1)
    before_active = paths.active.read_bytes()
    fail_replace_once(monkeypatch, merge_module.MANIFEST_NAME)

    with pytest.raises(MergeSaveError) as exc:
        save_generation(tmp_path, GEN2, paths=paths)

    assert exc.value.rollback == "previous_generation_restored"
    # The mixed pair (new active + old manifest) was rolled back as one pair.
    assert paths.active.read_bytes() == before_active
    assert verify_merged(paths).ok is True
    assert not paths.journal.exists()
    assert recover_merged(paths) == "consistent"


# 12 --------------------------------------------------------------------------
def test_failure_after_both_replaces_before_marker_removal(tmp_path, monkeypatch):
    paths = save_generation(tmp_path, GEN1)
    original_unlink = Path.unlink

    def failing_unlink(self: Path, *args, **kwargs):
        if Path(self).name == merge_module.JOURNAL_NAME:
            raise OSError("simulated crash")
        return original_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", failing_unlink)
    save_generation(tmp_path, GEN2, paths=paths)
    monkeypatch.setattr(Path, "unlink", original_unlink)

    # The new pair is complete; only the marker survived.
    assert paths.active.read_bytes() == b"198.51.100.0/24\n"
    assert verify_merged(paths).ok is True
    assert verify_merged(paths).pending is True
    assert paths.journal.exists()

    assert recover_merged(paths) == "consistent"
    assert not paths.journal.exists()
    assert verify_merged(paths).ok is True


# 13 --------------------------------------------------------------------------
def test_recovery_restores_previous_after_partial_publish(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    stage_previous(paths)
    paths.active.write_bytes(b"198.51.100.0/24\n")  # new active, old manifest
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert verify_merged(paths).ok is False
    assert recover_merged(paths) == "restored"
    assert paths.active.read_bytes() == b"192.0.2.0/24\n"
    assert verify_merged(paths).ok is True
    assert not paths.journal.exists()


# 14 --------------------------------------------------------------------------
def test_consistent_pair_with_leftover_marker_is_finished(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert verify_merged(paths).ok is True
    assert recover_merged(paths) == "consistent"
    assert not paths.journal.exists()
    assert paths.active.read_bytes() == b"198.51.100.0/24\n"


# 15 --------------------------------------------------------------------------
def test_second_recovery_after_restore_is_consistent(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    stage_previous(paths)
    paths.active.write_bytes(b"198.51.100.0/24\n")
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert recover_merged(paths) == "restored"
    assert recover_merged(paths) == "consistent"
    assert verify_merged(paths).ok is True
    assert previous_pair_is_valid(paths) is True
    assert not paths.journal.exists()


# 16 --------------------------------------------------------------------------
def test_failure_during_recovery_is_repeatable(tmp_path, monkeypatch):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    damage(paths.manifest)
    paths.journal.write_text("{}\n", encoding="utf-8")

    fail_replace_once(monkeypatch, merge_module.ACTIVE_NAME)
    assert recover_merged(paths) == "inconsistent"
    # Nothing was consumed: rollback material and the marker are still there.
    assert previous_pair_is_valid(paths) is True
    assert paths.journal.exists()
    assert verify_merged(paths).ok is False

    monkeypatch.undo()
    assert recover_merged(paths) == "restored"
    assert verify_merged(paths).ok is True
    assert paths.active.read_bytes() == b"192.0.2.0/24\n"
    assert not paths.journal.exists()


# 17 --------------------------------------------------------------------------
def test_orphan_active_is_isolated(tmp_path):
    paths = merged_paths(tmp_path / "app")
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.active.write_bytes(b"192.0.2.0/24\n")
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert recover_merged(paths) == "inconsistent"
    assert not paths.active.exists()
    assert not paths.manifest.exists()
    orphan = paths.directory / "active.txt.orphan"
    assert orphan.read_bytes() == b"192.0.2.0/24\n"
    assert verify_merged(paths).ok is False

    # Repeated recovery neither improves nor damages the state.
    assert recover_merged(paths) == "inconsistent"
    assert orphan.read_bytes() == b"192.0.2.0/24\n"
    assert not paths.active.exists()


# 18 --------------------------------------------------------------------------
def test_orphan_manifest_is_isolated(tmp_path):
    paths = merged_paths(tmp_path / "app")
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.manifest.write_text("{}\n", encoding="utf-8")
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert recover_merged(paths) == "inconsistent"
    assert not paths.manifest.exists()
    orphan = paths.directory / "manifest.json.orphan"
    assert orphan.read_text(encoding="utf-8") == "{}\n"
    assert verify_merged(paths).ok is False
    assert recover_merged(paths) == "inconsistent"
    assert orphan.exists()


# 19 --------------------------------------------------------------------------
def test_recovery_is_idempotent_on_damaged_previous_pair(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    paths.previous_active.write_bytes(b"garbage\n")
    paths.previous_manifest.write_bytes(b"garbage\n")
    damage(paths.manifest)
    paths.journal.write_text("{}\n", encoding="utf-8")
    before_prev = (
        paths.previous_active.read_bytes(),
        paths.previous_manifest.read_bytes(),
    )

    assert recover_merged(paths) == "inconsistent"
    assert recover_merged(paths) == "inconsistent"
    assert recover_merged(paths) == "inconsistent"
    assert (
        paths.previous_active.read_bytes(),
        paths.previous_manifest.read_bytes(),
    ) == before_prev
    assert verify_merged(paths).ok is False


# 20 --------------------------------------------------------------------------
def test_corrupt_previous_pair_is_never_reported_restored(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    # Both .prev files exist, but they are not one generation.
    paths.previous_active.write_bytes(b"198.51.100.0/24\n")
    paths.previous_manifest.write_bytes(paths.previous_manifest.read_bytes())
    damage(paths.manifest)
    live_active = paths.active.read_bytes()

    result = recover_merged(paths)

    assert result != "restored"
    assert result == "inconsistent"
    assert verify_merged(paths).ok is False
    # A lone file was not published over the pair.
    assert paths.active.read_bytes() == live_active


# 21 --------------------------------------------------------------------------
def test_cleanup_removes_only_engine_temp_files(tmp_path):
    paths = merged_paths(tmp_path / "app")
    paths.directory.mkdir(parents=True, exist_ok=True)
    nonce = "a" * 32
    removed_names = [
        f".{merge_module.ACTIVE_NAME}.{nonce}.tmp",
        f".{merge_module.MANIFEST_NAME}.{nonce}.tmp",
        f".{merge_module.JOURNAL_NAME}.{nonce}.tmp",
        f".{merge_module.ACTIVE_NAME}.prev.{nonce}.tmp",
    ]
    kept_names = [
        "notes.tmp",
        f".other.txt.{nonce}.tmp",
        f".{merge_module.ACTIVE_NAME}.{'b' * 8}.tmp",
        f".{merge_module.ACTIVE_NAME}.{nonce}.tmp.bak",
    ]
    for name in removed_names + kept_names:
        (paths.directory / name).write_bytes(b"x")
    real = [paths.active, paths.manifest, paths.previous_active, paths.previous_manifest]
    for path in real:
        path.write_bytes(b"keep\n")

    removed = cleanup_merged_temp(paths, min_age=0)

    assert sorted(path.name for path in removed) == sorted(removed_names)
    for name in kept_names:
        assert (paths.directory / name).exists()
    for path in real:
        assert path.read_bytes() == b"keep\n"


def test_cleanup_keeps_recent_temporary_files(tmp_path):
    paths = merged_paths(tmp_path / "app")
    paths.directory.mkdir(parents=True, exist_ok=True)
    fresh = paths.directory / f".{merge_module.ACTIVE_NAME}.{'c' * 32}.tmp"
    fresh.write_bytes(b"x")

    # An operation in flight: the file is too new to be considered stale.
    assert cleanup_merged_temp(paths, min_age=3600) == []
    assert fresh.exists()


# 22 --------------------------------------------------------------------------
def test_cleanup_refuses_a_symlinked_directory(tmp_path):
    paths = merged_paths(tmp_path / "app")
    paths.directory.parent.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / f".{merge_module.ACTIVE_NAME}.{'d' * 32}.tmp"
    victim.write_bytes(b"do not delete")
    try:
        os.symlink(outside, paths.directory, target_is_directory=True)
    except (OSError, NotImplementedError):  # pragma: no cover - platform specific
        pytest.skip("symlinks are not available on this platform")

    assert cleanup_merged_temp(paths, min_age=0) == []
    assert victim.read_bytes() == b"do not delete"


# 23 --------------------------------------------------------------------------
def test_previous_pair_survives_until_recovery_completes(tmp_path, monkeypatch):
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)

    fail_replace_once(monkeypatch, merge_module.MANIFEST_NAME)
    with pytest.raises(MergeSaveError):
        save_generation(tmp_path, GEN3, paths=paths)
    monkeypatch.undo()

    # The pair that was live before this save became the rollback copy and
    # survived the failed publication untouched.
    backup = (paths.previous_active.read_bytes(), paths.previous_manifest.read_bytes())
    assert backup[0] == b"198.51.100.0/24\n"
    assert previous_pair_is_valid(paths) is True
    assert verify_merged(paths).ok is True

    assert recover_merged(paths) == "consistent"
    assert previous_pair_is_valid(paths) is True
    assert (
        paths.previous_active.read_bytes(),
        paths.previous_manifest.read_bytes(),
    ) == backup


# ---------------------------------------------------------------------------

def test_cleanup_never_leaves_the_merge_directory(tmp_path):
    paths = merged_paths(tmp_path / "app")
    paths.directory.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / f".{merge_module.ACTIVE_NAME}.{'e' * 32}.tmp"
    outside.write_bytes(b"outside")
    inside = paths.directory / f".{merge_module.ACTIVE_NAME}.{'f' * 32}.tmp"
    inside.write_bytes(b"inside")

    removed = cleanup_merged_temp(paths, min_age=0)

    assert [path.name for path in removed] == [inside.name]
    assert outside.exists()
