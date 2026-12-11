"""F1/F2 follow-ups: rebuilding an unusable ``.prev`` and never downgrading.

Crash windows are simulated by monkeypatching the engine's own write/replace
seams - no process is ever killed.  Every repaired pair is checked twice: with
the engine's strict verifier (also on a scratch copy of ``.prev``) and with an
independent byte-level comparison.  No network, no scanning, no Xray and no VPS
are involved; everything runs on ``tmp_path``.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cfpicker.sources import (
    RecoveryReport,
    ResolvedProviderSource,
    merge_sources,
    merged_paths,
    recover_merged,
    recover_merged_report,
    save_merged_result,
    verify_merged,
)
from cfpicker.sources import merge as merge_module
from cfpicker.stage1 import parse_networks

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
CHECKED_AT = "2026-01-01T00:00:00+00:00"

GEN1 = ["192.0.2.0/24"]
GEN2 = ["198.51.100.0/24"]
GEN3 = ["203.0.113.0/24"]

#: One step above what this build writes.
NEWER = merge_module.SCHEMA_VERSION + 1

#: Every shape an interrupted ``.prev`` update can leave behind.
BROKEN_SHAPES = [
    "asymmetric",  # crash between the two replaces: only the active landed
    "missing_active",
    "missing_manifest",
    "damaged",  # both files present, neither usable
    "mismatched",  # both files readable, but not one generation
]


# --------------------------------------------------------------------- helpers
def save_generation(
    tmp_path: Path,
    lines: list[str],
    *,
    provider_id: str = "src:a",
    paths=None,
    root: str = "app",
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
    target = paths or merged_paths(tmp_path / root)
    save_merged_result(merge_sources([source], now=NOW), paths=target)
    return target


def two_generations(tmp_path: Path):
    """``GEN1`` in a correct ``.prev`` and ``GEN2`` live, both verified."""
    paths = save_generation(tmp_path, GEN1)
    save_generation(tmp_path, GEN2, paths=paths)
    assert paths.active.read_bytes() == b"198.51.100.0/24\n"
    assert previous_pair_is_valid(paths) is True
    assert verify_merged(paths).ok is True
    return paths


def live_bytes(paths) -> tuple[bytes, bytes]:
    return (paths.active.read_bytes(), paths.manifest.read_bytes())


def previous_bytes(paths) -> tuple[bytes | None, bytes | None]:
    return (
        paths.previous_active.read_bytes() if paths.previous_active.exists() else None,
        paths.previous_manifest.read_bytes() if paths.previous_manifest.exists() else None,
    )


def previous_pair_is_valid(paths) -> bool:
    """Independent byte-level check of the ``.prev`` pair (no engine code)."""
    if not paths.previous_active.is_file() or not paths.previous_manifest.is_file():
        return False
    payload = paths.previous_active.read_bytes()
    try:
        manifest = json.loads(paths.previous_manifest.read_text(encoding="utf-8"))
    except ValueError:
        return False
    return (
        manifest.get("active_sha256") == hashlib.sha256(payload).hexdigest()
        and manifest.get("bytes") == len(payload)
    )


def previous_pair_is_strictly_valid(paths) -> bool:
    """The engine's own strict check applied to the ``.prev`` pair."""
    return merge_module._verify_pair(paths.previous_active, paths.previous_manifest).ok


def previous_pair_passes_verify_merged(tmp_path: Path, paths) -> bool:
    """Check the ``.prev`` pair with ``verify_merged`` on a scratch copy."""
    scratch = merged_paths(tmp_path / "_scratch")
    scratch.directory.mkdir(parents=True, exist_ok=True)
    scratch.active.write_bytes(paths.previous_active.read_bytes())
    scratch.manifest.write_bytes(paths.previous_manifest.read_bytes())
    return verify_merged(scratch).ok


def break_previous(paths, shape: str) -> None:
    """Model an interrupted ``.prev`` update in every shape it can take."""
    if shape == "asymmetric":
        paths.previous_active.write_bytes(paths.active.read_bytes())
    elif shape == "missing_active":
        paths.previous_active.unlink()
    elif shape == "missing_manifest":
        paths.previous_manifest.unlink()
    elif shape == "damaged":
        paths.previous_active.write_bytes(b"not-a-cidr\n")
        paths.previous_manifest.write_bytes(b"{ not json")
    elif shape == "mismatched":
        paths.previous_active.write_bytes(b"203.0.113.0/24\n")
    else:  # pragma: no cover - programming error
        raise AssertionError(shape)


def fail_write_once(monkeypatch, marker: str) -> dict:
    """Make the next ``_write_synced`` whose name contains ``marker`` fail."""
    original = merge_module._write_synced
    state = {"failed": False}

    def failing_write(path: Path, data: bytes) -> None:
        if not state["failed"] and marker in Path(path).name:
            state["failed"] = True
            raise OSError("simulated write failure")
        original(path, data)

    monkeypatch.setattr(merge_module, "_write_synced", failing_write)
    return state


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


def no_temp_files(paths) -> bool:
    return not list(paths.directory.glob(".*.tmp"))


def write_newer_schema(paths, version: int = NEWER) -> None:
    """Re-label the live manifest as written by a newer build (shape kept)."""
    manifest = json.loads(paths.manifest.read_text(encoding="utf-8"))
    manifest["schema_version"] = version
    paths.manifest.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


# ------------------------------------------------------------------------ F1
@pytest.mark.parametrize("shape", BROKEN_SHAPES)
def test_unusable_previous_pair_is_rebuilt_from_the_live_pair(tmp_path, shape):
    paths = two_generations(tmp_path)
    live = live_bytes(paths)
    break_previous(paths, shape)
    # The live generation is untouched and the backup is unusable.
    assert verify_merged(paths).ok is True
    assert previous_pair_is_strictly_valid(paths) is False
    assert previous_pair_is_valid(paths) is False

    report = recover_merged_report(paths)

    assert report.status == "consistent"
    assert report.previous_refreshed is True
    assert report.detail
    # The live pair is never rewritten to repair the backup ...
    assert live_bytes(paths) == live
    assert verify_merged(paths).ok is True
    # ... and the backup is now a copy of it that both checks accept.
    assert previous_bytes(paths) == live
    assert previous_pair_is_strictly_valid(paths) is True
    assert previous_pair_is_valid(paths) is True
    assert previous_pair_passes_verify_merged(tmp_path, paths) is True
    assert no_temp_files(paths)

    # Idempotent: a second run has nothing left to repair and changes nothing.
    settled = (live_bytes(paths), previous_bytes(paths))
    second = recover_merged_report(paths)
    assert second.status == "consistent"
    assert second.previous_refreshed is False
    assert (live_bytes(paths), previous_bytes(paths)) == settled


def test_recovery_returns_consistent_string_after_rebuilding(tmp_path):
    paths = two_generations(tmp_path)
    break_previous(paths, "asymmetric")

    assert recover_merged(paths) == "consistent"
    assert previous_pair_is_valid(paths) is True


def test_crash_between_the_two_previous_replaces_keeps_both_checks_honest(tmp_path):
    """The exact F1 window: old ``.prev`` gone, new one only half published."""
    paths = two_generations(tmp_path)
    live = live_bytes(paths)
    # State left by a process killed between the two replaces of ``_snapshot_previous``.
    paths.previous_active.write_bytes(paths.active.read_bytes())
    assert paths.previous_manifest.read_bytes() != paths.manifest.read_bytes()
    assert previous_pair_is_strictly_valid(paths) is False

    assert recover_merged(paths) == "consistent"

    assert live_bytes(paths) == live
    assert previous_bytes(paths) == live
    # The older generation is not resurrected from the asymmetric pair.
    assert paths.previous_active.read_bytes() != b"192.0.2.0/24\n"
    assert previous_pair_passes_verify_merged(tmp_path, paths) is True


@pytest.mark.parametrize(
    "marker",
    [
        f".{merge_module.ACTIVE_NAME}{merge_module.PREVIOUS_SUFFIX}.",
        f".{merge_module.MANIFEST_NAME}{merge_module.PREVIOUS_SUFFIX}.",
    ],
)
def test_previous_rebuild_write_failure_keeps_live_and_is_repeatable(
    tmp_path, monkeypatch, marker
):
    paths = two_generations(tmp_path)
    live = live_bytes(paths)
    break_previous(paths, "damaged")
    before = previous_bytes(paths)
    state = fail_write_once(monkeypatch, marker)

    report = recover_merged_report(paths)

    assert state["failed"] is True
    assert report.status == "inconsistent"
    assert report.detail
    assert report.problems
    # Live pair and the unusable backup are both untouched.
    assert live_bytes(paths) == live
    assert previous_bytes(paths) == before
    assert verify_merged(paths).ok is True
    assert no_temp_files(paths)

    monkeypatch.undo()
    assert recover_merged(paths) == "consistent"
    assert previous_bytes(paths) == live
    assert previous_pair_is_strictly_valid(paths) is True
    assert previous_pair_passes_verify_merged(tmp_path, paths) is True


@pytest.mark.parametrize(
    "destination",
    [
        f"{merge_module.ACTIVE_NAME}{merge_module.PREVIOUS_SUFFIX}",
        f"{merge_module.MANIFEST_NAME}{merge_module.PREVIOUS_SUFFIX}",
    ],
)
def test_previous_rebuild_replace_failure_is_repeatable(tmp_path, monkeypatch, destination):
    paths = two_generations(tmp_path)
    live = live_bytes(paths)
    break_previous(paths, "damaged")
    state = fail_replace_once(monkeypatch, destination)

    report = recover_merged_report(paths)

    assert state["failed"] is True
    assert report.status == "inconsistent"
    assert live_bytes(paths) == live
    # Whatever landed is never accepted as a generation.
    assert previous_pair_is_strictly_valid(paths) is False
    assert verify_merged(paths).ok is True
    assert no_temp_files(paths)

    monkeypatch.undo()
    assert recover_merged(paths) == "consistent"
    assert previous_bytes(paths) == live
    assert previous_pair_is_strictly_valid(paths) is True
    assert previous_pair_is_valid(paths) is True


def test_damaged_live_pair_never_becomes_the_previous_generation(tmp_path):
    paths = save_generation(tmp_path, GEN1)
    paths.manifest.write_bytes(b"{ not json")
    live = live_bytes(paths)
    assert not paths.previous_active.exists() and not paths.previous_manifest.exists()

    assert recover_merged(paths) == "inconsistent"

    assert live_bytes(paths) == live
    assert not paths.previous_active.exists()
    assert not paths.previous_manifest.exists()


def test_restore_still_republishes_a_verified_previous_pair(tmp_path):
    paths = two_generations(tmp_path)
    previous = previous_bytes(paths)
    paths.active.write_bytes(b"203.0.113.0/24\n")  # interrupted publish
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert verify_merged(paths).ok is False
    assert recover_merged(paths) == "restored"

    assert paths.active.read_bytes() == previous[0]
    assert paths.manifest.read_bytes() == previous[1]
    # Rollback material is not consumed by a restore.
    assert previous_bytes(paths) == previous
    assert verify_merged(paths).ok is True
    assert not paths.journal.exists()
    assert recover_merged(paths) == "consistent"


def test_first_generation_recovery_creates_no_previous_pair(tmp_path):
    paths = save_generation(tmp_path, GEN1)

    assert recover_merged(paths) == "consistent"
    assert not paths.previous_active.exists()
    assert not paths.previous_manifest.exists()
    assert verify_merged(paths).ok is True


# ------------------------------------------------------------------------ F2
def test_newer_schema_is_reported_and_nothing_is_changed(tmp_path):
    paths = two_generations(tmp_path)
    older = previous_bytes(paths)
    write_newer_schema(paths)
    live = live_bytes(paths)

    report = recover_merged_report(paths)

    assert report.status == "unsupported_schema_version"
    assert report.manifest_state == "unsupported_schema_version"
    assert report.schema_version == NEWER
    assert report.detail
    # Neither the live generation nor the rollback copy was touched.
    assert live_bytes(paths) == live
    assert previous_bytes(paths) == older
    assert verify_merged(paths).manifest_state == "unsupported_schema_version"
    assert not list(paths.directory.glob("*.orphan"))


def test_newer_schema_is_not_replaced_even_with_a_valid_previous_pair(tmp_path):
    paths = two_generations(tmp_path)
    write_newer_schema(paths)
    live = live_bytes(paths)
    assert previous_pair_is_valid(paths) is True  # usable rollback material

    assert recover_merged(paths) != "restored"
    assert recover_merged(paths) == "unsupported_schema_version"
    assert live_bytes(paths) == live
    assert paths.active.read_bytes() == b"198.51.100.0/24\n"
    assert previous_pair_is_strictly_valid(paths) is True


def test_newer_schema_with_pending_marker_keeps_the_marker(tmp_path):
    paths = two_generations(tmp_path)
    write_newer_schema(paths)
    paths.journal.write_text("{}\n", encoding="utf-8")
    live = live_bytes(paths)

    assert recover_merged(paths) == "unsupported_schema_version"

    assert live_bytes(paths) == live
    assert paths.journal.exists()


def test_newer_schema_with_damaged_previous_pair_is_left_alone(tmp_path):
    paths = two_generations(tmp_path)
    write_newer_schema(paths)
    paths.previous_active.write_bytes(b"garbage\n")
    paths.previous_manifest.write_bytes(b"garbage\n")
    live = live_bytes(paths)
    before = previous_bytes(paths)

    assert recover_merged(paths) == "unsupported_schema_version"

    assert live_bytes(paths) == live
    assert previous_bytes(paths) == before
    assert not list(paths.directory.glob("*.orphan"))


def test_newer_schema_with_missing_active_is_not_restored_or_quarantined(tmp_path):
    paths = two_generations(tmp_path)
    write_newer_schema(paths)
    manifest_bytes = live_bytes(paths)[1]
    paths.active.unlink()  # half a generation, written by a newer build
    assert previous_pair_is_valid(paths) is True

    report = recover_merged_report(paths)

    assert report.status == "unsupported_schema_version"
    assert report.schema_version == NEWER
    assert not paths.active.exists()
    assert paths.manifest.read_bytes() == manifest_bytes
    assert not list(paths.directory.glob("*.orphan"))
    assert verify_merged(paths).manifest_state == "missing"


def test_repeated_recovery_of_a_newer_schema_changes_no_bytes(tmp_path):
    paths = two_generations(tmp_path)
    write_newer_schema(paths)
    paths.journal.write_text("{}\n", encoding="utf-8")
    settled = (live_bytes(paths), previous_bytes(paths), paths.journal.read_bytes())

    for _ in range(3):
        assert recover_merged(paths) == "unsupported_schema_version"
        assert (
            live_bytes(paths),
            previous_bytes(paths),
            paths.journal.read_bytes(),
        ) == settled


def test_verify_merged_distinguishes_the_three_failures(tmp_path):
    paths = save_generation(tmp_path, GEN1, root="ok")
    verification = verify_merged(paths)
    assert verification.manifest_state == "ok"
    assert verification.schema_version == merge_module.SCHEMA_VERSION

    paths.manifest.write_bytes(b"{ not json")
    assert verify_merged(paths).manifest_state == "damaged"

    paths = save_generation(tmp_path, GEN1, root="newer")
    write_newer_schema(paths)
    verification = verify_merged(paths)
    assert verification.ok is False
    assert verification.manifest_state == "unsupported_schema_version"
    assert verification.schema_version == NEWER
    assert any("schema_version" in problem for problem in verification.problems)

    paths = save_generation(tmp_path, GEN1, root="missing_manifest")
    paths.manifest.unlink()
    assert verify_merged(paths).manifest_state == "missing"

    paths = save_generation(tmp_path, GEN1, root="missing_active")
    paths.active.unlink()
    assert verify_merged(paths).manifest_state == "missing"


def test_an_older_schema_is_still_treated_as_damage_and_recoverable(tmp_path):
    paths = two_generations(tmp_path)
    previous = previous_bytes(paths)
    write_newer_schema(paths, version=merge_module.SCHEMA_VERSION - 1)

    assert verify_merged(paths).manifest_state == "damaged"
    assert recover_merged(paths) == "restored"
    assert paths.active.read_bytes() == previous[0]


# ------------------------------------------------------------------- contracts
def test_recover_merged_still_returns_a_plain_status_string(tmp_path):
    paths = save_generation(tmp_path, GEN1)

    result = recover_merged(paths)

    assert isinstance(result, str)
    assert result in {
        "consistent",
        "restored",
        "inconsistent",
        "unsupported_schema_version",
    }
    report = recover_merged_report(paths)
    assert isinstance(report, RecoveryReport)
    assert set(report.to_dict()) == {
        "status",
        "detail",
        "previous_refreshed",
        "manifest_state",
        "schema_version",
        "problems",
    }


def test_verification_dict_keeps_its_old_keys(tmp_path):
    paths = save_generation(tmp_path, GEN1)

    payload = verify_merged(paths).to_dict()

    for key in (
        "ok",
        "reason",
        "active_sha256",
        "manifest_sha256",
        "pending",
        "result",
        "complete",
        "problems",
    ):
        assert key in payload
    assert payload["manifest_state"] == "ok"
    assert payload["schema_version"] == 1


def test_schema_version_and_manifest_shape_are_unchanged(tmp_path):
    assert merge_module.SCHEMA_VERSION == 1
    paths = save_generation(tmp_path, GEN1)
    manifest = json.loads(paths.manifest.read_text(encoding="utf-8"))

    assert manifest["schema_version"] == 1
    assert set(manifest) == {
        "schema_version",
        "generated_at",
        "result",
        "complete",
        "active_sha256",
        "bytes",
        "unique_prefixes",
        "source_count",
        "error_count",
        "sources",
        "provenance",
        "errors",
    }
