"""Snapshot publication and crash recovery of the Stage 1 source.

The snapshot is the only file Stage 1 reads, so it must be published atomically
(``fsync`` + ``os.replace`` from an exclusive temporary), verified by SHA-256
after the move, never overwritten, and removed again when any check fails.

Cross-process tests use real child processes: one is killed while publishing or
while holding the lock, and the next run must succeed with no stale lock, no
leftover temporary file and no damaged generation.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

from cfpicker import stage1_sources as stage1_sources_module
from cfpicker.sources import (
    SourceSpec,
    SourcesConfig,
    merged_paths,
    provider_paths,
    verify_merged,
)
from cfpicker.sources.merge import acquire_merged_lock
from cfpicker.stage1_sources import (
    Stage1SourcesPublishError,
    _publish_snapshot,
    prepare_stage1_source,
)

ENGINE = Path(__file__).resolve().parents[1] / "engine"
MISSING_SHA = "0" * 64

#: Run in a child process.  Holds the merge lock, optionally leaves a partially
#: written temporary behind, then dies without releasing anything.
CHILD = r"""
import os
import sys
from pathlib import Path

from cfpicker.sources.merge import acquire_merged_lock

root, workdir, mode = sys.argv[1], sys.argv[2], sys.argv[3]
lock = acquire_merged_lock(root=root)
print("LOCKED", lock.pid, flush=True)
merged = Path(root) / "sources" / "_merged"
if mode == "partial":
    (merged / (".active.txt." + "a" * 32 + ".tmp")).write_bytes(b"10.9.9.0/24\n")
    (merged / (".manifest.json." + "b" * 32 + ".tmp")).write_bytes(b"{")
os._exit(7)
"""


# --------------------------------------------------------------------- helpers
def body(lines: list[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode("utf-8")


def file_spec(source_id: str, path: Path) -> SourceSpec:
    return SourceSpec(
        id=source_id,
        type="file",
        title=source_id,
        path=str(path),
        min_prefixes=1,
        priority=100,
    )


def single(config_spec: SourceSpec) -> SourcesConfig:
    return SourcesConfig(mode="single", active_ids=(config_spec.id,), sources=(config_spec,))


def provider_file(tmp_path: Path, payload: bytes, name: str = "provider.txt") -> Path:
    path = tmp_path / name
    path.write_bytes(payload)
    return path


def snapshot_temp_files(directory: Path) -> list[Path]:
    return sorted(path for path in directory.iterdir() if path.name.endswith(".tmp"))


def assert_lock_free(root: Path) -> None:
    probe = acquire_merged_lock(merged_paths(root))
    probe.release()


def spawn(root: Path, workdir: Path, mode: str) -> subprocess.Popen:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(ENGINE) + (
        os.pathsep + environment["PYTHONPATH"] if environment.get("PYTHONPATH") else ""
    )
    return subprocess.Popen(
        [sys.executable, "-u", "-c", CHILD, str(root), str(workdir), mode],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
    )


# --------------------------------------------------------- atomic publication
def test_a_snapshot_is_a_verified_copy_of_the_generation(tmp_path):
    target = tmp_path / "run" / "snapshot.txt"
    target.parent.mkdir()
    generation = tmp_path / "generation.txt"
    generation.write_bytes(body(["10.1.0.0/24", "10.1.1.0/24"]))
    digest = hashlib.sha256(generation.read_bytes()).hexdigest()

    published = _publish_snapshot(generation, target, digest)

    assert published == target
    assert target.read_bytes() == generation.read_bytes()
    assert snapshot_temp_files(target.parent) == []


def test_an_existing_snapshot_is_never_overwritten(tmp_path):
    generation = provider_file(tmp_path, body(["10.1.0.0/24"]), "generation.txt")
    target = tmp_path / "snapshot.txt"
    target.write_bytes(b"another run's input\n")
    digest = hashlib.sha256(generation.read_bytes()).hexdigest()

    with pytest.raises(Stage1SourcesPublishError) as exc:
        _publish_snapshot(generation, target, digest)

    assert "already exists" in str(exc.value)
    assert target.read_bytes() == b"another run's input\n"
    assert snapshot_temp_files(tmp_path) == []


def test_a_generation_that_changed_before_the_copy_is_refused(tmp_path):
    generation = provider_file(tmp_path, body(["10.1.0.0/24"]), "generation.txt")
    target = tmp_path / "snapshot.txt"

    with pytest.raises(Stage1SourcesPublishError) as exc:
        _publish_snapshot(generation, target, MISSING_SHA)

    assert "changed before the snapshot" in str(exc.value)
    assert not target.exists()
    assert snapshot_temp_files(tmp_path) == []


def test_a_failed_replace_leaves_no_snapshot_and_no_temp(tmp_path, monkeypatch):
    generation = provider_file(tmp_path, body(["10.1.0.0/24"]), "generation.txt")
    target = tmp_path / "snapshot.txt"
    digest = hashlib.sha256(generation.read_bytes()).hexdigest()

    def exploding(source, destination):  # noqa: ANN001
        raise OSError(5, "simulated replace failure")

    monkeypatch.setattr(stage1_sources_module, "_replace_snapshot", exploding)
    with pytest.raises(Stage1SourcesPublishError) as exc:
        _publish_snapshot(generation, target, digest)

    assert "cannot create the stage 1 snapshot" in str(exc.value)
    assert not target.exists()
    assert snapshot_temp_files(tmp_path) == []


def test_a_failed_read_back_removes_the_published_snapshot(tmp_path, monkeypatch):
    generation = provider_file(tmp_path, body(["10.1.0.0/24"]), "generation.txt")
    target = tmp_path / "snapshot.txt"
    digest = hashlib.sha256(generation.read_bytes()).hexdigest()

    def unreadable(path):  # noqa: ANN001
        raise OSError(5, "simulated read failure")

    monkeypatch.setattr(stage1_sources_module, "_read_snapshot_bytes", unreadable)
    with pytest.raises(Stage1SourcesPublishError) as exc:
        _publish_snapshot(generation, target, digest)

    assert "cannot read back" in str(exc.value)
    assert not target.exists()
    assert snapshot_temp_files(tmp_path) == []


def test_a_snapshot_that_does_not_match_is_removed(tmp_path, monkeypatch):
    generation = provider_file(tmp_path, body(["10.1.0.0/24"]), "generation.txt")
    target = tmp_path / "snapshot.txt"
    digest = hashlib.sha256(generation.read_bytes()).hexdigest()

    monkeypatch.setattr(
        stage1_sources_module, "_read_snapshot_bytes", lambda path: b"wrong bytes\n"
    )
    with pytest.raises(Stage1SourcesPublishError) as exc:
        _publish_snapshot(generation, target, digest)

    assert "does not match" in str(exc.value)
    assert not target.exists()
    assert snapshot_temp_files(tmp_path) == []


def test_a_second_prepare_that_cannot_snapshot_keeps_the_generation(tmp_path, monkeypatch):
    spec = file_spec("file:one", provider_file(tmp_path, body(["10.2.0.0/24"])))
    configuration = single(spec)

    def exploding(source, destination):  # noqa: ANN001
        raise OSError(5, "disk full")

    monkeypatch.setattr(stage1_sources_module, "_replace_snapshot", exploding)
    with pytest.raises(Stage1SourcesPublishError):
        prepare_stage1_source(
            configuration, root=tmp_path / "appdata", snapshot=tmp_path / "first.txt"
        )

    monkeypatch.undo()
    merged = merged_paths(tmp_path / "appdata")
    assert verify_merged(merged).ok is True
    assert merged.active.read_bytes() == body(["10.2.0.0/24"])
    assert_lock_free(tmp_path / "appdata")
    assert snapshot_temp_files(tmp_path) == []

    # A retry with a fresh snapshot path succeeds - the shared generation was
    # never damaged by the failed snapshot.
    prepared = prepare_stage1_source(
        configuration, root=tmp_path / "appdata", snapshot=tmp_path / "second.txt"
    )
    assert prepared.path == tmp_path / "second.txt"
    assert prepared.sha256 == hashlib.sha256(merged.active.read_bytes()).hexdigest()


def test_two_snapshots_from_one_generation_are_distinct(tmp_path):
    spec = file_spec("file:one", provider_file(tmp_path, body(["10.3.0.0/24"])))
    configuration = single(spec)
    first_dir = tmp_path / "run1"
    second_dir = tmp_path / "run2"
    first_dir.mkdir()
    second_dir.mkdir()

    first = prepare_stage1_source(
        configuration, root=tmp_path / "appdata", snapshot=first_dir / "snap.txt"
    )
    second = prepare_stage1_source(
        configuration, root=tmp_path / "appdata", snapshot=second_dir / "snap.txt"
    )

    assert first.path != second.path
    assert first.path.read_bytes() == second.path.read_bytes()
    assert first.sha256 == second.sha256


# ------------------------------------------------------ process crash recovery
def test_a_process_killed_while_holding_the_lock_does_not_block_the_next_run(tmp_path):
    appdata = tmp_path / "appdata"
    child = spawn(appdata, tmp_path, "held")
    try:
        line = child.stdout.readline()
        assert line.split()[0] == "LOCKED", (line, child.stderr.read())
        child.wait(timeout=60)
    finally:
        if child.poll() is None:  # pragma: no cover - defensive
            child.kill()
            child.wait(timeout=30)

    assert child.returncode == 7
    spec = file_spec("file:one", provider_file(tmp_path, body(["10.4.0.0/24"])))
    prepared = prepare_stage1_source(
        single(spec), root=appdata, snapshot=tmp_path / "snap.txt"
    )
    assert prepared.verification.ok is True
    assert prepared.path.read_bytes() == body(["10.4.0.0/24"])


def test_a_process_killed_mid_publication_leaves_only_removable_temporaries(tmp_path):
    appdata = tmp_path / "appdata"
    child = spawn(appdata, tmp_path, "partial")
    try:
        assert child.stdout.readline().split()[0] == "LOCKED"
        child.wait(timeout=60)
    finally:
        if child.poll() is None:  # pragma: no cover - defensive
            child.kill()
            child.wait(timeout=30)

    merged = merged_paths(appdata)
    assert snapshot_temp_files(merged.directory)  # the crash did leave files

    spec = file_spec("file:one", provider_file(tmp_path, body(["10.5.0.0/24"])))
    prepared = prepare_stage1_source(
        single(spec),
        root=appdata,
        snapshot=tmp_path / "snap.txt",
        cleanup_min_age=0.0,
    )

    assert prepared.verification.ok is True
    assert prepared.path.read_bytes() == body(["10.5.0.0/24"])
    assert snapshot_temp_files(merged.directory) == []


def test_a_corrupted_generation_and_backup_are_rebuilt_from_the_provider(tmp_path):
    appdata = tmp_path / "appdata"
    spec = file_spec("file:one", provider_file(tmp_path, body(["10.6.0.0/24"])))
    configuration = single(spec)
    prepare_stage1_source(configuration, root=appdata)
    merged = merged_paths(appdata)

    merged.active.write_bytes(b"not a prefix list\n")
    merged.manifest.write_text("{broken", encoding="utf-8")
    merged.previous_active.write_bytes(b"also broken\n")
    merged.previous_manifest.write_text("{broken", encoding="utf-8")

    prepared = prepare_stage1_source(
        configuration, root=appdata, snapshot=tmp_path / "snap.txt"
    )

    assert prepared.verification.ok is True
    assert prepared.path.read_bytes() == body(["10.6.0.0/24"])
    assert verify_merged(merged).ok is True


def test_an_unwritable_snapshot_directory_never_returns_a_path(tmp_path):
    appdata = tmp_path / "appdata"
    spec = file_spec("file:one", provider_file(tmp_path, body(["10.7.0.0/24"])))
    blocker = tmp_path / "not-a-directory"
    blocker.write_bytes(b"file where a directory is needed")
    target = blocker / "snap.txt"

    with pytest.raises(Stage1SourcesPublishError):
        prepare_stage1_source(single(spec), root=appdata, snapshot=target)

    assert not target.exists()
    assert verify_merged(merged_paths(appdata)).ok is True
    assert_lock_free(appdata)
