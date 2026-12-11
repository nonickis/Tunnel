"""Real POSIX ``fcntl.flock`` behaviour in real processes.

Every test starts a separate interpreter; ``fcntl`` is never replaced by a fake.
The module is skipped on Windows, where there is no ``flock``: that skip is
visible in the pytest summary and the Linux CI job fails if these tests are
skipped (see ``tools/run_linux_tests.sh``).

Covered: exclusion between processes, SIGTERM and SIGKILL of the owner, death
before/after acquiring the lock, death while writing, death between the two
``os.replace`` calls of a publication, a dead run's snapshot, concurrent
publishers, and recovery afterwards.
"""

from __future__ import annotations

import hashlib
import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from cfpicker.sources import SourceSpec, SourcesConfig, merged_paths, verify_merged
from cfpicker.sources.merge import LOCK_NAME, MergeBusyError, acquire_merged_lock
from cfpicker.stage1_sources import prepare_stage1_source

pytestmark = pytest.mark.skipif(
    os.name == "nt",
    reason="real flock/SIGTERM/SIGKILL semantics need POSIX; run on Linux CI",
)

ENGINE = Path(__file__).resolve().parents[1] / "engine"

#: Child process used by every test.  Modes print a marker and then live until
#: they are killed; ``publish`` exits on its own.
CHILD = r"""
import os
import sys
import time
from pathlib import Path

import cfpicker.sources.merge as merge
from cfpicker.sources import SourceSpec, SourcesConfig
from cfpicker.sources.merge import MergeBusyError, acquire_merged_lock
from cfpicker.stage1_sources import prepare_stage1_source

mode, root = sys.argv[1], sys.argv[2]


def announce(*parts):
    print(*parts, flush=True)


def config_for(path):
    spec = SourceSpec(
        id="file:one", type="file", title="one", path=str(path),
        min_prefixes=1, priority=100,
    )
    return SourcesConfig(mode="single", active_ids=(spec.id,), sources=(spec,))


if mode == "before":
    announce("READY")
    time.sleep(120)

if mode == "hold":
    lock = acquire_merged_lock(root=root)
    announce("LOCKED", lock.pid)
    time.sleep(120)

if mode == "locked-raise":
    lock = acquire_merged_lock(root=root)
    announce("LOCKED", lock.pid)
    lock.release()
    raise RuntimeError("the owner exploded")

if mode == "partial":
    lock = acquire_merged_lock(root=root)
    announce("LOCKED", lock.pid)
    directory = Path(root) / "sources" / "_merged"
    (directory / (".active.txt." + "a" * 32 + ".tmp")).write_bytes(b"10.99.9.0/24\n")
    time.sleep(120)

if mode == "snapshot":
    provider, workdir = sys.argv[3], sys.argv[4]
    prepared = prepare_stage1_source(
        config_for(provider), root=root, snapshot=Path(workdir) / "dead-run.txt"
    )
    announce("SNAPSHOT", prepared.sha256, prepared.path)
    time.sleep(120)

if mode == "publish":
    provider, workdir = sys.argv[3], sys.argv[4]
    config = config_for(provider)
    snapshot = Path(workdir) / "snapshot.txt"
    for _ in range(400):
        try:
            prepared = prepare_stage1_source(config, root=root, snapshot=snapshot)
        except MergeBusyError:
            time.sleep(0.02)
            continue
        announce("OK", prepared.sha256)
        sys.exit(0)
    raise SystemExit("never acquired the merge lock")

if mode == "crash-publication":
    provider = sys.argv[3]
    original = merge._replace
    def crashing_replace(source, target):
        original(source, target)
        if Path(target).name == "active.txt":
            # Exactly between publishing active.txt and its manifest.
            os._exit(9)
    merge._replace = crashing_replace
    prepare_stage1_source(config_for(provider), root=root)
    raise SystemExit("publication did not crash")

raise SystemExit("unknown mode " + mode)
"""


# --------------------------------------------------------------------- helpers
def body(lines: list[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode("utf-8")


def spawn(root: Path, mode: str, *extra: object) -> subprocess.Popen:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(ENGINE) + (
        os.pathsep + environment["PYTHONPATH"] if environment.get("PYTHONPATH") else ""
    )
    return subprocess.Popen(
        [sys.executable, "-u", "-c", CHILD, mode, str(root), *map(str, extra)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
    )


def expect(process: subprocess.Popen, word: str, timeout: float = 60.0) -> list[str]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        ready, _, _ = select.select([process.stdout], [], [], 0.1)
        if not ready:
            continue
        line = process.stdout.readline()
        if not line:
            break
        parts = line.split()
        if parts and parts[0] == word:
            return parts
    stderr = ""
    if process.poll() is not None:
        stderr = process.stderr.read()
    raise AssertionError(
        f"child never printed {word!r} (exit {process.poll()}): {stderr}"
    )


def shut_down(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=30)
    except subprocess.TimeoutExpired:  # pragma: no cover - a hung child
        process.kill()
        process.wait(timeout=30)


def lock_free(root: Path) -> None:
    probe = acquire_merged_lock(merged_paths(root))
    probe.release()


def provider_file(tmp_path: Path, name: str, payload: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(payload)
    return path


def config_for(path: Path) -> SourcesConfig:
    spec = SourceSpec(
        id="file:one",
        type="file",
        title="one",
        path=str(path),
        min_prefixes=1,
        priority=100,
    )
    return SourcesConfig(mode="single", active_ids=(spec.id,), sources=(spec,))


def temps(root: Path) -> list[str]:
    directory = merged_paths(root).directory
    if not directory.is_dir():
        return []
    return sorted(path.name for path in directory.iterdir() if path.name.endswith(".tmp"))


# --------------------------------------------------------------------- the tests
def test_flock_is_exclusive_between_processes(tmp_path):
    owner = spawn(tmp_path, "hold")
    try:
        expect(owner, "LOCKED")
        assert (merged_paths(tmp_path).directory / LOCK_NAME).is_file()
        with pytest.raises(MergeBusyError):
            acquire_merged_lock(merged_paths(tmp_path))
    finally:
        shut_down(owner)
    lock_free(tmp_path)


def test_sigterm_releases_the_lock(tmp_path):
    owner = spawn(tmp_path, "hold")
    try:
        expect(owner, "LOCKED")
        owner.send_signal(signal.SIGTERM)
        owner.wait(timeout=30)
    finally:
        shut_down(owner)
    lock_free(tmp_path)


def test_sigkill_releases_the_lock(tmp_path):
    owner = spawn(tmp_path, "hold")
    try:
        expect(owner, "LOCKED")
        owner.kill()
        owner.wait(timeout=30)
    finally:
        shut_down(owner)
    lock_free(tmp_path)


def test_death_before_the_lock_leaves_nothing_behind(tmp_path):
    child = spawn(tmp_path, "before")
    try:
        expect(child, "READY")
        child.kill()
        child.wait(timeout=30)
    finally:
        shut_down(child)
    lock_free(tmp_path)
    assert temps(tmp_path) == []


def test_death_while_writing_leaves_only_removable_temporaries(tmp_path):
    child = spawn(tmp_path, "partial")
    try:
        expect(child, "LOCKED")
        child.kill()
        child.wait(timeout=30)
    finally:
        shut_down(child)
    assert temps(tmp_path), "the killed writer should have left a temporary"

    provider = provider_file(tmp_path, "provider.txt", body(["10.30.0.0/24"]))
    prepared = prepare_stage1_source(
        config_for(provider), root=tmp_path, cleanup_min_age=0.0
    )
    assert prepared.verification.ok is True
    assert prepared.path.read_bytes() == body(["10.30.0.0/24"])
    assert temps(tmp_path) == []
    assert verify_merged(merged_paths(tmp_path)).ok is True


def test_an_exception_in_the_owner_releases_the_lock(tmp_path):
    child = spawn(tmp_path, "locked-raise")
    try:
        expect(child, "LOCKED")
        child.wait(timeout=30)
        assert child.returncode != 0
    finally:
        shut_down(child)
    lock_free(tmp_path)


def test_a_dead_runs_snapshot_is_never_touched_by_the_next_run(tmp_path):
    provider = provider_file(tmp_path, "provider.txt", body(["10.31.0.0/24"]))
    dead_workdir = tmp_path / "dead"
    dead_workdir.mkdir()
    child = spawn(tmp_path, "snapshot", provider, dead_workdir)
    try:
        (_, sha, snapshot) = expect(child, "SNAPSHOT")
        dead_snapshot = Path(snapshot)
        assert dead_snapshot.is_file()
        assert hashlib.sha256(dead_snapshot.read_bytes()).hexdigest() == sha
        child.kill()
        child.wait(timeout=30)
    finally:
        shut_down(child)

    mine = tmp_path / "mine" / "snapshot.txt"
    mine.parent.mkdir()
    prepared = prepare_stage1_source(config_for(provider), root=tmp_path, snapshot=mine)

    assert prepared.path == mine
    assert dead_snapshot.is_file(), "a cleanup must never remove another run's snapshot"
    assert dead_snapshot.read_bytes() == mine.read_bytes()
    assert dead_snapshot != mine


def test_a_crash_between_active_and_manifest_is_recovered(tmp_path):
    provider_a = provider_file(tmp_path, "a.txt", body(["10.32.0.0/24"]))
    provider_b = provider_file(tmp_path, "b.txt", body(["10.33.0.0/24"]))
    first = prepare_stage1_source(config_for(provider_a), root=tmp_path)
    assert first.verification.ok is True

    crashed = spawn(tmp_path, "crash-publication", provider_b)
    try:
        crashed.wait(timeout=60)
        assert crashed.returncode == 9, crashed.stderr.read()
    finally:
        shut_down(crashed)

    recovered = prepare_stage1_source(config_for(provider_a), root=tmp_path)

    assert recovered.recovery.status == "restored"
    assert recovered.verification.ok is True
    assert recovered.path.read_bytes() == body(["10.32.0.0/24"])
    assert verify_merged(merged_paths(tmp_path)).ok is True
    assert temps(tmp_path) == []


def test_two_publishers_agree_on_one_verified_generation(tmp_path):
    provider = provider_file(tmp_path, "provider.txt", body(["10.34.0.0/24", "10.34.1.0/24"]))
    workdir_a = tmp_path / "a"
    workdir_b = tmp_path / "b"
    workdir_a.mkdir()
    workdir_b.mkdir()
    first = spawn(tmp_path, "publish", provider, workdir_a)
    second = spawn(tmp_path, "publish", provider, workdir_b)
    try:
        out_a, err_a = first.communicate(timeout=120)
        out_b, err_b = second.communicate(timeout=120)
    finally:
        shut_down(first)
        shut_down(second)

    assert first.returncode == 0, err_a
    assert second.returncode == 0, err_b
    sha_a = out_a.split()[1]
    sha_b = out_b.split()[1]
    assert sha_a == sha_b == hashlib.sha256(provider.read_bytes()).hexdigest()
    assert (workdir_a / "snapshot.txt").read_bytes() == provider.read_bytes()
    assert (workdir_b / "snapshot.txt").read_bytes() == provider.read_bytes()
    assert verify_merged(merged_paths(tmp_path)).ok is True
    assert temps(tmp_path) == []
