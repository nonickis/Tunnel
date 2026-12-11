"""Inter-process behaviour of the ``_merged/merge.lock`` OS lock.

Every test here uses real separate processes (``subprocess`` with the same
interpreter).  The child holds the lock until told to release it, closes its own
handle, crashes with ``os._exit`` or raises inside the ``with`` block.
Coordination uses pipes and events only: a test waits for the exact line a child
prints, never for a random sleep.

Ownership is decided by the operating system (``flock`` on POSIX,
``msvcrt.locking`` on Windows); the JSON in the file is diagnostics only.
Because Windows ``_locking`` is mandatory, the file contents are only read here
while nobody holds the lock.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cfpicker.sources import merge as merge_module
from cfpicker.sources.merge import (
    LOCK_NAME,
    MergeBusyError,
    MergeLockError,
    MergedLock,
    acquire_merged_lock,
    merged_paths,
)

ENGINE = Path(__file__).resolve().parents[1] / "engine"
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc).isoformat(timespec="seconds")

#: Run in a child process.  Prints ``LOCKED <pid>`` / ``RELEASED`` / ``BUSY``.
CHILD = r"""
import os
import sys

from cfpicker.sources.merge import MergeBusyError, acquire_merged_lock

root, mode = sys.argv[1], sys.argv[2]


def announce(*parts):
    print(*parts, flush=True)


if mode == "try":
    try:
        lock = acquire_merged_lock(root=root)
    except MergeBusyError:
        announce("BUSY")
        sys.exit(0)
    announce("LOCKED", lock.pid)
    lock.release()
    sys.exit(0)

if mode == "crash":
    lock = acquire_merged_lock(root=root)
    announce("LOCKED", lock.pid)
    os._exit(3)          # no release, no atexit: the OS must free the lock

if mode == "close":
    lock = acquire_merged_lock(root=root)
    announce("LOCKED", lock.pid)
    os.close(lock.descriptor)   # only the handle is closed, nothing is unlocked
    announce("CLOSED", True)
    sys.exit(0)

if mode == "raise":
    with acquire_merged_lock(root=root):
        announce("LOCKED", os.getpid())
        raise RuntimeError("the owner exploded")

if mode == "hold":
    lock = acquire_merged_lock(root=root)
    announce("LOCKED", lock.pid)
    for line in sys.stdin:
        command = line.strip()
        if command == "release":
            announce("RELEASED", lock.release())
            break
        if command == "raise":
            lock.release()
            announce("RAISED", True)
            raise RuntimeError("the owner exploded")
    sys.exit(0)

raise SystemExit(f"unknown mode {mode!r}")
"""


# --------------------------------------------------------------------- helpers
def spawn(root: Path, mode: str) -> subprocess.Popen:
    environment = dict(os.environ)
    environment["CFPICKER_ENGINE"] = str(ENGINE)
    environment["PYTHONPATH"] = str(ENGINE) + (
        os.pathsep + environment["PYTHONPATH"] if environment.get("PYTHONPATH") else ""
    )
    return subprocess.Popen(
        [sys.executable, "-u", "-c", CHILD, str(root), mode],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
    )


def expect(process: subprocess.Popen, word: str) -> list[str]:
    """Wait for the child to print a line starting with ``word``."""
    line = process.stdout.readline()
    stderr = process.stderr.read() if process.poll() is not None else ""
    assert line.strip(), f"child printed nothing (exit {process.poll()}): {stderr}"
    parts = line.split()
    assert parts[0] == word, f"expected {word!r}, got {line!r}: {stderr}"
    return parts


def shut_down(process: subprocess.Popen, command: str = "release") -> None:
    if process.poll() is None:
        try:
            process.stdin.write(f"{command}\n")
            process.stdin.flush()
        except (BrokenPipeError, ValueError):
            pass
    try:
        process.wait(timeout=30)
    except subprocess.TimeoutExpired:  # pragma: no cover - a hung child
        process.kill()
        process.wait(timeout=30)


def lock_file(root: Path) -> Path:
    return merged_paths(root).directory / LOCK_NAME


def metadata(root: Path) -> dict:
    return json.loads(lock_file(root).read_text(encoding="utf-8"))


def document(pid, *, host=None, token="owner") -> dict:  # noqa: ANN001
    return {
        "pid": pid,
        "host": host if host is not None else socket.gethostname(),
        "created_at": NOW,
        "token": token,
    }


def write_document(root: Path, payload: bytes) -> None:
    merged_paths(root).directory.mkdir(parents=True, exist_ok=True)
    lock_file(root).write_bytes(payload)


# 1/2 ------------------------------------------------------------------------
def test_two_processes_race_and_only_one_gets_the_lock(tmp_path):
    first = spawn(tmp_path, "hold")
    try:
        owner_pid = int(expect(first, "LOCKED")[1])

        second = spawn(tmp_path, "try")
        out, err = second.communicate(timeout=60)
        assert out.strip() == "BUSY", err
        assert second.returncode == 0

        # The loser neither took the lock nor touched the file.
        with pytest.raises(MergeBusyError):
            acquire_merged_lock(merged_paths(tmp_path))
    finally:
        shut_down(first)

    # Once the owner is gone the file is readable and still the owner's record.
    assert lock_file(tmp_path).is_file()
    assert metadata(tmp_path)["pid"] == owner_pid


def test_a_second_process_is_refused_with_merge_is_busy(tmp_path):
    owner = spawn(tmp_path, "hold")
    try:
        expect(owner, "LOCKED")
        with pytest.raises(MergeBusyError) as exc:
            acquire_merged_lock(merged_paths(tmp_path))
        assert "merge is busy" in str(exc.value)
    finally:
        shut_down(owner)


# 3/8/9 ----------------------------------------------------------------------
def test_the_lock_is_free_after_release_and_the_file_stays(tmp_path):
    owner = spawn(tmp_path, "hold")
    try:
        expect(owner, "LOCKED")
        inode_before = lock_file(tmp_path).stat().st_ino
        owner.stdin.write("release\n")
        owner.stdin.flush()
        assert expect(owner, "RELEASED")[1] == "True"
        owner.wait(timeout=60)
    finally:
        shut_down(owner)

    path = lock_file(tmp_path)
    assert path.is_file()  # the constant file is never deleted
    lock = acquire_merged_lock(merged_paths(tmp_path))
    try:
        assert lock.descriptor is not None
        assert lock.metadata["pid"] == os.getpid()
    finally:
        assert lock.release() is True
    assert path.is_file()
    assert path.stat().st_ino == inode_before  # the very same file
    assert metadata(tmp_path)["pid"] == os.getpid()


# 4 ---------------------------------------------------------------------------
def test_a_crashed_owner_does_not_leave_a_permanent_lock(tmp_path):
    crashed = spawn(tmp_path, "crash")
    owner_pid = int(expect(crashed, "LOCKED")[1])
    crashed.wait(timeout=60)
    assert crashed.returncode == 3
    assert lock_file(tmp_path).is_file()
    assert metadata(tmp_path)["pid"] == owner_pid

    # No file removal, no takeover: the OS already dropped the dead lock.
    lock = acquire_merged_lock(merged_paths(tmp_path))
    try:
        assert lock.stale_takeover is False
        assert lock.descriptor is not None
        assert lock.pid == os.getpid()
        assert lock.metadata["pid"] == os.getpid()
        assert lock.metadata["token"] != "owner"
    finally:
        assert lock.release() is True
    assert lock_file(tmp_path).is_file()
    assert metadata(tmp_path)["pid"] == os.getpid()


# 4bis ------------------------------------------------------------------------
def test_closing_the_handle_releases_the_lock(tmp_path):
    closer = spawn(tmp_path, "close")
    try:
        expect(closer, "LOCKED")
        expect(closer, "CLOSED")
        closer.wait(timeout=60)
    finally:
        shut_down(closer)

    lock = acquire_merged_lock(merged_paths(tmp_path))
    try:
        assert lock.descriptor is not None
    finally:
        lock.release()


# 5 ---------------------------------------------------------------------------
def test_an_exception_inside_the_owner_releases_the_lock(tmp_path):
    owner = spawn(tmp_path, "raise")
    try:
        expect(owner, "LOCKED")
        owner.wait(timeout=60)
        stderr = owner.stderr.read()
    finally:
        shut_down(owner)

    assert owner.returncode != 0
    assert "RuntimeError: the owner exploded" in stderr
    assert lock_file(tmp_path).is_file()

    lock = acquire_merged_lock(merged_paths(tmp_path))
    try:
        assert lock.descriptor is not None
    finally:
        lock.release()


# 6 ---------------------------------------------------------------------------
def test_two_threads_cannot_enter_the_protected_section_at_once(tmp_path):
    merged = merged_paths(tmp_path)
    results: dict[str, str] = {}
    start = threading.Barrier(2)
    busy_seen = threading.Event()
    release = threading.Event()

    def worker(name: str) -> None:
        start.wait(timeout=10)
        try:
            lock = acquire_merged_lock(merged)
        except MergeBusyError:
            results[name] = "busy"
            busy_seen.set()
            return
        results[name] = "locked"
        assert release.wait(10)
        assert lock.release() is True

    first = threading.Thread(target=worker, args=("a",), name="lock-a")
    second = threading.Thread(target=worker, args=("b",), name="lock-b")
    first.start()
    second.start()
    try:
        assert busy_seen.wait(10), results
        assert results, "both threads are still waiting"
    finally:
        release.set()
        first.join(20)
        second.join(20)

    assert sorted(results.values()) == ["busy", "locked"]
    assert first.is_alive() is False
    assert second.is_alive() is False


# 7 ---------------------------------------------------------------------------
def test_a_foreign_lock_object_cannot_release_the_owners_lock(tmp_path):
    merged = merged_paths(tmp_path)
    owner = acquire_merged_lock(merged)
    try:
        foreign = MergedLock(merged, token="foreign", pid=os.getpid(), created_at=NOW)
        assert foreign.descriptor is None
        assert foreign.release() is False

        # The real lock is untouched and still exclusive.
        assert owner.descriptor is not None
        with pytest.raises(MergeBusyError):
            acquire_merged_lock(merged)
        assert owner.release() is True
    finally:
        owner.release()
    assert lock_file(tmp_path).is_file()


@pytest.mark.parametrize(
    "payload",
    [
        b"not json at all",
        b"\x00\x01\x02",
        json.dumps(document(2_147_483_000, token="stale")).encode("utf-8"),
        json.dumps(document("not-a-pid", token="broken")).encode("utf-8"),
        json.dumps(document(424_242, host="another-machine.example")).encode("utf-8"),
        json.dumps({"schema_version": 99, "unexpected": [1, 2, 3]}).encode("utf-8"),
    ],
    ids=[
        "text",
        "binary",
        "dead_pid",
        "bad_pid",
        "foreign_host",
        "unrelated_json",
    ],
)
def test_the_file_content_never_decides_ownership(tmp_path, payload):
    write_document(tmp_path, payload)

    lock = acquire_merged_lock(merged_paths(tmp_path))
    try:
        assert lock.descriptor is not None
        assert lock.metadata["pid"] == os.getpid()
        assert lock.metadata["host"] == socket.gethostname()
    finally:
        assert lock.release() is True
    assert lock_file(tmp_path).read_bytes().startswith(b"{")


def test_a_foreign_host_metadata_does_not_block_a_new_owner(tmp_path):
    write_document(tmp_path, json.dumps(document(1, host="elsewhere.example")).encode("utf-8"))

    lock = acquire_merged_lock(merged_paths(tmp_path))
    try:
        assert lock.metadata["host"] == socket.gethostname()
    finally:
        lock.release()


# 10 --------------------------------------------------------------------------
def test_the_age_of_the_file_is_not_a_lock(tmp_path):
    """An old file is not a free lock: only the OS decides."""
    owner = spawn(tmp_path, "hold")
    try:
        owner_pid = int(expect(owner, "LOCKED")[1])
        ancient = datetime(2000, 1, 1, tzinfo=timezone.utc).timestamp()
        os.utime(lock_file(tmp_path), (ancient, ancient))
        with pytest.raises(MergeBusyError):
            acquire_merged_lock(merged_paths(tmp_path))
    finally:
        shut_down(owner)
    assert metadata(tmp_path)["pid"] == owner_pid


def test_an_open_failure_is_never_a_success(tmp_path, monkeypatch):
    merged = merged_paths(tmp_path)

    def exploding(path):  # noqa: ANN001
        raise OSError(13, "permission denied")

    monkeypatch.setattr(merge_module, "_open_lock_file", exploding)
    with pytest.raises(MergeLockError) as exc:
        acquire_merged_lock(merged)
    assert "cannot open" in str(exc.value)
    assert not lock_file(tmp_path).exists()

    monkeypatch.undo()
    lock = acquire_merged_lock(merged)
    lock.release()
    assert lock_file(tmp_path).is_file()


@pytest.mark.parametrize(
    "errno_value, expected", [(13, MergeBusyError), (5, MergeLockError)]
)
def test_lock_errors_are_classified_and_never_succeed(tmp_path, monkeypatch, errno_value, expected):
    merged = merged_paths(tmp_path)

    def exploding(descriptor):  # noqa: ANN001
        raise OSError(errno_value, "locking failed")

    monkeypatch.setattr(merge_module, "_take_os_lock", exploding)
    with pytest.raises(expected):
        acquire_merged_lock(merged)

    monkeypatch.undo()
    lock = acquire_merged_lock(merged)  # no fd and no mutex were leaked
    try:
        assert lock.descriptor is not None
    finally:
        lock.release()


def test_a_failed_metadata_write_never_keeps_the_lock(tmp_path, monkeypatch):
    merged = merged_paths(tmp_path)

    def exploding(self):  # noqa: ANN001
        raise MergeLockError("cannot record lock metadata: simulated")

    monkeypatch.setattr(MergedLock, "_record_metadata", exploding)
    with pytest.raises(MergeLockError):
        acquire_merged_lock(merged)

    monkeypatch.undo()
    lock = acquire_merged_lock(merged)  # the failed attempt released everything
    lock.release()
    assert lock_file(tmp_path).is_file()


# 8 ---------------------------------------------------------------------------
def test_release_twice_is_harmless_and_keeps_the_file(tmp_path):
    merged = merged_paths(tmp_path)
    lock = acquire_merged_lock(merged)

    assert lock.release() is True
    assert lock.release() is False
    assert lock.descriptor is None
    assert lock.released is True
    assert lock_file(tmp_path).is_file()

    again = acquire_merged_lock(merged)
    try:
        assert again is not lock
        assert again.descriptor is not None
    finally:
        again.release()
