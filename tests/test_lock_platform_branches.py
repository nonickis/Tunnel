"""Both OS-lock branches, plus real exclusivity on the host running the tests.

``merge.py`` picks ``msvcrt.locking`` on Windows and ``flock`` on POSIX.  The
branch for the host we run on is exercised for real below.  The other branch is
exercised through an injected module so its calls, flags and error propagation
are still covered on a single machine - that is a branch test, not proof that
the other operating system behaves the same way.

Real ``fcntl.flock`` behaviour (Linux/macOS/Android) is only tested where such a
filesystem exists; on Windows those tests are skipped, and the report says so.
"""

from __future__ import annotations

import errno
import os
import sys
import types

import pytest

from cfpicker.sources import merge as merge_module
from cfpicker.sources.merge import MergeBusyError, _acquire_os_lock, _drop_os_lock, _take_os_lock

EACCES = 13


def fake_module(name: str, **attributes: object) -> types.ModuleType:
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    return module


def descriptor_for(tmp_path, payload: bytes = b"x"):
    path = tmp_path / "lock.bin"
    path.write_bytes(payload)
    return os.open(path, os.O_RDWR | getattr(os, "O_BINARY", 0))


# --------------------------------------------------------------- real, this host
def test_the_host_branch_is_exclusive_and_unlocks(tmp_path):
    """Two handles on one file: the second lock is refused until released."""
    first = descriptor_for(tmp_path)
    second = os.open(tmp_path / "lock.bin", os.O_RDWR | getattr(os, "O_BINARY", 0))
    try:
        _take_os_lock(first)
        with pytest.raises(OSError):
            _take_os_lock(second)
        _drop_os_lock(first)
        _take_os_lock(second)  # the refusal released nothing that it kept
        _drop_os_lock(second)
    finally:
        os.close(first)
        os.close(second)


def test_releasing_twice_is_harmless(tmp_path):
    descriptor = descriptor_for(tmp_path)
    try:
        _take_os_lock(descriptor)
        _drop_os_lock(descriptor)
        _drop_os_lock(descriptor)
    finally:
        os.close(descriptor)


# ------------------------------------------------------- Windows branch (fake nt)
def test_the_windows_branch_locks_seeked_bytes(tmp_path, monkeypatch):
    descriptor = descriptor_for(tmp_path)
    calls: list[tuple[int, int, int]] = []

    def locking(handle, mode, length):  # noqa: ANN001 - mirrors msvcrt
        calls.append((handle, mode, length))

    msvcrt = fake_module(
        "msvcrt", LK_NBLCK=2, LK_UNLCK=0, LK_LOCK=1, locking=locking
    )
    monkeypatch.setitem(sys.modules, "msvcrt", msvcrt)
    try:
        _take_os_lock(descriptor, platform="nt")
        _drop_os_lock(descriptor, platform="nt")
    finally:
        os.close(descriptor)

    assert calls == [(descriptor, 2, 1), (descriptor, 0, 1)]


def test_the_windows_branch_creates_a_byte_before_a_range_lock(tmp_path, monkeypatch):
    """Windows cannot range-lock a byte that does not exist yet."""
    path = tmp_path / "empty.bin"
    path.write_bytes(b"")
    descriptor = os.open(path, os.O_RDWR | getattr(os, "O_BINARY", 0))
    attempts: list[int] = []

    def locking(handle, mode, length):  # noqa: ANN001 - mirrors msvcrt
        attempts.append(mode)
        if len(attempts) == 1:
            raise OSError(EACCES, "cannot lock a missing byte")

    msvcrt = fake_module(
        "msvcrt", LK_NBLCK=2, LK_UNLCK=0, LK_LOCK=1, locking=locking
    )
    monkeypatch.setitem(sys.modules, "msvcrt", msvcrt)
    try:
        _take_os_lock(descriptor, platform="nt")
        assert path.stat().st_size == 1
    finally:
        os.close(descriptor)

    assert attempts == [2, 2]


def test_a_windows_contention_error_is_never_treated_as_success(tmp_path, monkeypatch):
    descriptor = descriptor_for(tmp_path)

    def locking(handle, mode, length):  # noqa: ANN001 - mirrors msvcrt
        raise OSError(EACCES, "held by another process")

    msvcrt = fake_module(
        "msvcrt", LK_NBLCK=2, LK_UNLCK=0, LK_LOCK=1, locking=locking
    )
    monkeypatch.setitem(sys.modules, "msvcrt", msvcrt)
    monkeypatch.setattr(
        merge_module, "_take_os_lock", lambda fd: _take_os_lock(fd, platform="nt")
    )
    try:
        with pytest.raises(MergeBusyError) as exc:
            _acquire_os_lock(descriptor)
        assert "merge is busy" in str(exc.value)
    finally:
        os.close(descriptor)


# --------------------------------------------------------- POSIX branch (fake)
def test_the_posix_branch_uses_flock_exclusive_nonblocking(tmp_path, monkeypatch):
    descriptor = descriptor_for(tmp_path)
    calls: list[tuple[int, int]] = []

    def flock(handle, flags):  # noqa: ANN001 - mirrors fcntl
        calls.append((handle, flags))

    fcntl = fake_module(
        "fcntl", LOCK_EX=2, LOCK_NB=4, LOCK_SH=1, LOCK_UN=8, flock=flock
    )
    monkeypatch.setitem(sys.modules, "fcntl", fcntl)
    try:
        _take_os_lock(descriptor, platform="posix")
        _drop_os_lock(descriptor, platform="posix")
    finally:
        os.close(descriptor)

    assert calls == [(descriptor, 6), (descriptor, 8)]


def test_posix_contention_becomes_merge_is_busy(tmp_path, monkeypatch):
    descriptor = descriptor_for(tmp_path)

    def flock(handle, flags):  # noqa: ANN001 - mirrors fcntl
        raise OSError(errno.EWOULDBLOCK, "already locked")

    fcntl = fake_module(
        "fcntl", LOCK_EX=2, LOCK_NB=4, LOCK_SH=1, LOCK_UN=8, flock=flock
    )
    monkeypatch.setitem(sys.modules, "fcntl", fcntl)
    monkeypatch.setattr(
        merge_module, "_take_os_lock", lambda fd: _take_os_lock(fd, platform="posix")
    )
    try:
        with pytest.raises(MergeBusyError):
            _acquire_os_lock(descriptor)
    finally:
        os.close(descriptor)


def test_a_posix_io_error_is_a_lock_error_not_contention(tmp_path, monkeypatch):
    descriptor = descriptor_for(tmp_path)

    def flock(handle, flags):  # noqa: ANN001 - mirrors fcntl
        raise OSError(errno.EIO, "no locking support")

    fcntl = fake_module(
        "fcntl", LOCK_EX=2, LOCK_NB=4, LOCK_SH=1, LOCK_UN=8, flock=flock
    )
    monkeypatch.setitem(sys.modules, "fcntl", fcntl)
    monkeypatch.setattr(
        merge_module, "_take_os_lock", lambda fd: _take_os_lock(fd, platform="posix")
    )
    try:
        with pytest.raises(merge_module.MergeLockError):
            _acquire_os_lock(descriptor)
    finally:
        os.close(descriptor)


def test_the_branches_are_selected_by_the_host():
    """Production never passes ``platform``: the host decides."""
    assert merge_module._take_os_lock.__kwdefaults__ == {"platform": None}
    assert merge_module._drop_os_lock.__kwdefaults__ == {"platform": None}


# ------------------------------------------------ unexecuted on this Windows host
@pytest.mark.skipif(
    os.name == "nt",
    reason="real flock requires a POSIX filesystem; this Windows host has none",
)
def test_real_flock_locks_the_merge_directory(tmp_path):
    from cfpicker.sources.merge import acquire_merged_lock, merged_paths

    owner = acquire_merged_lock(merged_paths(tmp_path))
    try:
        with pytest.raises(merge_module.MergeBusyError):
            acquire_merged_lock(merged_paths(tmp_path))
    finally:
        owner.release()
    again = acquire_merged_lock(merged_paths(tmp_path))
    again.release()
