"""REAL systemd unit lifecycle — only on a disposable root VM.

Skipped everywhere else (including containers without PID 1 systemd).  These
tests are deliberately gated behind ``CFP_TEST_VM=1`` because they write a unit
into ``/etc/systemd/system`` and start a process.  They are *not* run by the
default suite and are not claimed as executed on a developer workstation.

Run on a throwaway VM:

    sudo CFP_TEST_VM=1 python -m pytest tests/integration/test_systemd_vm.py -q
"""

from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

REASON = "requires root on a disposable VM with systemd as PID 1 (CFP_TEST_VM=1)"
pytestmark = pytest.mark.skipif(
    not (
        os.name == "posix"
        and hasattr(os, "geteuid")
        and os.geteuid() == 0
        and Path("/run/systemd/system").is_dir()
        and shutil.which("systemctl") is not None
        and os.environ.get("CFP_TEST_VM") == "1"
    ),
    reason=REASON,
)


def _systemctl(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["systemctl", *args], capture_output=True, text=True, check=False
    )


@pytest.fixture()
def unit():
    name = f"cfp-e2e-{uuid.uuid4().hex[:8]}"
    path = Path("/etc/systemd/system") / f"{name}.service"
    path.write_text(
        "[Unit]\nDescription=CFP onboarding test unit\n\n"
        "[Service]\nType=simple\nExecStart=/bin/sleep 300\n"
        "Restart=on-failure\nRestartSec=1\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    _systemctl("daemon-reload")
    try:
        yield name, path
    finally:
        _systemctl("disable", "--now", name)
        path.unlink(missing_ok=True)
        _systemctl("daemon-reload")


def test_real_systemd_unit_lifecycle(unit):
    name, _path = unit
    started = _systemctl("start", name)
    assert started.returncode == 0, started.stderr
    active = _systemctl("is-active", name).stdout.strip()
    assert active == "active"

    assert _systemctl("enable", name).returncode == 0
    enabled = _systemctl("is-enabled", name).stdout.strip()
    assert enabled in {"enabled", "static"}

    assert _systemctl("restart", name).returncode == 0
    assert _systemctl("is-active", name).stdout.strip() == "active"

    # A failed ExecStart must surface as a failed unit, never as success.
    broken = name.replace("cfp-e2e-", "cfp-e2e-broken-")
    broken_path = Path("/etc/systemd/system") / f"{broken}.service"
    broken_path.write_text(
        "[Unit]\nDescription=CFP broken unit\n\n"
        "[Service]\nType=simple\nExecStart=/bin/false\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    try:
        _systemctl("daemon-reload")
        # Type=simple: `start` succeeds as soon as the process is spawned, so
        # the failure has to be read from the unit state, not from start's
        # exit status (verified on a real systemd 252).
        _systemctl("start", broken)
        state = _systemctl("is-active", broken).stdout.strip()
        assert state in {"failed", "inactive", "activating"}
        assert _systemctl("is-failed", broken).returncode == 0
        assert _systemctl("is-active", name).stdout.strip() == "active"
    finally:
        _systemctl("disable", "--now", broken)
        broken_path.unlink(missing_ok=True)
        _systemctl("daemon-reload")

    assert _systemctl("stop", name).returncode == 0
    assert _systemctl("is-active", name).stdout.strip() == "inactive"
