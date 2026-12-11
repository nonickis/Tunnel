"""REAL installer lifecycle on Linux, unprivileged and sandboxed.

REAL: SSH, shell, tar extraction, virtualenv, the agent process and curl checks.
STUBBED: systemctl/useradd/groupadd/chown (recorded) — see installer_sandbox.py.
"""

from __future__ import annotations

import hashlib
import io
import os
import stat
import tarfile
from pathlib import Path

import pytest

paramiko = pytest.importorskip("paramiko")

from cfpicker.servers.agent_package import build_agent_archive
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.errors import AgentLifecycleError
from cfpicker.servers.ssh import (
    KnownHostsStore,
    ParamikoSSHTransport,
    SSHConfig,
    SSHConnection,
    SSHOptions,
)

from .installer_sandbox import REQUIRES_LINUX, InstallerSandbox, isolated_ssh
from .ssh_server import generate_host_key

pytestmark = REQUIRES_LINUX

TOKEN = "integration-installer-token"


@pytest.fixture(scope="module")
def host_key():
    return generate_host_key()


@pytest.fixture
def sandbox(tmp_path):
    item = InstallerSandbox(tmp_path / "sandbox").prepare()
    try:
        yield item
    finally:
        item.close()


@pytest.fixture
def ssh(sandbox, tmp_path, host_key):
    server = isolated_ssh(host_key, tmp_path / "fs", sandbox)
    try:
        yield server
    finally:
        server.stop()


def connection(server, tmp_path) -> SSHConnection:
    known = tmp_path / "known.json"
    item = SSHConnection(
        SSHConfig(
            host="127.0.0.1", port=server.port, username="root", auth_method="password"
        ),
        SSHCredentials(password="secret-password"),
        options=SSHOptions(known_hosts_path=known, connect_timeout=3.0, command_timeout=45.0),
        known_hosts=KnownHostsStore(known),
        transport=ParamikoSSHTransport(),
    )
    item.connect(trust_new=True)
    return item


def test_clean_install_is_real_and_leaves_a_consistent_service(sandbox, ssh, tmp_path):
    archive = build_agent_archive()
    conn = connection(ssh, tmp_path)
    try:
        installer = sandbox.installer(
            conn, server_id="c" * 32, token=TOKEN, archive=archive
        )
        state = installer.install()

        assert state["status"] == "running"
        assert state["health"]["status"] == "ok"
        assert (sandbox.install_dir / "app" / "agent" / "main.py").is_file()
        assert (sandbox.install_dir / "venv" / "bin" / "python").is_file()
        assert (sandbox.data_dir / "backups").is_dir()

        config_bytes = sandbox.config_path.read_bytes()
        assert TOKEN.encode() not in config_bytes
        assert b"pbkdf2_sha256" in config_bytes
        assert stat.S_IMODE(sandbox.config_path.stat().st_mode) == 0o640
        assert stat.S_IMODE(sandbox.config_dir.stat().st_mode) == 0o750

        unit = (sandbox.unit_dir / "cloudflare-picker-agent.service").read_text()
        assert "User=cfp-agent" in unit
        assert "ProtectSystem=strict" in unit
        assert f"ExecStart={sandbox.install_dir}/venv/bin/python" in unit
        assert f"--config {sandbox.config_path}" in unit

        calls = sandbox.systemctl_calls()
        assert any("daemon-reload" in call for call in calls)
        assert any("enable --now" in call for call in calls)
    finally:
        conn.disconnect()


def test_repeat_install_is_idempotent_and_keeps_the_user_config(sandbox, ssh, tmp_path):
    archive = build_agent_archive()
    conn = connection(ssh, tmp_path)
    try:
        installer = sandbox.installer(
            conn, server_id="c" * 32, token=TOKEN, archive=archive
        )
        installer.install()
        before = sandbox.config_path.read_bytes()
        before_stat = sandbox.config_path.stat()

        installer.install()  # second run, no force
        assert sandbox.config_path.read_bytes() == before
        assert sandbox.config_path.stat().st_mtime == before_stat.st_mtime

        # A hash of the uploaded package is verified on the server every time.
        verify_steps = [step for step in installer.steps if step["step"] == "verify_package"]
        assert len(verify_steps) == 2
        assert verify_steps[-1]["status"] == "ok"
        assert verify_steps[-1]["detail"]["sha256"] == hashlib.sha256(archive).hexdigest()
    finally:
        conn.disconnect()


def test_upgrade_backup_and_rollback_stay_healthy(sandbox, ssh, tmp_path):
    archive = build_agent_archive()
    conn = connection(ssh, tmp_path)
    try:
        installer = sandbox.installer(
            conn, server_id="c" * 32, token=TOKEN, archive=archive
        )
        installer.install()
        upgraded = installer.upgrade()
        assert upgraded["last_operation"] == "upgrade"
        backup_dir = Path(str(sandbox.install_dir) + ".previous")
        assert backup_dir.is_dir()
        assert (backup_dir / "app" / "agent" / "main.py").is_file()

        rolled = installer.rollback()
        assert rolled["last_operation"] == "rollback"
        assert not backup_dir.exists()
        assert (sandbox.install_dir / "app" / "agent" / "main.py").is_file()
        assert sandbox.config_path.is_file()
    finally:
        conn.disconnect()


def test_prerequisites_failure_never_starts_the_service(sandbox, ssh, tmp_path, monkeypatch):
    archive = build_agent_archive()
    conn = connection(ssh, tmp_path)
    try:
        installer = sandbox.installer(
            conn, server_id="c" * 32, token=TOKEN, archive=archive
        )
        # Remove systemctl from the sandbox PATH for this run only.
        (sandbox.bin / "systemctl").rename(sandbox.bin / "systemctl.bak")
        try:
            with pytest.raises(AgentLifecycleError, match="prerequisites"):
                installer.install()
        finally:
            (sandbox.bin / "systemctl.bak").rename(sandbox.bin / "systemctl")
        assert not any("enable" in call for call in sandbox.systemctl_calls())
        assert not (sandbox.install_dir / "app" / "agent" / "main.py").exists()
    finally:
        conn.disconnect()


def test_uninstall_keeps_data_unless_explicitly_removed(sandbox, ssh, tmp_path):
    archive = build_agent_archive()
    conn = connection(ssh, tmp_path)
    try:
        installer = sandbox.installer(
            conn, server_id="c" * 32, token=TOKEN, archive=archive
        )
        installer.install()
        (sandbox.data_dir / "state.json").write_text("{}\n")

        removed = installer.uninstall()
        assert removed == {"status": "not_installed", "data_removed": False}
        assert not sandbox.install_dir.exists()
        assert (sandbox.data_dir / "state.json").is_file()
        assert sandbox.config_path.is_file()

        installer.install()
        removed = installer.uninstall(remove_data=True)
        assert removed["data_removed"] is True
        assert not sandbox.data_dir.exists()
    finally:
        conn.disconnect()


def test_installed_archive_has_no_caches_or_foreign_paths(sandbox, ssh, tmp_path):
    archive = build_agent_archive()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as handle:
        names = handle.getnames()
    assert all(not name.startswith("/") for name in names)
    assert not any("__pycache__" in name or ".." in name for name in names)
    assert "agent/main.py" in names
