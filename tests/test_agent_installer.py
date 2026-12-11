from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from cfpicker.servers.agent_package import build_agent_archive
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.errors import AgentLifecycleError
from cfpicker.servers.installer import AgentInstaller
from cfpicker.servers.ssh import (
    KnownHostsStore,
    MockSSHTransport,
    SSHConfig,
    SSHConnection,
    SSHOptions,
)


def archive() -> bytes:
    return build_agent_archive()


def connection(transport: MockSSHTransport, tmp_path: Path) -> SSHConnection:
    conn = SSHConnection(
        SSHConfig(host="test.example", username="root", auth_method="password"),
        credentials=SSHCredentials(password="secret"),
        options=SSHOptions(known_hosts_path=tmp_path / "known.json"),
        known_hosts=KnownHostsStore(tmp_path / "known.json"),
        transport=transport,
    )
    conn.connect(trust_new=True)
    return conn


def transport_for(package: bytes) -> MockSSHTransport:
    digest = hashlib.sha256(package).hexdigest()
    return MockSSHTransport(
        commands={
            "cat /etc/os-release": (
                'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\n'
                'VERSION_CODENAME=noble\nPRETTY_NAME="Ubuntu 24.04 LTS"\n'
            ),
            "systemctl is-active cloudflare-picker-agent": "active\n",
            "systemctl --version": "systemd 255\n",
            "python3 --version": "Python 3.12.3\n",
            "uname -m": "x86_64\n",
            "df -Pk /": "900000\n",
            "sha256sum": f"{digest}  /tmp/archive\n",
            "curl -fsS --max-time 15 http://127.0.0.1:8765/health": '{"status":"ok","agent_version":"1.1.0"}\n',
            "curl -sS --max-time 30": '{"server_id":"' + "a" * 32 + '"}\n200\n',
        },
        exit_codes={"test -e /etc/cloudflare-picker-agent/config.json": 1},
    )


def test_archive_is_dependency_free_and_has_no_cache(tmp_path):
    data = archive()
    assert data
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as handle:
        names = handle.getnames()
    assert "agent/main.py" in names
    assert "agent/app.py" in names
    assert "AGENT_VERSION" in names
    assert not any("__pycache__" in name for name in names)


def test_installer_uploads_hash_config_and_starts_service(tmp_path):
    data = archive()
    transport = transport_for(data)
    installer = AgentInstaller(
        connection(transport, tmp_path),
        server_id="a" * 32,
        token="server-token",
        archive=data,
    )
    state = installer.install()
    assert state["status"] == "running"
    assert any("systemctl enable" in command for command in transport.commands_run)
    config_upload = transport.uploads.get("/etc/cloudflare-picker-agent/config.json", b"")
    assert config_upload
    assert b"server-token" not in config_upload
    assert b"pbkdf2_sha256" in config_upload
    assert any("tar -xzf" in command for command in transport.commands_run)
    assert any("python3 -m venv" in command for command in transport.commands_run)


def test_installer_missing_prerequisites_aborts_before_service(tmp_path):
    data = archive()
    transport = transport_for(data)
    transport.exit_codes["command -v systemctl"] = 1
    installer = AgentInstaller(
        connection(transport, tmp_path),
        server_id="a" * 32,
        token="server-token",
        archive=data,
    )
    with pytest.raises(AgentLifecycleError, match="prerequisites"):
        installer.install()
    assert not any("systemctl enable" in command for command in transport.commands_run)


def test_sandboxed_paths_are_honoured_without_touching_etc(tmp_path):
    """Same code path the real Linux sandbox uses (config/unit dir overrides)."""
    data = archive()
    transport = transport_for(data)
    transport.commands[
        "curl -fsS --max-time 15 http://127.0.0.1:9876/health"
    ] = '{"status":"ok","agent_version":"1.1.0"}\n'
    # POSIX paths: this mirrors the Linux sandbox layout exactly.
    config_dir = "/sandbox/etc/agent"
    unit_dir = "/sandbox/systemd"
    transport.exit_codes[f"test -e {config_dir}/config.json"] = 1
    installer = AgentInstaller(
        connection(transport, tmp_path),
        server_id="a" * 32,
        token="server-token",
        archive=data,
        install_dir="/sandbox/opt/agent",
        data_dir="/sandbox/var/agent",
        config_path=f"{config_dir}/config.json",
        config_dir=config_dir,
        unit_dir=unit_dir,
        port=9876,
    )
    installer.install()
    assert f"{config_dir}/config.json" in transport.uploads
    unit = transport.uploads.get(f"{unit_dir}/cloudflare-picker-agent.service", b"")
    assert unit
    assert f"--config {config_dir}/config.json".encode() in unit
    assert not any("/etc/systemd/system" in command for command in transport.commands_run)
    assert any("9876" in command for command in transport.commands_run)
    config = json.loads(transport.uploads[f"{config_dir}/config.json"])
    assert config["port"] == 9876
    assert config["xui_token_file"].startswith(config_dir)


def test_upgrade_rollback_and_uninstall_are_explicit(tmp_path):
    data = archive()
    transport = transport_for(data)
    installer = AgentInstaller(
        connection(transport, tmp_path),
        server_id="a" * 32,
        token="server-token",
        archive=data,
    )
    installer.install()
    upgraded = installer.upgrade()
    assert upgraded["last_operation"] == "upgrade"
    assert any("cp -a /opt/cloudflare-picker-agent /opt/cloudflare-picker-agent.previous" in command for command in transport.commands_run)
    rolled = installer.rollback()
    assert rolled["last_operation"] == "rollback"
    removed = installer.uninstall()
    assert removed["status"] == "not_installed"
    assert not removed["data_removed"]
    assert any("systemctl disable --now" in command for command in transport.commands_run)
