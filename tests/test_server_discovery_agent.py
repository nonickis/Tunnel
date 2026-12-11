"""Discovery and mock-tested agent lifecycle on a local fake transport."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from cfpicker.servers.agent import (
    AgentLifecycle,
    AgentPackage,
    InstallProfile,
)
from cfpicker.servers.connection import SSHCredentials
from cfpicker.servers.discovery import Inspector
from cfpicker.servers.errors import AgentLifecycleError
from cfpicker.servers.ssh import (
    KnownHostsStore,
    MockSSHTransport,
    SSHConfig,
    SSHConnection,
    SSHOptions,
)


def fake_transport(package: AgentPackage | None = None, **extra):
    commands = {
        "cat /etc/os-release": "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
        "uname -r": "6.8.0-test\n",
        "uname -m": "x86_64\n",
        "hostname": "vps-a\n",
        "uptime -p": "up 3 days\n",
        "nproc": "4\n",
        "cat /proc/loadavg": "0.10 0.20 0.30 1/100 42\n",
        "free -b": "total used free shared buff/cache available\nMem: 4294967296 1073741824 2147483648 0 0 3000000000\n",
        "df -PB1 /": "Filesystem 1B-blocks Used Available Use% Mounted on\n/dev/vda1 10737418240 2147483648 8589934592 20% /\n",
        "hostname -I": "8.8.8.8 10.0.0.2\n",
        "cat /proc/net/dev": "Inter-| Receive | Transmit\n  face |bytes packets|bytes packets\n eth0: 1 2 3 4\n",
        "command -v systemctl": "/usr/bin/systemctl\n",
        "python3 --version": "Python 3.12.3\n",
        "docker --version": "Docker version 26.0.0\n",
        "getent hosts example.com": "93.184.216.34 example.com\n",
        "curl -fsS --max-time 4 -o /dev/null https://example.com": "",
        "ss -ltn": "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n",
        "systemctl is-active 3x-ui": "active\n",
        "systemctl is-enabled 3x-ui": "enabled\n",
        "systemctl is-active x-ui": "inactive\n",
        "systemctl is-enabled x-ui": "disabled\n",
        "systemctl is-active xray": "active\n",
        "systemctl is-enabled xray": "enabled\n",
        "systemctl is-active cloudflare-picker-agent": "inactive\n",
        "systemctl is-enabled cloudflare-picker-agent": "disabled\n",
        "command -v xray": "/usr/local/bin/xray\n",
        "command -v cloudflared": "",
        "test -e /etc/systemd/system/3x-ui.service": "",
        "test -e /usr/local/x-ui": "",
        "test -e /usr/local/x-ui/x-ui": "",
        "test -e /etc/x-ui/x-ui.db": "",
        "test -e /usr/local/x-ui/bin": "",
        "test -e /opt/cloudflare-picker-agent": "",
        "test -e /etc/cloudflare-picker-agent/config.json": "",
        "test -e /opt/cloudflare-picker-agent/agent.py": "",
    }
    if package is not None:
        commands[f"sha256sum /tmp/cfp-agent-{package.version}-"] = package.sha256
    commands["curl -fsS --max-time 15"] = '{"status":"ok","version":"1.0.0"}'
    commands["curl -sS --max-time 30"] = '{"server_id":"a" * 32}\n200\n'
    commands["test -f /opt/cloudflare-picker-agent/agent.py"] = ""
    commands.update(extra.pop("commands", {}))
    exit_codes = {
        "test -e /etc/systemd/system/3x-ui.service": 0,
        "test -e /usr/local/x-ui": 0,
        "test -e /usr/local/x-ui/x-ui": 0,
        "test -e /etc/x-ui/x-ui.db": 0,
        "test -e /usr/local/x-ui/bin": 0,
        "command -v systemctl": 0,
        "command -v xray": 0,
        "command -v cloudflared": 1,
        "test -e /opt/cloudflare-picker-agent": 1,
        "test -e /etc/cloudflare-picker-agent/config.json": 1,
        "test -e /opt/cloudflare-picker-agent/agent.py": 1,
        "test -e /etc/systemd/system/cloudflare-picker-agent.service": 1,
        "test -e /opt/amnezia": 1,
        "getent hosts example.com": 0,
        "curl -fsS --max-time 4": 0,
        "test -f /opt/cloudflare-picker-agent/agent.py": 1,
    }
    exit_codes.update(extra.pop("exit_codes", {}))
    return MockSSHTransport(
        commands=commands,
        exit_codes=exit_codes,
        default_exit=0,
        **extra,
    )


def connected(tmp_path, transport):
    ssh = SSHConnection(
        SSHConfig("203.0.113.10", username="deploy"),
        SSHCredentials(password="secret"),
        options=SSHOptions(known_hosts_path=tmp_path / "known.json"),
        known_hosts=KnownHostsStore(tmp_path / "known.json"),
        transport=transport,
    )
    ssh.connect(trust_new=True)
    return ssh


def test_inspect_detects_components_from_real_evidence(tmp_path):
    report = Inspector(connected(tmp_path, fake_transport())).inspect("server-a")
    assert report.system.os_name == "Ubuntu 24.04 LTS"
    assert report.system.cpu_count == 4
    assert report.system.memory_total == 4294967296
    assert report.system.disk_free == 8589934592
    assert report.system.public_ip == "8.8.8.8"
    assert report.network.systemd is True
    assert report.network.dns_ok is True
    assert report.network.outbound_https_ok is True
    assert 22 in report.network.open_local_ports
    assert report.component("3x-ui").installed is True
    assert report.component("xray").installed is True
    assert report.component("cloudflare-picker-agent").installed is False
    assert "3x-ui" in [item.name for item in report.services]


def test_inspect_does_not_call_unknown_paths_installed(tmp_path):
    transport = fake_transport()
    transport.exit_codes["test -e /usr/local/x-ui"] = 1
    transport.exit_codes["test -e /etc/systemd/system/3x-ui.service"] = 1
    transport.exit_codes["test -e /usr/local/x-ui/x-ui"] = 1
    transport.exit_codes["test -e /etc/x-ui/x-ui.db"] = 1
    transport.exit_codes["test -e /etc/systemd/system/x-ui.service"] = 1
    report = Inspector(connected(tmp_path, transport)).inspect("s")
    assert report.component("3x-ui").installed is False


def agent_package() -> AgentPackage:
    return AgentPackage.from_bytes(
        b"#!/usr/bin/env python3\nprint('agent')\n",
        version="1.0.0",
    )


def test_agent_install_and_repeat(tmp_path):
    package = agent_package()
    transport = fake_transport(package)
    lifecycle = AgentLifecycle(
        connected(tmp_path, transport),
        package=package,
        profile=InstallProfile(),
        server_id="a" * 16,
        state_path=tmp_path / "agent.json",
    )
    steps = []
    lifecycle.on_step = lambda step, status, detail: steps.append((step, status))
    state = lifecycle.install()
    assert state.status == "running"
    assert state.version == "1.0.0"
    assert "/remote" not in str(transport.commands_run)
    assert any("agent.py" in command for command in transport.commands_run)
    assert "create_service" in [step for step, _ in steps]
    assert lifecycle.install().last_operation == "install"


def test_agent_checksum_mismatch_refuses_install(tmp_path):
    package = AgentPackage(
        "1.0.0",
        "agent.py",
        b"payload",
        sha256=hashlib.sha256(b"other").hexdigest(),
    )
    lifecycle = AgentLifecycle(
        connected(tmp_path, fake_transport(package)),
        package=package,
        server_id="b" * 16,
        state_path=tmp_path / "agent.json",
    )
    with pytest.raises(AgentLifecycleError):
        lifecycle.install()
    assert not (tmp_path / "agent.json").exists()


def test_agent_prerequisite_failure_is_typed(tmp_path):
    transport = fake_transport()
    transport.exit_codes["command -v sha256sum"] = 1
    lifecycle = AgentLifecycle(
        connected(tmp_path, transport),
        package=agent_package(),
        server_id="c" * 16,
    )
    with pytest.raises(AgentLifecycleError, match="prerequisites"):
        lifecycle.install()


def test_agent_start_failure_is_reported(tmp_path):
    transport = fake_transport()
    transport.exit_codes["systemctl restart"] = 1
    lifecycle = AgentLifecycle(
        connected(tmp_path, transport),
        package=agent_package(),
        server_id="d" * 16,
    )
    with pytest.raises(AgentLifecycleError):
        lifecycle.install()


def test_agent_health_failure_is_reported(tmp_path):
    transport = fake_transport(agent_package())
    transport.exit_codes["curl -fsS --max-time 15"] = 1
    lifecycle = AgentLifecycle(
        connected(tmp_path, transport),
        package=agent_package(),
        server_id="e" * 16,
    )
    with pytest.raises(AgentLifecycleError, match="health"):
        lifecycle.install()


def test_agent_cancellation_stops_before_mutation(tmp_path):
    lifecycle = AgentLifecycle(
        connected(tmp_path, fake_transport()),
        package=agent_package(),
        server_id="f" * 16,
        cancel=lambda: True,
    )
    with pytest.raises(AgentLifecycleError, match="cancelled"):
        lifecycle.install()


def test_agent_uninstall_is_explicit(tmp_path):
    package = agent_package()
    transport = fake_transport(package)
    lifecycle = AgentLifecycle(
        connected(tmp_path, transport),
        package=package,
        server_id="1" * 16,
        state_path=tmp_path / "agent.json",
    )
    lifecycle.install()
    state = lifecycle.uninstall()
    assert state.status == "not_installed"
    assert any("rm -rf" in command for command in transport.commands_run)


def test_agent_backup_and_restore_are_explicit(tmp_path):
    package = agent_package()
    transport = fake_transport(package)
    lifecycle = AgentLifecycle(
        connected(tmp_path, transport),
        package=package,
        server_id="4" * 16,
        state_path=tmp_path / "agent.json",
    )
    lifecycle.install()
    remote = f"/tmp/cfp-agent-backup-{'4' * 8}.tgz"
    transport.files[remote] = b"archive-bytes"
    target = tmp_path / "agent-backup.tgz"
    result = lifecycle.backup(target)
    assert target.read_bytes() == b"archive-bytes"
    assert result["sha256"] == __import__("hashlib").sha256(b"archive-bytes").hexdigest()
    lifecycle.restore(target)
    assert lifecycle.state().last_operation == "restore"


def test_agent_upgrade_and_rollback(tmp_path):
    first = agent_package()
    transport = fake_transport(first)
    state_path = tmp_path / "agent.json"
    lifecycle = AgentLifecycle(
        connected(tmp_path, transport),
        package=first,
        server_id="2" * 16,
        state_path=state_path,
    )
    assert lifecycle.install().version == "1.0.0"
    second = AgentPackage.from_bytes(b"new-agent-payload", version="1.1.0")
    transport.commands["sha256sum /tmp/cfp-agent-1.1.0-"] = second.sha256
    lifecycle.package = second
    upgraded = lifecycle.upgrade()
    assert upgraded.version == "1.1.0"
    assert any("cp -a" in command for command in transport.commands_run)
    rolled = lifecycle.rollback()
    assert rolled.status == "running"
    assert rolled.last_operation == "rollback"


def test_agent_transfer_failure_does_not_register(tmp_path):
    class FailingUpload(MockSSHTransport):
        def upload(self, local, remote, timeout):
            raise OSError("network down")

    transport = fake_transport()
    failing = FailingUpload(
        commands=transport.commands,
        exit_codes=transport.exit_codes,
        default_exit=0,
    )
    lifecycle = AgentLifecycle(
        connected(tmp_path, failing),
        package=agent_package(),
        server_id="3" * 16,
        state_path=tmp_path / "agent.json",
    )
    with pytest.raises(AgentLifecycleError, match="transfer failed"):
        lifecycle.install()
    assert not (tmp_path / "agent.json").exists()
