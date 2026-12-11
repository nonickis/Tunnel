"""Installer compatibility: apt, systemd verification, archive safety, resume.

Linux is not available here: the transport is a recorded fake.  The real tar,
venv, agent process and curl path is covered by ``tests/integration`` on Linux
CI; these tests pin the orchestration and every refusal/error branch.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from cfpicker.servers.agent_package import build_agent_archive, validate_agent_archive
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

SERVER = "b" * 32
CONFIG = "/etc/cloudflare-picker-agent/config.json"
HEALTH = "curl -fsS --max-time 15 http://127.0.0.1:8765/health"
PACKAGES = ("python3", "python3-venv", "tar", "curl", "ca-certificates")


def base_commands() -> dict[str, str]:
    return {
        "cat /etc/os-release": (
            'ID=debian\nID_LIKE="debian"\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n'
            'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
        ),
        "uname -m": "x86_64\n",
        "df -Pk /": "901120\n",
        "systemctl --version": "systemd 252\n",
        "python3 --version": "Python 3.11.2\n",
        "id -u": "0\n",
        "systemctl is-active cloudflare-picker-agent": "active\n",
        HEALTH: '{"status":"ok","agent_version":"1.1.0"}\n',
        "curl -sS --max-time 30": '{"server_id":"' + SERVER + '"}\n200\n',
    }


def transport(*, archive: bytes | None = None, **kwargs) -> MockSSHTransport:
    package = archive or build_agent_archive()
    commands = base_commands()
    for name in PACKAGES:
        commands[f"dpkg-query -W -f='${{Status}}' {name}"] = "install ok installed\n"
    commands["tar -tzf"] = (
        "agent/main.py\nagent/app.py\nagent/__init__.py\nAGENT_VERSION\n"
    )
    commands["sha256sum"] = f"{hashlib.sha256(package).hexdigest()}  /tmp/package\n"
    commands.update(kwargs.pop("commands", {}))
    return MockSSHTransport(
        commands=commands,
        exit_codes={
            "test -e /etc/cloudflare-picker-agent/config.json": 1,
            **kwargs.pop("exit_codes", {}),
        },
        **kwargs,
    )


def connection(ssh: MockSSHTransport, tmp_path: Path) -> SSHConnection:
    item = SSHConnection(
        SSHConfig(host="test.example", username="root", auth_method="password"),
        SSHCredentials(password="secret"),
        options=SSHOptions(known_hosts_path=tmp_path / "known.json"),
        known_hosts=KnownHostsStore(tmp_path / "known.json"),
        transport=ssh,
    )
    item.connect(trust_new=True)
    return item


def installer(ssh: MockSSHTransport, tmp_path: Path, *, version: str = "1.1.0", archive: bytes | None = None) -> AgentInstaller:
    return AgentInstaller(
        connection(ssh, tmp_path),
        server_id=SERVER,
        token="token-value",
        archive=archive or build_agent_archive(),
        version=version,
    )


def archive_with(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as handle:
        for name, payload in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            handle.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def test_apt_installs_only_the_missing_package(tmp_path):
    class AptTransport(MockSSHTransport):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.installs: list[str] = []

        def execute(self, command, timeout, max_bytes):
            if command.startswith("apt-get install"):
                self.installs.append(command)
                self.commands["dpkg-query -W -f='${Status}' python3-venv"] = (
                    "install ok installed\n"
                )
            return super().execute(command, timeout, max_bytes)

    ssh = AptTransport(
        commands={
            **base_commands(),
            "dpkg-query -W -f='${Status}' python3": "install ok installed\n",
            "dpkg-query -W -f='${Status}' python3-venv": "",
            "dpkg-query -W -f='${Status}' tar": "install ok installed\n",
            "dpkg-query -W -f='${Status}' curl": "install ok installed\n",
            "dpkg-query -W -f='${Status}' ca-certificates": "install ok installed\n",
            "sha256sum": hashlib.sha256(build_agent_archive()).hexdigest(),
            "tar -tzf": "agent/main.py\nAGENT_VERSION\n",
            HEALTH: '{"status":"ok"}\n',
            "curl -sS --max-time 30": "{}\n200\n",
        },
        exit_codes={
            "test -e /etc/cloudflare-picker-agent/config.json": 1,
            "dpkg-query -W -f='${Status}' python3-venv": 1,
        },
    )
    state = installer(ssh, tmp_path).install()
    assert state["status"] == "running"
    assert len(ssh.installs) == 1
    assert "python3-venv" in ssh.installs[0]
    assert "python3 " not in ssh.installs[0].replace("--no-install-recommends", "")
    assert not any("upgrade" in command for command in ssh.commands_run)


def test_apt_update_runs_only_when_install_fails(tmp_path):
    class RetryTransport(MockSSHTransport):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.attempts = 0
            self.updates = 0

        def execute(self, command, timeout, max_bytes):
            if command == "apt-get update":
                self.updates += 1
            if command.startswith("apt-get install"):
                self.attempts += 1
                if self.attempts == 1:
                    self.exit_codes["apt-get install"] = 100
                else:
                    self.exit_codes["apt-get install"] = 0
                    self.commands["dpkg-query -W -f='${Status}' tar"] = (
                        "install ok installed\n"
                    )
            return super().execute(command, timeout, max_bytes)

    ssh = RetryTransport(
        commands={
            **base_commands(),
            "dpkg-query -W -f='${Status}' python3": "install ok installed\n",
            "dpkg-query -W -f='${Status}' python3-venv": "install ok installed\n",
            "dpkg-query -W -f='${Status}' tar": "",
            "dpkg-query -W -f='${Status}' curl": "install ok installed\n",
            "dpkg-query -W -f='${Status}' ca-certificates": "install ok installed\n",
            "sha256sum": hashlib.sha256(build_agent_archive()).hexdigest(),
            "tar -tzf": "agent/main.py\nAGENT_VERSION\n",
            HEALTH: '{"status":"ok"}\n',
            "curl -sS --max-time 30": "{}\n200\n",
        },
        exit_codes={
            "test -e /etc/cloudflare-picker-agent/config.json": 1,
            "dpkg-query -W -f='${Status}' tar": 1,
        },
    )
    state = installer(ssh, tmp_path).install()
    assert state["status"] == "running"
    assert ssh.attempts == 2
    assert ssh.updates == 1


def test_apt_failure_is_reported_without_starting_the_service(tmp_path):
    ssh = transport(
        commands={
            "apt-get update": "E: boom\n",
            "dpkg-query -W -f='${Status}' python3-venv": "",
        }
    )
    ssh.exit_codes.update(
        {"apt-get install": 100, "apt-get update": 100, "dpkg-query -W -f='${Status}' python3-venv": 1}
    )
    item = installer(ssh, tmp_path)
    with pytest.raises(AgentLifecycleError, match="apt-get update failed"):
        item.install()
    assert not any("systemctl enable" in command for command in ssh.commands_run)
    failed = [step for step in item.steps if step["step"] == "dependencies"][-1]
    assert failed["status"] == "running"
    assert not any(step["step"] == "service" for step in item.steps)


def test_missing_binary_with_apt_present_fails_before_install(tmp_path):
    ssh = transport(exit_codes={"command -v tar": 1})
    with pytest.raises(AgentLifecycleError, match="prerequisites missing: .*tar"):
        installer(ssh, tmp_path).install()
    assert not any("tar -xzf" in command for command in ssh.commands_run)


def test_missing_apt_is_a_clear_refusal_not_a_fake_success(tmp_path):
    """Ubuntu/Debian always ship apt; without it the target must be refused."""
    ssh = transport(exit_codes={"command -v apt-get": 1})
    item = installer(ssh, tmp_path)
    with pytest.raises(AgentLifecycleError, match="apt"):
        item.install()
    assert item.steps[-1]["step"] == "prerequisites"
    assert not any("tar -xzf" in command for command in ssh.commands_run)
    assert not any("systemctl enable" in command for command in ssh.commands_run)


def test_dead_systemd_blocks_the_install(tmp_path):
    ssh = transport(exit_codes={"systemctl list-units": 1})
    with pytest.raises(AgentLifecycleError, match="systemd"):
        installer(ssh, tmp_path).install()
    assert not any("systemctl enable" in command for command in ssh.commands_run)


def test_health_failure_returns_diagnostics_and_no_success(tmp_path):
    ssh = transport(
        commands={
            HEALTH: '{"status":"error"}\n',
            "systemctl is-active cloudflare-picker-agent": "failed\n",
        },
        exit_codes={"systemctl is-active cloudflare-picker-agent": 3},
    )
    with pytest.raises(AgentLifecycleError, match="health check failed"):
        installer(ssh, tmp_path).install()
    assert any("systemctl status" in command for command in ssh.commands_run)
    assert any("journalctl" in command for command in ssh.commands_run)


def test_inactive_service_but_healthy_api_is_reported_truthfully(tmp_path):
    ssh = transport(
        commands={"systemctl is-active cloudflare-picker-agent": "inactive\n"},
        exit_codes={"systemctl is-active cloudflare-picker-agent": 3},
    )
    state = installer(ssh, tmp_path).install()
    assert state["status"] == "running"
    assert state["service_state"] == "inactive"


def test_unit_lifecycle_fields_are_correct(tmp_path):
    ssh = transport()
    installer(ssh, tmp_path).install()
    unit = ssh.uploads["/etc/systemd/system/cloudflare-picker-agent.service"].decode()
    assert "User=cfp-agent" in unit
    assert "WorkingDirectory=/opt/cloudflare-picker-agent/app" in unit
    assert "ExecStart=/opt/cloudflare-picker-agent/venv/bin/python -m agent.main" in unit
    assert "Restart=on-failure" in unit
    # A permanent config error (exit 2) must not turn into a restart loop.
    assert "RestartPreventExitStatus=2" in unit
    assert "ProtectSystem=strict" in unit
    assert "ReadWritePaths=/var/lib/cloudflare-picker-agent" in unit
    calls = [command for command in ssh.commands_run if command.startswith("systemctl")]
    assert any(call == "systemctl daemon-reload" for call in calls)
    assert any("enable --now" in call for call in calls)
    assert any("restart" in call for call in calls)


@pytest.mark.parametrize(
    "files,needle",
    [
        ({"agent/main.py": b"x", "../../etc/passwd": b"x"}, "unsafe path"),
        ({"/etc/passwd": b"x", "agent/main.py": b"x"}, "unsafe path"),
        ({"agent/main.py": b"x", "other/file.py": b"x"}, "foreign path"),
        ({"agent/app.py": b"x"}, "agent/main.py"),
        ({}, "empty"),
    ],
)
def test_unsafe_archives_are_rejected_before_upload(files, needle):
    with pytest.raises((ValueError, AgentLifecycleError)):
        validate_agent_archive(archive_with(files))


def test_archive_with_symlink_is_rejected():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as handle:
        main = tarfile.TarInfo("agent/main.py")
        main.size = 1
        handle.addfile(main, io.BytesIO(b"x"))
        link = tarfile.TarInfo("agent/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        handle.addfile(link)
    with pytest.raises(ValueError, match="link"):
        validate_agent_archive(buffer.getvalue())


def test_remote_path_traversal_listing_is_rejected_before_extract(tmp_path):
    ssh = transport(commands={"tar -tzf": "../etc/passwd\nagent/main.py\n"})
    with pytest.raises(AgentLifecycleError, match="unsafe path"):
        installer(ssh, tmp_path).install()
    assert not any("tar -xzf" in command for command in ssh.commands_run)


def test_version_change_rewrites_config_and_same_version_keeps_it(tmp_path):
    ssh = transport(
        commands={"cat /etc/cloudflare-picker-agent/config.json": '{"agent_version": "1.0.9"}\n'},
        exit_codes={"test -e /etc/cloudflare-picker-agent/config.json": 0},
    )
    item = installer(ssh, tmp_path, version="1.1.0")
    item.install()
    config = json.loads(ssh.uploads[CONFIG])
    assert config["agent_version"] == "1.1.0"
    step = [step for step in item.steps if step["step"] == "config"][-1]
    assert step["detail"]["rewritten"] is True
    assert step["detail"]["previous_version"] == "1.0.9"

    ssh2 = transport(
        commands={"cat /etc/cloudflare-picker-agent/config.json": '{"agent_version": "1.1.0"}\n'},
        exit_codes={"test -e /etc/cloudflare-picker-agent/config.json": 0},
    )
    item2 = installer(ssh2, tmp_path, version="1.1.0")
    item2.install()
    assert CONFIG not in ssh2.uploads
    step2 = [step for step in item2.steps if step["step"] == "config"][-1]
    assert step2["detail"]["rewritten"] is False


def test_crash_after_extract_resumes_without_duplicate_service(tmp_path):
    class CrashTransport(MockSSHTransport):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.crash = True
            self.enables = 0

        def execute(self, command, timeout, max_bytes):
            if command.startswith("tar -xzf") and self.crash:
                self.crash = False
                raise KeyboardInterrupt("simulated crash after extract")
            if "enable --now" in command:
                self.enables += 1
            return super().execute(command, timeout, max_bytes)

    ssh = CrashTransport(
        commands={
            **base_commands(),
            **{f"dpkg-query -W -f='${{Status}}' {name}": "install ok installed\n" for name in PACKAGES},
            "sha256sum": hashlib.sha256(build_agent_archive()).hexdigest(),
            "tar -tzf": "agent/main.py\nAGENT_VERSION\n",
            HEALTH: '{"status":"ok"}\n',
            "curl -sS --max-time 30": "{}\n200\n",
        },
        exit_codes={"test -e /etc/cloudflare-picker-agent/config.json": 1},
    )
    with pytest.raises(KeyboardInterrupt):
        installer(ssh, tmp_path).install()

    state = installer(ssh, tmp_path).install()
    assert state["status"] == "running"
    assert ssh.enables == 1


def test_crash_after_config_keeps_the_written_config(tmp_path):
    class CrashTransport(MockSSHTransport):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            self.crash = True

        def execute(self, command, timeout, max_bytes):
            if command.startswith("systemctl enable") and self.crash:
                self.crash = False
                raise KeyboardInterrupt("simulated crash after config")
            return super().execute(command, timeout, max_bytes)

    ssh = CrashTransport(
        commands={
            **base_commands(),
            **{f"dpkg-query -W -f='${{Status}}' {name}": "install ok installed\n" for name in PACKAGES},
            "cat /etc/cloudflare-picker-agent/config.json": '{"agent_version": "1.1.0"}\n',
            "sha256sum": hashlib.sha256(build_agent_archive()).hexdigest(),
            "tar -tzf": "agent/main.py\nAGENT_VERSION\n",
            HEALTH: '{"status":"ok"}\n',
            "curl -sS --max-time 30": "{}\n200\n",
        },
        exit_codes={"test -e /etc/cloudflare-picker-agent/config.json": 0},
    )
    with pytest.raises(KeyboardInterrupt):
        installer(ssh, tmp_path).install()
    state = installer(ssh, tmp_path).install()
    assert state["status"] == "running"
    assert ssh.uploads.get(CONFIG) is None  # existing config reused, not duplicated


def test_health_probe_waits_for_a_slow_agent_start(tmp_path, monkeypatch):
    """Type=simple returns before the port is bound: one probe must not decide."""
    item = installer(transport(), tmp_path)
    calls = {"count": 0}

    class StartingAgent:
        def is_connected(self):
            return True

        def execute_command(self, command, timeout=45.0, max_bytes=None):
            calls["count"] += 1
            if calls["count"] < 3:
                return SimpleNamespace(exit_status=7, stdout="", stderr="")
            return SimpleNamespace(
                exit_status=0, stdout='{"status":"ok"}', stderr=""
            )

    item.connection = StartingAgent()
    monkeypatch.setattr("cfpicker.servers.installer.time.sleep", lambda *_: None)

    health = item._wait_health(timeout=5)

    assert health["ok"] is True
    assert calls["count"] == 3


def test_auth_probe_retries_until_the_agent_accepts_the_token(tmp_path, monkeypatch):
    item = installer(transport(), tmp_path)
    calls = {"count": 0}

    def flaky_probe():
        calls["count"] += 1
        if calls["count"] < 3:
            return {"ok": False, "status": 401, "body": ""}
        return {"ok": True, "status": 200, "body": "{"}

    monkeypatch.setattr(item, "_auth_probe", flaky_probe)
    monkeypatch.setattr("cfpicker.servers.installer.time.sleep", lambda *_: None)

    assert item._wait_auth(timeout=5) is True
    assert calls["count"] == 3
