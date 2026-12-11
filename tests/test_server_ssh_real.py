"""Real SSH protocol tests against an in-process Paramiko SSH server.

What is real: sockets, SSH handshake, host keys, password authentication,
``exec`` channels, SFTP, timeouts, teardown.  What is not: the remote host is
not Linux, no systemd/package manager runs, and no agent is installed.  These
tests exercise the production ``ParamikoSSHTransport``, never a fake transport.
"""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from cfpicker.servers.discovery import Inspector
from cfpicker.servers.errors import (
    HostKeyChanged,
    HostKeyUnknown,
    SSHAuthenticationError,
    SSHCommandError,
    SSHConnectionError,
    SSHTimeout,
)
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.ssh import (
    KnownHostsStore,
    ParamikoSSHTransport,
    SSHConfig,
    SSHConnection,
    SSHOptions,
)
from real_ssh_target import RealSSHTarget, TargetState


@pytest.fixture()
def target(tmp_path):
    server = RealSSHTarget(state=TargetState(), sftp_root=tmp_path / "sftp")
    server.start()
    try:
        yield server
    finally:
        server.stop()


def make_connection(target, tmp_path, *, password="test-password", timeout=8.0):
    known_hosts = KnownHostsStore(tmp_path / "known_hosts.json")
    connection = SSHConnection(
        SSHConfig(host=target.host, port=target.port, username="root", auth_method="password"),
        SSHCredentials(password=password),
        options=SSHOptions(connect_timeout=timeout, command_timeout=timeout),
        known_hosts=known_hosts,
        transport=ParamikoSSHTransport(),
    )
    return connection, known_hosts


def test_real_ssh_unknown_host_key_blocks_all_commands(target, tmp_path):
    connection, known_hosts = make_connection(target, tmp_path)
    with pytest.raises(HostKeyUnknown) as error:
        connection.connect()
    assert not connection.is_connected()
    # No command may run before the key is accepted.
    assert target.state.commands == []
    assert error.value.fingerprint.startswith("SHA256:")
    assert not known_hosts.path.exists() or "hosts\": {}" in known_hosts.path.read_text()


def test_real_ssh_trust_new_pins_the_sha256_fingerprint(target, tmp_path):
    connection, known_hosts = make_connection(target, tmp_path)
    connection.connect(trust_new=True)
    try:
        assert connection.is_connected()
        fingerprint = connection.get_server_fingerprint()
        assert fingerprint is not None
        assert fingerprint.key_type in {"ssh-rsa", "rsa-sha2-512"}
        stored = known_hosts.get(target.host, target.port)
        assert stored is not None
        assert stored.fingerprint == fingerprint.fingerprint
        raw = known_hosts.path.read_text()
        # Only the fingerprint is stored, never key material.
        assert fingerprint.fingerprint in raw
        assert base64.b64encode(connection.transport._client.get_remote_server_key().asbytes()).decode() not in raw
    finally:
        connection.disconnect()


def test_real_ssh_wrong_password_does_not_leak_secret(target, tmp_path):
    connection, _known_hosts = make_connection(target, tmp_path, password="wrong-secret-xyz")
    with pytest.raises(SSHAuthenticationError) as error:
        connection.connect(trust_new=True)
    assert "wrong-secret-xyz" not in str(error.value)
    assert not connection.is_connected()
    # Authentication failed before any command was executed.
    assert target.state.commands == []


def test_real_ssh_changed_host_key_is_rejected(target, tmp_path):
    connection, known_hosts = make_connection(target, tmp_path)
    connection.connect(trust_new=True)
    connection.disconnect()

    # A different key now answers on the same host:port.
    known_hosts.trust(
        type(connection.get_server_fingerprint())(
            host=target.host,
            port=target.port,
            key_type="ssh-ed25519",
            fingerprint="SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
    )
    target.state.commands.clear()
    rejected, _store = make_connection(target, tmp_path)
    with pytest.raises(HostKeyChanged):
        rejected.connect()
    assert target.state.commands == []

    # Explicit replacement needs the opt-in flag.
    replacement, _store = make_connection(target, tmp_path)
    replacement.connect(trust_new=True, replace_host_key=True)
    assert replacement.is_connected()
    replacement.disconnect()


def test_real_ssh_discovery_over_the_wire(target, tmp_path):
    connection, _known_hosts = make_connection(target, tmp_path)
    connection.connect(trust_new=True)
    try:
        report = Inspector(connection).inspect("srv-real")
    finally:
        connection.disconnect()

    assert report.system.os_name == "Ubuntu 24.04.1 LTS"
    assert report.system.architecture == "x86_64"
    assert report.system.cpu_count == 2
    assert report.system.memory_total == 2013265920
    assert report.system.disk_free == 19000000000
    assert report.network.systemd is True
    assert report.network.python == "Python 3.12.3"
    assert report.network.is_root is False
    assert report.network.sudo_available is True
    assert report.network.package_manager == "apt-get"
    assert report.network.dns_ok is True
    assert report.network.outbound_https_ok is True
    components = {item.component_id: item for item in report.installed_components}
    assert components["3x-ui"].installed is True
    assert components["3x-ui"].evidence
    assert components["cloudflare-picker-agent"].installed is False
    assert components["cf-auto-picker"].installed is False


def test_real_ssh_sftp_roundtrip(target, tmp_path):
    connection, _known_hosts = make_connection(target, tmp_path)
    connection.connect(trust_new=True)
    source = tmp_path / "payload.bin"
    payload = b"agent-archive-bytes\x00\x01" * 128
    source.write_bytes(payload)
    try:
        connection.upload_file(source, "/tmp/payload.bin")
        target_root = target.sftp_root / "tmp" / "payload.bin"
        assert target_root.read_bytes() == payload

        back = tmp_path / "back.bin"
        connection.download_file("/tmp/payload.bin", back)
        assert back.read_bytes() == payload

        with pytest.raises(SSHCommandError) as error:
            connection.download_file("/tmp/missing.bin", tmp_path / "missing.bin")
        assert "/tmp/missing.bin" not in str(error.value)
    finally:
        connection.disconnect()


def test_real_ssh_command_timeout_then_reuse(target, tmp_path):
    connection, _known_hosts = make_connection(target, tmp_path)
    connection.connect(trust_new=True)
    try:
        with pytest.raises(SSHTimeout):
            connection.execute_command("sleep 5", timeout=0.4)
        # The session is still valid after a timed-out command.
        assert connection.is_connected()
        assert connection.execute_command("true").exit_status == 0
    finally:
        connection.disconnect()


def test_real_ssh_output_is_bounded(target, tmp_path):
    connection, _known_hosts = make_connection(target, tmp_path)
    connection.connect(trust_new=True)
    try:
        result = connection.execute_command("big-output", timeout=8.0, max_bytes=1024)
        assert result.truncated is True
        assert len(result.stdout) == 1024
        failed = connection.execute_command("fail")
        assert failed.exit_status == 7
        assert failed.stderr == "boom"
    finally:
        connection.disconnect()


def test_real_ssh_disconnect_blocks_further_commands_and_reconnects(target, tmp_path):
    connection, _known_hosts = make_connection(target, tmp_path)
    connection.connect(trust_new=True)
    connection.disconnect()
    assert not connection.is_connected()
    with pytest.raises(SSHConnectionError):
        connection.execute_command("true")

    connection.connect()
    try:
        assert connection.is_connected()
        assert connection.execute_command("true").exit_status == 0
        assert target.state.connections >= 2
    finally:
        connection.disconnect()


def test_service_preflight_over_real_ssh(target, tmp_path):
    """ServerService -> registered credentials -> real SSH -> discovery."""
    from cfpicker.servers.registry import ServerRegistry
    from cfpicker.servers.service import ServerService

    service = ServerService(
        ServerRegistry(tmp_path / "servers"), transport_factory=ParamikoSSHTransport
    )
    record = service.add(
        "Real VPS", target.host, target.port, "root", "password",
        SSHCredentials(password="test-password"),
    )
    try:
        result = service.preflight(record.server_id, trust_new=True)
        assert result["ok"] is True
        checks = {item["check_id"]: item for item in result["checks"]}
        assert checks["ssh_reachability"]["status"] == "success"
        assert checks["ssh_auth"]["status"] == "success"
        assert checks["os"]["status"] == "success"
        assert checks["systemd"]["status"] == "success"
        assert checks["disk"]["status"] == "success"
        assert result["profile_suggestion"]
        assert result["blocking"] == []

        # A second call reuses the pinned connection instead of re-authing.
        again = service.preflight(record.server_id)
        assert again["ok"] is True
        assert target.state.connections == 1

        # The persisted registry holds no password, only the secure reference.
        stored = (tmp_path / "servers" / "index.json").read_text(encoding="utf-8")
        assert "test-password" not in stored
    finally:
        service.close()
    assert target.state.commands


def test_real_ssh_installer_aborts_instead_of_faking_success(target, tmp_path):
    """The emulated shell has no tar/systemd, so the install must fail safely."""
    from cfpicker.servers.registry import ServerRegistry
    from cfpicker.servers.service import ServerService

    service = ServerService(
        ServerRegistry(tmp_path / "servers"), transport_factory=ParamikoSSHTransport
    )
    record = service.add(
        "Real VPS", target.host, target.port, "root", "password",
        SSHCredentials(password="test-password"),
    )
    try:
        service.run_onboarding(record.server_id, "full", trust_new=True)
        state = service.onboarding_state(record.server_id)
        assert state["status"] in {"failed", "warning"}
        agent = next(item for item in state["steps"] if item["step_id"] == "agent_install")
        assert agent["status"] == "failed"
        # Nothing claimed to be installed, and the target never ran a real install.
        component = next(
            item for item in state["discovery"].get("components") or []
            if item.get("component_id") == "cloudflare-picker-agent"
        )
        assert component["installed"] is False
        assert "reuse_verified" not in str(agent.get("detail"))
        # The failure is resumable: all earlier steps stay successful.
        assert state["steps"][0]["status"] == "success"
    finally:
        service.close()


def test_real_ssh_invalid_private_key_does_not_leak_material(target, tmp_path):
    known_hosts = KnownHostsStore(tmp_path / "known_hosts.json")
    secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-key\n-----END OPENSSH PRIVATE KEY-----"
    connection = SSHConnection(
        SSHConfig(host=target.host, port=target.port, username="root", auth_method="private_key"),
        SSHCredentials(private_key=secret),
        options=SSHOptions(connect_timeout=8.0, command_timeout=8.0),
        known_hosts=known_hosts,
        transport=ParamikoSSHTransport(),
    )
    with pytest.raises(SSHAuthenticationError) as error:
        connection.connect(trust_new=True)
    message = str(error.value)
    assert "not-a-key" not in message
    assert "BEGIN OPENSSH" not in message
    assert not connection.is_connected()
