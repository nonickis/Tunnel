"""SSH policy engine: host-key trust, auth failures, bounds and file transfer."""

from __future__ import annotations

import pytest

from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.errors import (
    HostKeyChanged,
    HostKeyUnknown,
    SSHAuthenticationError,
    SSHCommandError,
    SSHConnectionError,
)
from cfpicker.servers.ssh import (
    KnownHostsStore,
    MockSSHTransport,
    SSHConfig,
    SSHConnection,
    SSHOptions,
    sha256_fingerprint,
)


def config(**extra):
    return SSHConfig(host="203.0.113.10", port=22, username="deploy", **extra)


def connection(tmp_path, *, transport=None, password="secret"):
    return SSHConnection(
        config(auth_method="password"),
        SSHCredentials(password=password),
        options=SSHOptions(known_hosts_path=tmp_path / "known_hosts.json"),
        known_hosts=KnownHostsStore(tmp_path / "known_hosts.json"),
        transport=transport or MockSSHTransport(),
    )


def test_first_host_key_requires_explicit_tofu_confirmation(tmp_path):
    ssh = connection(tmp_path)
    with pytest.raises(HostKeyUnknown) as exc:
        ssh.connect()
    assert exc.value.fingerprint.startswith("SHA256:")
    assert not ssh.is_connected()
    ssh.connect(trust_new=True)
    assert ssh.is_connected()
    assert ssh.get_server_fingerprint().fingerprint.startswith("SHA256:")


def test_changed_host_key_is_never_accepted_silently(tmp_path):
    ssh = connection(tmp_path)
    ssh.connect(trust_new=True)
    ssh.disconnect()
    changed = connection(
        tmp_path,
        transport=MockSSHTransport(host_key=b"different-key"),
    )
    with pytest.raises(HostKeyChanged) as exc:
        changed.connect()
    assert exc.value.expected != exc.value.actual
    assert not changed.is_connected()
    changed.connect(trust_new=True, replace_host_key=True)
    assert changed.is_connected()


def test_wrong_password_and_missing_key_are_safe_errors(tmp_path):
    ssh = connection(tmp_path, password="wrong")
    with pytest.raises(SSHAuthenticationError) as exc:
        ssh.connect(trust_new=True)
    assert "wrong" not in str(exc.value)
    key_ssh = SSHConnection(
        config(auth_method="private_key"),
        SSHCredentials(),
        options=SSHOptions(known_hosts_path=tmp_path / "known2.json"),
        known_hosts=KnownHostsStore(tmp_path / "known2.json"),
        transport=MockSSHTransport(),
    )
    with pytest.raises(SSHAuthenticationError):
        key_ssh.connect(trust_new=True)


def test_private_key_auth_succeeds_with_mock(tmp_path):
    ssh = SSHConnection(
        config(auth_method="private_key"),
        SSHCredentials(private_key="-----BEGIN OPENSSH PRIVATE KEY-----"),
        options=SSHOptions(known_hosts_path=tmp_path / "known.json"),
        known_hosts=KnownHostsStore(tmp_path / "known.json"),
        transport=MockSSHTransport(),
    )
    ssh.connect(trust_new=True)
    assert ssh.is_connected()


def test_command_upload_download_and_disconnect(tmp_path):
    transport = MockSSHTransport(
        commands={"echo ok": "ok\n"},
        files={"/remote/agent.txt": b"remote-data"},
    )
    ssh = connection(tmp_path, transport=transport)
    ssh.connect(trust_new=True)
    result = ssh.execute_command("echo ok")
    assert result.ok and result.stdout == "ok\n"
    local = tmp_path / "local.txt"
    local.write_text("upload-data", encoding="utf-8")
    ssh.upload_file(local, "/remote/upload.txt")
    assert transport.uploads["/remote/upload.txt"] == b"upload-data"
    target = tmp_path / "downloaded.txt"
    ssh.download_file("/remote/agent.txt", target)
    assert target.read_bytes() == b"remote-data"
    ssh.disconnect()
    assert not ssh.is_connected()
    with pytest.raises(SSHConnectionError):
        ssh.execute_command("echo ok")


def test_reconnect_uses_trusted_key(tmp_path):
    ssh = connection(tmp_path)
    ssh.connect(trust_new=True)
    ssh.disconnect()
    ssh.reconnect()
    assert ssh.is_connected()


def test_output_is_bounded_and_command_failure_does_not_leak(tmp_path):
    transport = MockSSHTransport(commands={"long": "x" * 100})
    ssh = connection(tmp_path, transport=transport)
    ssh.connect(trust_new=True)
    result = ssh.execute_command("long", max_bytes=10)
    assert result.truncated and len(result.stdout) == 10
    failing = connection(
        tmp_path / "fail",
        transport=MockSSHTransport(fail_command="boom"),
    )
    failing.connect(trust_new=True)
    with pytest.raises(SSHCommandError):
        failing.execute_command("boom")


def test_known_hosts_only_stores_fingerprints(tmp_path):
    path = tmp_path / "known.json"
    store = KnownHostsStore(path)
    from cfpicker.servers.ssh import SSHFingerprint

    store.trust(SSHFingerprint("vps.example", 2222, "ssh-ed25519", sha256_fingerprint(b"key")))
    text = path.read_text(encoding="utf-8")
    assert "PRIVATE" not in text
    assert "ssh-ed25519" in text
    assert store.get("vps.example", 2222).fingerprint.startswith("SHA256:")
    store.forget("vps.example", 2222)
    assert store.get("vps.example", 2222) is None
