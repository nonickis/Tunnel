"""REAL SSH integration: real TCP, real host keys, real SFTP, real shell.

The server is the Paramiko-based listener in ``tests.integration.ssh_server``.
Nothing here contacts a user VPS and no host-key verification is disabled.
"""

from __future__ import annotations

import io
import os
import socket
from pathlib import Path

import pytest

paramiko = pytest.importorskip("paramiko")

from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.errors import (
    HostKeyChanged,
    HostKeyUnknown,
    SSHAuthenticationError,
    SSHCommandError,
    SSHConnectionError,
    SSHTimeout,
)
from cfpicker.servers.ssh import (
    MAX_TRANSFER_BYTES,
    KnownHostsStore,
    ParamikoSSHTransport,
    SSHConfig,
    SSHConnection,
    SSHFingerprint,
    SSHOptions,
    sha256_fingerprint,
)

from .ssh_server import SSHTestServer, generate_host_key

POSIX_ONLY = pytest.mark.skipif(
    os.name == "nt", reason="real POSIX exec semantics are exercised on Linux CI"
)


@pytest.fixture(scope="module")
def key_a():
    return generate_host_key()


@pytest.fixture(scope="module")
def key_b():
    return generate_host_key()


@pytest.fixture
def server(tmp_path, key_a):
    item = SSHTestServer(key_a, fs_root=tmp_path / "fs").start()
    try:
        yield item
    finally:
        item.stop()


def make_connection(
    server: SSHTestServer | None,
    tmp_path,
    *,
    host: str = "127.0.0.1",
    port: int | None = None,
    password: str = "secret-password",
    known: str = "known.json",
    auth_method: str = "password",
    private_key: str = "",
    command_timeout: float = 10.0,
) -> SSHConnection:
    path = tmp_path / known
    config = SSHConfig(
        host=host,
        port=port or (server.port if server else 1),
        username="root",
        auth_method=auth_method,
    )
    return SSHConnection(
        config,
        SSHCredentials(password=password, private_key=private_key),
        options=SSHOptions(
            known_hosts_path=path,
            connect_timeout=3.0,
            command_timeout=command_timeout,
        ),
        known_hosts=KnownHostsStore(path),
        transport=ParamikoSSHTransport(),
    )


def test_connect_and_confirm_real_fingerprint(server, tmp_path):
    connection = make_connection(server, tmp_path)
    connection.connect(trust_new=True)
    assert connection.get_connection_info()["connected"] is True
    fingerprint = connection.get_server_fingerprint()
    expected = sha256_fingerprint(server.host_key.asbytes())
    assert fingerprint is not None
    assert fingerprint.fingerprint == expected
    assert fingerprint.key_type == server.host_key.get_name()

    stored = KnownHostsStore(tmp_path / "known.json").get("127.0.0.1", server.port)
    assert stored is not None and stored.fingerprint == expected
    connection.disconnect()
    assert connection.is_connected() is False


def test_unknown_host_key_is_refused_in_strict_mode(server, tmp_path):
    connection = make_connection(server, tmp_path)
    with pytest.raises(HostKeyUnknown):
        connection.connect()  # no trust_new
    assert connection.is_connected() is False
    # Strict refusal must not have persisted anything as trusted.
    assert KnownHostsStore(tmp_path / "known.json").get("127.0.0.1", server.port) is None


def test_changed_host_key_is_refused(server, tmp_path, key_b):
    first = make_connection(server, tmp_path)
    first.connect(trust_new=True)
    old = first.get_server_fingerprint()
    first.disconnect()

    impostor = SSHTestServer(key_b, fs_root=tmp_path / "fs-b").start()
    try:
        # Same host:port in known_hosts, different real key.
        connection = make_connection(
            impostor, tmp_path, port=impostor.port
        )
        known = KnownHostsStore(tmp_path / "known.json")
        assert old is not None
        known.trust(
            SSHFingerprint("127.0.0.1", impostor.port, old.key_type, old.fingerprint)
        )
        with pytest.raises(HostKeyChanged):
            connection.connect()
        # An explicit replacement is allowed and persisted.
        connection.connect(replace_host_key=True)
        assert connection.get_server_fingerprint().fingerprint == sha256_fingerprint(
            key_b.asbytes()
        )
        connection.disconnect()
    finally:
        impostor.stop()


def test_wrong_password_fails_without_leaking_it(server, tmp_path):
    connection = make_connection(server, tmp_path, password="definitely-wrong")
    with pytest.raises(SSHAuthenticationError) as captured:
        connection.connect(trust_new=True)
    assert "definitely-wrong" not in str(captured.value)
    assert connection.is_connected() is False


def test_public_key_authentication_accepts_only_the_authorized_key(server, tmp_path):
    key = paramiko.RSAKey.generate(2048)
    buffer = io.StringIO()
    key.write_private_key(buffer)
    private_text = buffer.getvalue()
    server.authorized_key = key

    good = make_connection(
        server,
        tmp_path,
        password="",
        auth_method="private_key",
        private_key=private_text,
    )
    good.connect(trust_new=True)
    assert good.is_connected() is True
    good.disconnect()

    other = paramiko.RSAKey.generate(2048)
    other_buffer = io.StringIO()
    other.write_private_key(other_buffer)
    bad = make_connection(
        server,
        tmp_path,
        password="",
        known="known2.json",
        auth_method="private_key",
        private_key=other_buffer.getvalue(),
    )
    with pytest.raises(SSHAuthenticationError):
        bad.connect(trust_new=True)


def test_sftp_upload_download_and_missing_file(server, tmp_path):
    connection = make_connection(server, tmp_path)
    connection.connect(trust_new=True)
    (server.fs_root / "upload").mkdir(parents=True, exist_ok=True)
    local = tmp_path / "payload.bin"
    local.write_bytes(b"real sftp bytes\n" * 100)
    connection.upload_file(local, "/upload/payload.bin")
    assert (server.fs_root / "upload" / "payload.bin").read_bytes() == local.read_bytes()

    target = tmp_path / "downloaded.bin"
    connection.download_file("/upload/payload.bin", target)
    assert target.read_bytes() == local.read_bytes()

    with pytest.raises(SSHCommandError) as captured:
        connection.download_file("/upload/does-not-exist.bin", tmp_path / "nope.bin")
    assert "does-not-exist" not in str(captured.value)
    assert captured.value.__cause__ is None
    connection.disconnect()


def test_sftp_traversal_cannot_escape_the_jail(server, tmp_path):
    """A ``..`` path is normalised inside the jail, never resolved on the host."""
    connection = make_connection(server, tmp_path)
    connection.connect(trust_new=True)
    (server.fs_root / "etc").mkdir(parents=True, exist_ok=True)
    (server.fs_root / "etc" / "passwd").write_text("jailed-only\n")
    target = tmp_path / "escaping"
    connection.download_file("/../../../../etc/passwd", target)
    # The path was clamped to the jail, not resolved on the host.
    assert target.read_text() == "jailed-only\n"
    host_file = Path("/etc/passwd")
    if host_file.is_file():
        assert host_file.read_text() != target.read_text()
    connection.disconnect()


def test_upload_limit_is_enforced_before_the_network(server, tmp_path, monkeypatch):
    connection = make_connection(server, tmp_path)
    connection.connect(trust_new=True)
    big = tmp_path / "too-big.bin"
    big.write_bytes(b"0")
    from cfpicker.servers import ssh as ssh_module

    monkeypatch.setattr(ssh_module, "MAX_TRANSFER_BYTES", 0)
    with pytest.raises(SSHCommandError):
        connection.upload_file(big, "/upload/big.bin")
    assert not (server.fs_root / "upload" / "big.bin").exists()
    assert MAX_TRANSFER_BYTES > 0
    connection.disconnect()


def test_two_servers_never_share_credentials_or_known_hosts(tmp_path, key_a, key_b):
    a = SSHTestServer(key_a, fs_root=tmp_path / "fs-a", password="password-a").start()
    b = SSHTestServer(key_b, fs_root=tmp_path / "fs-b", password="password-b").start()
    try:
        conn_a = make_connection(a, tmp_path, password="password-a", known="a.json")
        conn_b = make_connection(b, tmp_path, password="password-b", known="b.json")
        conn_a.connect(trust_new=True)
        conn_b.connect(trust_new=True)
        assert conn_a.get_server_fingerprint().fingerprint != (
            conn_b.get_server_fingerprint().fingerprint
        )
        assert KnownHostsStore(tmp_path / "a.json").get("127.0.0.1", a.port)
        assert KnownHostsStore(tmp_path / "b.json").get("127.0.0.1", b.port)

        # A's credentials must not open B.
        stolen = make_connection(
            b, tmp_path, password="password-a", known="stolen.json"
        )
        with pytest.raises(SSHAuthenticationError):
            stolen.connect(trust_new=True)
        # A's trusted key must not authorise B's host: either the key is
        # unknown for this host:port or it differs — both are refusals.
        confused = make_connection(b, tmp_path, password="password-b", known="a.json")
        with pytest.raises((HostKeyChanged, HostKeyUnknown)):
            confused.connect()
        conn_a.disconnect()
        conn_b.disconnect()
    finally:
        a.stop()
        b.stop()


def test_closed_session_reports_a_safe_error(server, tmp_path):
    connection = make_connection(server, tmp_path)
    connection.connect(trust_new=True)
    connection.disconnect()
    with pytest.raises(SSHConnectionError):
        connection.execute_command("true")
    with pytest.raises(SSHConnectionError):
        connection.upload_file(tmp_path / "x", "/x")


def test_connection_to_a_closed_port_is_a_bounded_error(tmp_path):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        unused = probe.getsockname()[1]
    connection = make_connection(None, tmp_path, port=unused, password="x")
    with pytest.raises((SSHConnectionError, OSError)) as captured:
        connection.connect(trust_new=True)
    assert "Traceback" not in str(captured.value)


@POSIX_ONLY
def test_exec_runs_a_real_shell_command(server, tmp_path):
    connection = make_connection(server, tmp_path)
    connection.connect(trust_new=True)
    (server.fs_root / "marker.txt").write_text("hello")
    result = connection.execute_command("cat marker.txt")
    assert result.exit_status == 0
    assert result.stdout.strip() == "hello"
    failing = connection.execute_command("sh -c 'exit 7'")
    assert failing.exit_status == 7
    connection.disconnect()


@POSIX_ONLY
def test_output_is_bounded_and_timeout_is_reported(server, tmp_path):
    connection = make_connection(server, tmp_path, command_timeout=5.0)
    connection.connect(trust_new=True)
    result = connection.execute_command(
        "head -c 4096 /dev/zero | tr '\\0' 'a'", max_bytes=1024
    )
    assert result.truncated is True
    assert len(result.stdout) <= 1024

    with pytest.raises(SSHTimeout):
        connection.execute_command("sleep 5", timeout=0.4)
    connection.disconnect()


@POSIX_ONLY
def test_a_dropped_connection_fails_the_command_not_the_process(server, tmp_path):
    connection = make_connection(server, tmp_path)
    connection.connect(trust_new=True)
    server.stop()
    with pytest.raises((SSHCommandError, SSHConnectionError, SSHTimeout)):
        connection.execute_command("sleep 1", timeout=3)
    connection.disconnect()
