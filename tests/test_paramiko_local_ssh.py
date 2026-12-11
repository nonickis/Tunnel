"""Real Paramiko client against a local in-process SSH server.

No external network or user VPS is contacted.  This proves the adapter's
password/public-key handshake and command channel; SFTP is covered by the mock
transport tests, and this is still not a production-server integration test.
"""

from __future__ import annotations

import io
import socket
import threading
import time

import pytest

paramiko = pytest.importorskip("paramiko")

from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.errors import SSHAuthenticationError, SSHTimeout
from cfpicker.servers.ssh import (
    KnownHostsStore,
    ParamikoSSHTransport,
    SSHConfig,
    SSHConnection,
    SSHOptions,
)


class LocalServer(paramiko.ServerInterface):
    def __init__(self, password: str, public_key_ok: bool = True) -> None:
        self.password = password
        self.public_key_ok = public_key_ok
        self.command = threading.Event()
        self.command_text = ""

    def check_auth_password(self, username, password):
        return (
            paramiko.AUTH_SUCCESSFUL
            if password == self.password
            else paramiko.AUTH_FAILED
        )

    def check_auth_publickey(self, username, key):
        return (
            paramiko.AUTH_SUCCESSFUL
            if self.public_key_ok
            else paramiko.AUTH_FAILED
        )

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        self.command_text = command.decode("utf-8", "replace")
        self.command.set()
        return True


class SSHDaemon:
    def __init__(self, host_key, server: LocalServer, *, delay: float = 0.0):
        self.host_key = host_key
        self.server = server
        self.delay = delay
        self.socket = socket.socket()
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(2)
        self.port = self.socket.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.transport = None
        self.error: BaseException | None = None

    def start(self):
        self.thread.start()
        return self

    def _serve(self):
        try:
            client, _ = self.socket.accept()
            self.transport = paramiko.Transport(client)
            self.transport.add_server_key(self.host_key)
            self.transport.start_server(server=self.server)
            channel = self.transport.accept(5)
            if channel is None:
                return
            self.server.command.wait(5)
            if self.delay:
                time.sleep(self.delay)
            channel.send(b"local-ok\n")
            channel.send_exit_status(0)
            channel.close()
            self.transport.close()
        except BaseException as exc:  # noqa: BLE001 - surfaced by the test
            self.error = exc

    def close(self):
        try:
            if self.transport is not None:
                self.transport.close()
            self.socket.close()
        finally:
            self.thread.join(2)


@pytest.fixture
def host_key():
    return paramiko.RSAKey.generate(1024)


def make_client(tmp_path, port, auth_method="password", **credentials):
    return SSHConnection(
        SSHConfig("127.0.0.1", port, "tester", auth_method),
        SSHCredentials(**credentials),
        options=SSHOptions(connect_timeout=5, command_timeout=5),
        known_hosts=KnownHostsStore(tmp_path / "known.json"),
        transport=ParamikoSSHTransport(),
    )


def test_real_password_handshake_command_and_host_key(tmp_path, host_key):
    daemon = SSHDaemon(host_key, LocalServer("correct")).start()
    ssh = make_client(tmp_path, daemon.port, password="correct")
    try:
        ssh.connect(trust_new=True)
        assert ssh.is_connected()
        fingerprint = ssh.get_server_fingerprint()
        assert fingerprint.key_type
        assert fingerprint.fingerprint.startswith("SHA256:")
        result = ssh.execute_command("echo local")
        assert result.exit_status == 0
        assert result.stdout == "local-ok\n"
        ssh.disconnect()
    finally:
        daemon.close()


def test_real_wrong_password_is_rejected(tmp_path, host_key):
    daemon = SSHDaemon(host_key, LocalServer("correct")).start()
    wrong_value = "definitely-not-the-password"
    ssh = make_client(tmp_path, daemon.port, password=wrong_value)
    try:
        with pytest.raises(SSHAuthenticationError):
            ssh.connect(trust_new=True)
        assert wrong_value not in str(ssh.get_connection_info())
    finally:
        daemon.close()


def test_real_private_key_authentication(tmp_path, host_key):
    client_key = paramiko.RSAKey.generate(1024)
    buffer = io.StringIO()
    client_key.write_private_key(buffer)
    daemon = SSHDaemon(host_key, LocalServer("unused")).start()
    ssh = make_client(
        tmp_path,
        daemon.port,
        auth_method="private_key",
        private_key=buffer.getvalue(),
    )
    try:
        ssh.connect(trust_new=True)
        assert ssh.is_connected()
    finally:
        daemon.close()


def test_real_command_timeout(tmp_path, host_key):
    daemon = SSHDaemon(host_key, LocalServer("correct"), delay=1.0).start()
    ssh = make_client(tmp_path, daemon.port, password="correct")
    try:
        ssh.connect(trust_new=True)
        with pytest.raises(SSHTimeout):
            ssh.execute_command("slow", timeout=0.1)
    finally:
        ssh.disconnect()
        daemon.close()


def test_real_diagnostics_report_stages_without_secrets(tmp_path, host_key):
    daemon = SSHDaemon(host_key, LocalServer("correct")).start()
    ssh = make_client(tmp_path, daemon.port, password="correct")
    try:
        ssh.connect(trust_new=True)
        # The minimal local server has no SFTP subsystem; the adapter itself is
        # still checked separately by the mock transfer tests.
        ssh.transport.sftp_check = lambda: True  # type: ignore[method-assign]
        report = ssh.diagnose()
        assert report["stages"]["dns"]["ok"] is True
        assert report["stages"]["tcp"]["ok"] is True
        assert report["stages"]["authentication"]["ok"] is True
        assert report["stages"]["command"]["ok"] is True
        assert report["fingerprint"].startswith("SHA256:")
        assert "correct" not in str(report)
    finally:
        ssh.disconnect()
        daemon.close()
