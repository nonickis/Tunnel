"""A real SSH server used only by tests.

This is *not* a Linux host and it is *not* a fake transport: it is a genuine
Paramiko SSH server listening on 127.0.0.1 with a real host key, real password
authentication, real ``exec`` channels and a real SFTP subsystem.  Tests use it
to exercise :class:`ParamikoSSHTransport` (the production adapter) over a real
socket: host-key pinning, authentication, command execution, output bounds,
timeouts, upload/download and connection teardown.

The shell is emulated: commands are matched against a small table that reports
what a clean Ubuntu 24.04 VPS would report.  Nothing is installed, no systemd
runs, no package manager is invoked.
"""

from __future__ import annotations

import os
import posixpath
import queue
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import paramiko

OS_RELEASE = """PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.1 LTS (Noble Numbat)"
ID=ubuntu
ID_LIKE=debian
"""

PROC_NET_DEV = """Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:    1200      10    0    0    0     0          0         0     1200      10    0    0    0     0       0          0
  eth0: 9000000    5000    0    0    0     0          0         0  1200000    4000    0    0    0     0       0          0
"""


@dataclass
class TargetState:
    """Mutable facts the emulated shell reports."""

    os_release: str = OS_RELEASE
    arch: str = "x86_64"
    uid: str = "1000"
    sudo: bool = True
    systemd: bool = True
    python: str = "Python 3.12.3"
    xui: bool = True
    agent: bool = False
    autopicker: bool = False
    outbound: bool = True
    dns: bool = True
    files: set[str] = field(
        default_factory=lambda: {
            "/usr/local/x-ui",
            "/usr/local/x-ui/x-ui",
            "/etc/x-ui/x-ui.db",
            "/etc/systemd/system/3x-ui.service",
        }
    )
    commands: list[str] = field(default_factory=list)
    connections: int = 0
    password: str = "test-password"


class _Server(paramiko.ServerInterface):
    def __init__(self, state: TargetState) -> None:
        self.state = state
        self.event = threading.Event()
        self.pending: "queue.Queue[str]" = queue.Queue()
        self.sftp_channels: set[int] = set()

    def check_auth_password(self, username: str, password: str) -> int:
        if username == "root" and password == self.state.password:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command) -> bool:
        text = command.decode("utf-8", "replace")
        self.state.commands.append(text)
        self.pending.put(text)
        return True

    def check_channel_subsystem_request(self, channel, name) -> bool:
        if name != "sftp":
            return False
        self.sftp_channels.add(channel.get_id())
        sftp = paramiko.SFTPServer(channel, "sftp", server=self, sftp_si=_SFTP)
        threading.Thread(target=sftp.start, daemon=True).start()
        return True

    def run_pending(self, channel) -> None:
        try:
            command = self.pending.get(timeout=2)
        except queue.Empty:
            channel.close()
            return
        stdout, stderr, status = _emulate(command, self.state)
        try:
            if stdout:
                channel.sendall(stdout.encode())
            if stderr:
                channel.sendall_stderr(stderr.encode())
            channel.send_exit_status(status)
        finally:
            channel.close()

    def check_channel_shell_request(self, channel) -> bool:
        return False


class _SFTP(paramiko.SFTPServerInterface):
    def __init__(self, server: _Server, *args, **kwargs) -> None:
        super().__init__(server, *args, **kwargs)
        self.server = server
        self.root = Path(getattr(server, "sftp_root", Path.cwd()))

    def _path(self, path: str) -> Path:
        clean = posixpath.normpath("/" + path.lstrip("/"))
        target = (self.root / clean.lstrip("/")).resolve()
        if self.root.resolve() not in target.parents and target != self.root.resolve():
            raise PermissionError("outside the SFTP root")
        return target

    def canonicalize(self, path: str) -> str:
        return posixpath.normpath("/" + path.lstrip("/"))

    def stat(self, path: str):
        item = self._path(path)
        return paramiko.SFTPAttributes.from_stat(item.stat())

    def lstat(self, path: str):
        return self.stat(path)

    def open(self, path: str, flags, attr):
        item = self._path(path)
        access = flags & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR)
        handle = paramiko.SFTPHandle(flags)
        if access == os.O_RDONLY:
            handle.readfile = item.open("rb")
        else:
            item.parent.mkdir(parents=True, exist_ok=True)
            handle.writefile = item.open("wb")
        handle.filename = str(item)
        return handle

    def list_folder(self, path: str):
        item = self._path(path)
        return [
            paramiko.SFTPAttributes.from_stat(entry.stat())
            for entry in sorted(item.iterdir())
        ]

    def remove(self, path: str) -> int:
        try:
            self._path(path).unlink()
        except OSError:
            return paramiko.SFTP_NO_SUCH_FILE
        return paramiko.SFTP_OK

    def mkdir(self, path: str, attr) -> int:
        self._path(path).mkdir(parents=True, exist_ok=True)
        return paramiko.SFTP_OK

    def rmdir(self, path: str) -> int:
        try:
            self._path(path).rmdir()
        except OSError:
            return paramiko.SFTP_FAILURE
        return paramiko.SFTP_OK


def _emulate(command: str, state: TargetState) -> tuple[str, str, int]:
    """Answer one fixed command the way a clean Ubuntu VPS would."""
    if command == "cat /etc/os-release":
        return state.os_release, "", 0
    if command == "uname -r":
        return "6.8.0-45-generic\n", "", 0
    if command == "uname -m":
        return state.arch + "\n", "", 0
    if command == "hostname":
        return "test-vps\n", "", 0
    if command == "uptime -p":
        return "up 3 hours, 12 minutes\n", "", 0
    if command == "cat /proc/uptime":
        return "11520.00 90000.00\n", "", 0
    if command == "nproc":
        return "2\n", "", 0
    if command == "cat /proc/loadavg":
        return "0.04 0.09 0.07 1/120 4321\n", "", 0
    if command == "free -b":
        return (
            "               total        used        free      shared  buff/cache   available\n"
            "Mem:      2013265920   201326592  1200000000     2000000   611939328   1600000000\n"
            "Swap:              0           0           0\n",
            "",
            0,
        )
    if command == "df -PB1 /":
        return (
            "Filesystem      1B-blocks       Used  Available Capacity Mounted on\n"
            "/dev/vda1      25232818176 5000000000 19000000000      21% /\n",
            "",
            0,
        )
    if command == "df -Pk / | tail -1 | awk '{print $4}'":
        return "18554688\n", "", 0
    if command == "hostname -I":
        return "203.0.113.10 10.0.0.5 \n", "", 0
    if command == "cat /proc/net/dev":
        return PROC_NET_DEV, "", 0
    if command == "ss -ltn":
        return (
            "State  Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
            "LISTEN 0      4096   0.0.0.0:22        0.0.0.0:*\n"
            "LISTEN 0      4096   0.0.0.0:2053      0.0.0.0:*\n",
            "",
            0,
        )
    if command.startswith("command -v systemctl"):
        return ("/usr/bin/systemctl\n", "", 0) if state.systemd else ("", "", 1)
    if command.startswith("systemctl --version"):
        return ("systemd 255\n", "", 0) if state.systemd else ("", "", 1)
    if command.startswith("systemctl list-units"):
        return ("multi-user.target loaded active active\n", "", 0) if state.systemd else ("", "", 1)
    if command.startswith("dpkg-query -W"):
        package = command.rsplit(" ", 1)[-1].strip("'\"")
        installed = {"python3", "python3-venv", "tar", "curl", "ca-certificates"}
        if package.startswith("python3") and package in installed:
            return "install ok installed\n", "", 0
        if package in installed:
            return "install ok installed\n", "", 0
        return "dpkg-query: no packages found matching " + package, "", 1
    if command.startswith("python3 --version"):
        return (state.python + "\n", "", 0) if state.python else ("", "not found", 127)
    if command.startswith("docker --version"):
        return "", "docker: not found", 127
    if command == "id -u":
        return state.uid + "\n", "", 0
    if command == "sudo -n true":
        return "", "", 0 if state.sudo else 1
    for name in ("apt-get", "dnf", "yum", "zypper", "apk", "pacman"):
        if command == f"command -v {name}":
            if name == "apt-get":
                return "/usr/bin/apt-get\n", "", 0
            return "", "", 1
    if command.startswith("getent hosts"):
        return ("93.184.216.34 example.com\n", "", 0) if state.dns else ("", "", 2)
    if command.startswith("curl -fsS --max-time 4"):
        return "", "", 0 if state.outbound else 6
    if command.startswith("systemctl is-active "):
        name = command.split(" ", 2)[2].strip()
        active = (name == "3x-ui" and state.xui) or (
            name == "cloudflare-picker-agent" and state.agent
        )
        return ("active\n" if active else "inactive\n"), "", 0 if active else 3
    if command.startswith("systemctl is-enabled "):
        name = command.split(" ", 2)[2].strip()
        enabled = (name == "3x-ui" and state.xui) or (
            name == "cloudflare-picker-agent" and state.agent
        )
        return ("enabled\n" if enabled else "disabled\n"), "", 0 if enabled else 1
    if command == "command -v xray":
        return "", "", 1
    if command == "command -v cloudflared":
        return "", "", 1
    if command == "cat /opt/cf-auto-picker/VERSION":
        return ("1.4.0\n", "", 0) if state.autopicker else ("", "missing", 1)
    if command.startswith("test -e "):
        path = command[len("test -e ") :].strip()
        present = path in state.files
        if path.startswith("/opt/cloudflare-picker-agent") and state.agent:
            present = True
        if path.startswith("/opt/cf-auto-picker") and state.autopicker:
            present = True
        return "", "", 0 if present else 1
    if command == "true":
        return "", "", 0
    if command.startswith("sleep "):
        time.sleep(float(command.split(" ", 1)[1]))
        return "", "", 0
    if command == "big-output":
        return "A" * 200_000, "", 0
    if command == "fail":
        return "", "boom", 7
    # Anything the agent installer would run must never be reached in these
    # tests; answer loudly instead of pretending an install succeeded.
    return "", f"emulated target: unsupported command: {command[:120]}", 127


class RealSSHTarget:
    """One in-process SSH server on a free loopback port."""

    def __init__(self, *, state: TargetState | None = None, sftp_root: Path | None = None) -> None:
        self.state = state or TargetState()
        self.sftp_root = Path(sftp_root or Path.cwd() / "sftp-root")
        self.sftp_root.mkdir(parents=True, exist_ok=True)
        self.host_key = paramiko.RSAKey.generate(2048)
        self._listener: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._transports: list[paramiko.Transport] = []
        self._stop = threading.Event()
        self.port = 0
        self.host = "127.0.0.1"

    def start(self) -> "RealSSHTarget":
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.host, 0))
        listener.listen(8)
        listener.settimeout(0.2)
        self.port = listener.getsockname()[1]
        self._listener = listener
        self._accept_thread = threading.Thread(target=self._accept, daemon=True)
        self._accept_thread.start()
        return self

    def _accept(self) -> None:
        assert self._listener is not None
        while not self._stop.is_set():
            try:
                client, _addr = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client: socket.socket) -> None:
        self.state.connections += 1
        transport = paramiko.Transport(client)
        transport.add_server_key(self.host_key)
        server = _Server(self.state)
        server.sftp_root = self.sftp_root  # type: ignore[attr-defined]
        try:
            transport.start_server(server=server)
            self._transports.append(transport)
            # The documented Paramiko server pattern: accept the channel, then
            # answer the exec request recorded by the ServerInterface.
            while transport.is_active() and not self._stop.is_set():
                channel = transport.accept(0.2)
                if channel is None:
                    continue
                if channel.get_id() in server.sftp_channels:
                    continue  # owned by the SFTP subsystem thread
                server.run_pending(channel)
        except Exception:
            pass
        finally:
            try:
                transport.close()
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
        for transport in list(self._transports):
            try:
                transport.close()
            except Exception:
                pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=3)
