"""A real SSH/SFTP server for integration tests.

This is *real* SSH: a real TCP listener, a real Paramiko transport with a real
host key, password/public-key authentication, an SFTP subsystem and (on POSIX)
exec channels that run a real shell in a sandbox directory.  It is **not**
OpenSSH ``sshd`` and it is not a user VPS; tests that need ``sshd``/systemd are
marked as such in the CI job that runs them.

The server is deliberately test-only and never imported by the application.
"""

from __future__ import annotations

import errno
import os
import posixpath
import select
import shlex
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import paramiko


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class JailedSFTPServer(paramiko.SFTPServerInterface):
    """SFTP rooted at one directory; ``..`` and absolute escapes are refused."""

    def __init__(self, server: Any, *args: Any, root: str | Path = "", **kwargs: Any) -> None:
        super().__init__(server, *args, **kwargs)
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _real(self, path: str) -> str:
        raw = str(path or "/").replace("\\", "/")
        cleaned = posixpath.normpath("/" + raw.lstrip("/"))
        if not cleaned.startswith("/") or ".." in cleaned.split("/"):
            raise OSError(errno.EACCES, "path escape refused")
        candidate = (self.root / cleaned.lstrip("/")).resolve()
        if candidate != self.root and self.root not in candidate.parents:
            raise OSError(errno.EACCES, "path escape refused")
        return str(candidate)

    def _err(self, exc: OSError) -> int:
        return paramiko.SFTPServer.convert_errno(exc.errno or errno.EIO)

    def list_folder(self, path):
        try:
            target = self._real(path)
            return [
                paramiko.SFTPAttributes.from_stat(
                    os.stat(os.path.join(target, name)), filename=name
                )
                for name in sorted(os.listdir(target))
            ]
        except OSError as exc:
            return self._err(exc)

    def stat(self, path):
        try:
            return paramiko.SFTPAttributes.from_stat(os.stat(self._real(path)))
        except OSError as exc:
            return self._err(exc)

    def lstat(self, path):
        try:
            return paramiko.SFTPAttributes.from_stat(os.lstat(self._real(path)))
        except OSError as exc:
            return self._err(exc)

    def remove(self, path):
        try:
            os.remove(self._real(path))
            return paramiko.SFTP_OK
        except OSError as exc:
            return self._err(exc)

    def rename(self, oldpath, newpath):
        try:
            os.rename(self._real(oldpath), self._real(newpath))
            return paramiko.SFTP_OK
        except OSError as exc:
            return self._err(exc)

    def mkdir(self, path, attr):
        try:
            os.mkdir(self._real(path), getattr(attr, "st_mode", None) or 0o755)
            return paramiko.SFTP_OK
        except OSError as exc:
            return self._err(exc)

    def rmdir(self, path):
        try:
            os.rmdir(self._real(path))
            return paramiko.SFTP_OK
        except OSError as exc:
            return self._err(exc)

    def chattr(self, path, attr):
        try:
            if attr.st_mode is not None:
                os.chmod(self._real(path), attr.st_mode)
            return paramiko.SFTP_OK
        except OSError as exc:
            return self._err(exc)

    def canonicalize(self, path):
        return posixpath.normpath("/" + str(path or "").lstrip("/"))

    def open(self, path, flags, attr):
        try:
            target = self._real(path)
            binary = getattr(os, "O_BINARY", 0)
            flags |= binary
            mode = getattr(attr, "st_mode", None) or 0o666
            if flags & os.O_WRONLY:
                mode_str = "ab" if flags & os.O_APPEND else "wb"
            elif flags & os.O_RDWR:
                mode_str = "a+b" if flags & os.O_APPEND else "r+b"
            else:
                mode_str = "rb"
            fd = os.open(target, flags, mode)
        except OSError as exc:
            return self._err(exc)
        handle = paramiko.SFTPHandle(flags)
        handle.filename = target
        file = os.fdopen(fd, mode_str)
        handle.readfile = file
        handle.writefile = file
        return handle


class _Interface(paramiko.ServerInterface):
    def __init__(self, server: "SSHTestServer") -> None:
        self.owner = server
        self.event = threading.Event()

    def check_auth_password(self, username, password):
        if (
            username == self.owner.username
            and password == self.owner.password
            and not self.owner.password_disabled
        ):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        authorized = self.owner.authorized_key
        if (
            username == self.owner.username
            and authorized is not None
            and key.asbytes() == authorized.asbytes()
            and not self.owner.password_disabled
        ):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        self.owner._start_exec(channel, command.decode("utf-8", "replace"))
        return True

    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        self.owner._pending_forwards[chanid] = destination
        return paramiko.OPEN_SUCCEEDED

    def check_channel_forward_agent_request(self, channel):
        return False


class SSHTestServer:
    """Real SSH listener on 127.0.0.1 with a real host key."""

    def __init__(
        self,
        host_key: paramiko.PKey,
        *,
        username: str = "root",
        password: str = "secret-password",
        fs_root: Path | str = "",
        env: dict[str, str] | None = None,
        cwd: Path | str | None = None,
    ) -> None:
        self.host_key = host_key
        self.username = username
        self.password = password
        self.authorized_key: paramiko.PKey | None = None
        self.password_disabled = False
        self.fs_root = Path(fs_root or ".").resolve()
        self.fs_root.mkdir(parents=True, exist_ok=True)
        self.env = dict(env or {})
        self.cwd = Path(cwd or self.fs_root)
        self.socket = socket.socket()
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(8)
        self.socket.settimeout(0.2)
        self.port = int(self.socket.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._transports: list[paramiko.Transport] = []
        self._sftp_handlers: list[Any] = []
        self._pending_forwards: dict[int, tuple[str, int]] = {}
        self._procs: list[subprocess.Popen] = []
        self.commands: list[str] = []
        self.connections = 0
        self.error: BaseException | None = None

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> "SSHTestServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        for proc in list(self._procs):
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
        for transport in list(self._transports):
            try:
                transport.close()
            except Exception:
                pass
        try:
            self.socket.close()
        except OSError:
            pass
        self._thread.join(3)

    def __enter__(self) -> "SSHTestServer":
        return self.start()

    def __exit__(self, *_exc: Any) -> None:
        self.stop()

    # ------------------------------------------------------------------ internals
    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                transport = paramiko.Transport(client)
                transport.add_server_key(self.host_key)
                interface = _Interface(self)
                transport.start_server(server=interface)
                # The default ServerInterface implementation starts the handler.
                transport.set_subsystem_handler(
                    "sftp", paramiko.SFTPServer, JailedSFTPServer, root=str(self.fs_root)
                )
                self._transports.append(transport)
                self.connections += 1
                threading.Thread(
                    target=self._accept_channels, args=(transport,), daemon=True
                ).start()
            except BaseException as exc:  # keep serving other clients
                self.error = exc
                try:
                    client.close()
                except OSError:
                    pass

    def _accept_channels(self, transport: paramiko.Transport) -> None:
        while transport.is_active() and not self._stop.is_set():
            try:
                channel = transport.accept(timeout=0.5)
            except Exception:
                return
            if channel is None:
                continue
            chanid = channel.get_id()
            destination = self._pending_forwards.pop(chanid, None)
            if destination is not None:
                threading.Thread(
                    target=self._forward, args=(channel, destination), daemon=True
                ).start()

    @staticmethod
    def _forward(channel: paramiko.Channel, destination: tuple[str, int]) -> None:
        upstream = None
        try:
            upstream = socket.create_connection(destination, timeout=8)
            while True:
                readable, _, _ = select.select([channel, upstream], [], [], 5)
                if not readable:
                    if channel.closed:
                        break
                    continue
                if channel in readable:
                    data = channel.recv(65536)
                    if not data:
                        break
                    upstream.sendall(data)
                if upstream in readable:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    channel.sendall(data)
        except OSError:
            pass
        finally:
            try:
                if upstream is not None:
                    upstream.close()
            except OSError:
                pass
            try:
                channel.close()
            except Exception:
                pass

    def _exec_env(self) -> dict[str, str]:
        environment = dict(os.environ)
        environment.update(self.env)
        return environment

    def _start_exec(self, channel: paramiko.Channel, command: str) -> None:
        self.commands.append(command)

        def run() -> None:
            proc = subprocess.Popen(
                command,
                shell=True,
                cwd=str(self.cwd),
                env=self._exec_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self._procs.append(proc)
            try:
                stdout, stderr = proc.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()
            try:
                if stdout:
                    channel.sendall(stdout)
                if stderr:
                    channel.sendall_stderr(stderr)
                channel.send_exit_status(int(proc.returncode or 0))
            except Exception:
                pass
            finally:
                try:
                    channel.close()
                except Exception:
                    pass

        threading.Thread(target=run, daemon=True).start()


def generate_host_key() -> paramiko.RSAKey:
    return paramiko.RSAKey.generate(2048)


def public_key_text(key: paramiko.PKey) -> str:
    return f"{key.get_name()} {key.get_base64()}"


def wait_for_port(port: int, *, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as probe:
            probe.settimeout(0.2)
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.05)
    raise AssertionError(f"nothing is listening on 127.0.0.1:{port}")


def shell_join(parts: list[str]) -> str:
    return " ".join(shlex.quote(str(part)) for part in parts)
