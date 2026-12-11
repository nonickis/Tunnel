"""SSH engine shared by Desktop and Android.

``SSHConnection`` is the policy layer: it owns known-host verification, timeouts,
output bounds and connection lifecycle.  ``ParamikoSSHTransport`` is the real
network adapter (desktop, and Android only if Paramiko is packaged there).
``MockSSHTransport`` is deliberately test-only and is never selected by the
application.

Host keys are never disabled.  A first key is TOFU-only with an explicit
``trust_new=True`` confirmation; a changed key raises :class:`HostKeyChanged`
unless the user explicitly replaces the trusted key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shlex
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from .credentials import SSHCredentials
from .errors import (
    HostKeyChanged,
    HostKeyUnknown,
    SSHAuthenticationError,
    SSHCommandError,
    SSHConnectionError,
    SSHTimeout,
)

MAX_OUTPUT_BYTES = 512 * 1024
#: Refuse to move files larger than this in either direction.  The agent
#: archive is a few hundred KiB; a backup is bounded by the agent too.
MAX_TRANSFER_BYTES = 128 * 1024 * 1024


def sha256_fingerprint(key_bytes: bytes) -> str:
    digest = base64.b64encode(hashlib.sha256(key_bytes).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


@dataclass(frozen=True)
class SSHFingerprint:
    host: str
    port: int
    key_type: str
    fingerprint: str


@dataclass(frozen=True)
class SSHOptions:
    connect_timeout: float = 8.0
    command_timeout: float = 30.0
    keepalive: int = 30
    known_hosts_path: Path | None = None
    max_output_bytes: int = MAX_OUTPUT_BYTES


@dataclass(frozen=True)
class SSHConfig:
    host: str
    port: int = 22
    username: str = "root"
    auth_method: str = "password"
    credential_ref: str = ""


@dataclass(frozen=True)
class SSHResult:
    command: str
    exit_status: int
    stdout: str
    stderr: str
    duration_ms: int
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_status == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "exit_status": self.exit_status,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": self.duration_ms,
            "truncated": self.truncated,
        }


class SSHTransport(Protocol):
    def connect(
        self,
        config: SSHConfig,
        credentials: SSHCredentials,
        options: SSHOptions,
        verify_host_key: Callable[[SSHFingerprint], bool],
    ) -> None: ...

    def disconnect(self) -> None: ...

    def is_connected(self) -> bool: ...

    def execute(self, command: str, timeout: float, max_bytes: int) -> SSHResult: ...

    def upload(self, local: Path, remote: str, timeout: float) -> None: ...

    def download(self, remote: str, local: Path, timeout: float) -> None: ...

    def fingerprint(self) -> SSHFingerprint | None: ...

    def open_forward(self, host: str, port: int, timeout: float): ...


class KnownHostsStore:
    """Small JSON known_hosts file with SHA-256 fingerprints only."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def _read(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"version": 1, "hosts": {}}
        except (OSError, ValueError):
            return {"version": 1, "hosts": {}}
        if not isinstance(data, dict) or not isinstance(data.get("hosts"), dict):
            return {"version": 1, "hosts": {}}
        return data

    @staticmethod
    def _key(host: str, port: int) -> str:
        return f"{host.lower()}:{int(port)}"

    def get(self, host: str, port: int) -> SSHFingerprint | None:
        item = self._read()["hosts"].get(self._key(host, port))
        if not isinstance(item, dict):
            return None
        return SSHFingerprint(
            host=str(item.get("host") or host),
            port=int(item.get("port") or port),
            key_type=str(item.get("key_type") or ""),
            fingerprint=str(item.get("sha256") or ""),
        )

    def trust(self, fingerprint: SSHFingerprint) -> None:
        data = self._read()
        data["hosts"][self._key(fingerprint.host, fingerprint.port)] = {
            "host": fingerprint.host,
            "port": fingerprint.port,
            "key_type": fingerprint.key_type,
            "sha256": fingerprint.fingerprint,
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_name(f".{self.path.name}.{uuid.uuid4().hex}.tmp")
        try:
            with temporary.open("w", encoding="utf-8") as handle:
                json.dump(data, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    def forget(self, host: str, port: int) -> None:
        data = self._read()
        data["hosts"].pop(self._key(host, port), None)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


class SSHConnection:
    """Policy layer for one server; reusable transports make reconnect safe."""

    def __init__(
        self,
        config: SSHConfig,
        credentials: SSHCredentials | None = None,
        *,
        options: SSHOptions | None = None,
        known_hosts: KnownHostsStore | None = None,
        transport: SSHTransport | None = None,
    ) -> None:
        self.config = config
        self._credentials = credentials or SSHCredentials()
        self.options = options or SSHOptions()
        self.known_hosts = known_hosts or KnownHostsStore(
            self.options.known_hosts_path or Path("known_hosts.json")
        )
        self.transport = transport or ParamikoSSHTransport()
        self._connected = False
        self._fingerprint: SSHFingerprint | None = None
        self._lock = threading.RLock()

    @property
    def credentials(self) -> SSHCredentials:
        return self._credentials

    def _verify(self, fingerprint: SSHFingerprint, *, trust_new: bool, replace: bool) -> bool:
        known = self.known_hosts.get(fingerprint.host, fingerprint.port)
        if known is None:
            if trust_new:
                self.known_hosts.trust(fingerprint)
                return True
            raise HostKeyUnknown(
                fingerprint.host, fingerprint.port, fingerprint.fingerprint
            )
        if known.fingerprint != fingerprint.fingerprint:
            if replace:
                self.known_hosts.trust(fingerprint)
                return True
            raise HostKeyChanged(
                fingerprint.host,
                fingerprint.port,
                known.fingerprint,
                fingerprint.fingerprint,
            )
        return True

    def connect(
        self,
        *,
        trust_new: bool = False,
        replace_host_key: bool = False,
        credentials: SSHCredentials | None = None,
    ) -> "SSHConnection":
        with self._lock:
            if self._connected and not replace_host_key:
                return self
            if self._connected:
                # Replacing a trusted key needs a fresh handshake: a live
                # session still belongs to the old key.
                self.disconnect()
            material = credentials or self._credentials
            if self.config.auth_method == "password" and not material.password:
                raise SSHAuthenticationError("password is not set")
            if self.config.auth_method == "private_key" and not material.private_key:
                raise SSHAuthenticationError("private key is not set")

            def verifier(fingerprint: SSHFingerprint) -> bool:
                return self._verify(
                    fingerprint, trust_new=trust_new, replace=replace_host_key
                )

            try:
                self.transport.connect(self.config, material, self.options, verifier)
            except (socket.timeout, TimeoutError):
                raise SSHTimeout("SSH connection timed out") from None
            except (HostKeyUnknown, HostKeyChanged):
                raise
            except (SSHAuthenticationError, SSHConnectionError, OSError, TimeoutError):
                raise
            except Exception as exc:  # never include credential material
                raise SSHConnectionError(
                    f"SSH connection failed: {type(exc).__name__}"
                ) from None
            self._connected = True
            self._fingerprint = self.transport.fingerprint()
            return self

    def disconnect(self) -> None:
        with self._lock:
            try:
                self.transport.disconnect()
            finally:
                self._connected = False

    def reconnect(
        self,
        *,
        trust_new: bool = False,
        replace_host_key: bool = False,
        credentials: SSHCredentials | None = None,
    ) -> "SSHConnection":
        self.disconnect()
        return self.connect(
            trust_new=trust_new,
            replace_host_key=replace_host_key,
            credentials=credentials,
        )

    def is_connected(self) -> bool:
        return bool(self._connected and self.transport.is_connected())

    def execute_command(
        self,
        command: str,
        *,
        timeout: float | None = None,
        max_bytes: int | None = None,
    ) -> SSHResult:
        if not self.is_connected():
            raise SSHConnectionError("not connected")
        if not isinstance(command, str) or not command.strip():
            raise SSHCommandError("empty command")
        try:
            return self.transport.execute(
                command,
                timeout or self.options.command_timeout,
                max_bytes or self.options.max_output_bytes,
            )
        except (SSHTimeout, SSHCommandError):
            raise
        except Exception as exc:
            if isinstance(exc, (socket.timeout, TimeoutError)):
                raise SSHTimeout("SSH command timed out") from None
            raise SSHCommandError(f"SSH command failed: {type(exc).__name__}") from None

    def upload_file(self, local: Path | str, remote: str) -> None:
        if not self.is_connected():
            raise SSHConnectionError("not connected")
        source = Path(local)
        try:
            size = source.stat().st_size
        except OSError as exc:
            raise SSHCommandError(
                f"local file is not readable: {type(exc).__name__}"
            ) from None
        if size > MAX_TRANSFER_BYTES:
            raise SSHCommandError("local file exceeds the transfer limit")
        try:
            self.transport.upload(source, remote, self.options.command_timeout)
        except SSHConnectionError:
            raise
        except Exception as exc:  # never include a path or credential in the message
            raise SSHCommandError(f"SFTP upload failed: {type(exc).__name__}") from None

    def download_file(self, remote: str, local: Path | str) -> None:
        if not self.is_connected():
            raise SSHConnectionError("not connected")
        try:
            self.transport.download(remote, Path(local), self.options.command_timeout)
        except SSHConnectionError:
            raise
        except Exception as exc:
            # A missing remote file, a broken channel and a refused write all
            # become one bounded, path-free error.
            raise SSHCommandError(f"SFTP download failed: {type(exc).__name__}") from None

    def open_forward(self, host: str, port: int, *, timeout: float | None = None):
        """Open a direct-tcpip channel, used for the loopback agent API."""
        if not self.is_connected():
            raise SSHConnectionError("not connected")
        opener = getattr(self.transport, "open_forward", None)
        if opener is None:
            raise SSHConnectionError("SSH transport does not support port forwarding")
        return opener(host, port, timeout or self.options.command_timeout)

    def get_server_fingerprint(self) -> SSHFingerprint | None:
        return self._fingerprint or self.transport.fingerprint()

    def get_connection_info(self) -> dict[str, Any]:
        return {
            "host": self.config.host,
            "port": self.config.port,
            "username": self.config.username,
            "auth_method": self.config.auth_method,
            "connected": self.is_connected(),
            "fingerprint": self.get_server_fingerprint().fingerprint
            if self.get_server_fingerprint()
            else "",
            "known_hosts_path": str(self.known_hosts.path),
        }

    def diagnose(self) -> dict[str, Any]:
        """Report exactly which SSH stage fails, without exposing secrets."""
        stages: dict[str, dict[str, Any]] = {}
        def stage(name: str, ok: bool, detail: str = "") -> None:
            stages[name] = {"ok": ok, "detail": detail[:240]}

        already = self.is_connected()
        if already:
            stage("dns", True, "already connected")
            stage("tcp", True, "already connected")
            stage("banner", True, "already connected")
            stage("host_key", True, "already trusted")
            stage("authentication", True, "already connected")
            try:
                result = self.execute_command("true", timeout=min(5.0, self.options.command_timeout))
                stage("command", result.exit_status == 0)
            except Exception as exc:  # noqa: BLE001
                stage("command", False, type(exc).__name__)
            checker = getattr(self.transport, "sftp_check", None)
            if checker is not None:
                try:
                    stage("sftp", bool(checker()))
                except Exception as exc:  # noqa: BLE001
                    stage("sftp", False, type(exc).__name__)
            return {
                "ok": all(item["ok"] for item in stages.values()),
                "stages": stages,
                "fingerprint": self.get_server_fingerprint().fingerprint if self.get_server_fingerprint() else "",
            }

        try:
            socket.getaddrinfo(self.config.host, self.config.port, type=socket.SOCK_STREAM)
            stage("dns", True)
        except OSError as exc:
            stage("dns", False, type(exc).__name__)
            return {"ok": False, "stages": stages, "fingerprint": ""}
        sock = None
        try:
            sock = socket.create_connection(
                (self.config.host, self.config.port), timeout=self.options.connect_timeout
            )
            stage("tcp", True)
            sock.settimeout(min(3.0, self.options.connect_timeout))
            banner = sock.recv(255)
            stage("banner", bool(banner), banner.decode("latin-1", "replace").strip()[:80])
        except OSError as exc:
            stage("tcp", False, type(exc).__name__)
            return {"ok": False, "stages": stages, "fingerprint": ""}
        finally:
            if sock is not None:
                sock.close()
        try:
            self.connect()
            stage("host_key", True, self.get_server_fingerprint().fingerprint if self.get_server_fingerprint() else "")
            stage("authentication", True)
        except (HostKeyUnknown, HostKeyChanged) as exc:
            stage("host_key", False, type(exc).__name__)
            return {"ok": False, "stages": stages, "fingerprint": ""}
        except SSHAuthenticationError as exc:
            stage("host_key", True)
            stage("authentication", False, type(exc).__name__)
            return {"ok": False, "stages": stages, "fingerprint": ""}
        except Exception as exc:  # noqa: BLE001 - safe type only
            stage("authentication", False, type(exc).__name__)
            return {"ok": False, "stages": stages, "fingerprint": ""}
        try:
            result = self.execute_command("true", timeout=min(5.0, self.options.command_timeout))
            stage("command", result.exit_status == 0)
        except Exception as exc:  # noqa: BLE001
            stage("command", False, type(exc).__name__)
        checker = getattr(self.transport, "sftp_check", None)
        if checker is None:
            stage("sftp", False, "not supported by transport")
        else:
            try:
                stage("sftp", bool(checker()))
            except Exception as exc:  # noqa: BLE001
                stage("sftp", False, type(exc).__name__)
        return {
            "ok": all(item["ok"] for item in stages.values()),
            "stages": stages,
            "fingerprint": self.get_server_fingerprint().fingerprint if self.get_server_fingerprint() else "",
        }


def _load_private_key(paramiko: Any, credentials: SSHCredentials) -> Any:
    """Load RSA/Ed25519/ECDSA key material without writing it to disk."""
    import io

    last: BaseException | None = None
    for key_type in (
        paramiko.Ed25519Key,
        paramiko.ECDSAKey,
        paramiko.RSAKey,
    ):
        try:
            return key_type.from_private_key(
                io.StringIO(credentials.private_key),
                password=credentials.passphrase or None,
            )
        except Exception as exc:  # try the next supported key type
            last = exc
    raise ValueError(
        f"unsupported or invalid private key ({type(last).__name__ if last else 'unknown'})"
    )


def quote_argument(value: str) -> str:
    """Quote one user value for a fixed POSIX command; never build ad-hoc shells."""
    return shlex.quote(str(value))


class ParamikoSSHTransport:
    """Real SSH adapter; Paramiko is optional at import time.

    Android packaging must verify that Paramiko/cryptography wheels are available
    for the selected ABI.  The shared engine does not fall back to a fake
    transport when the package is missing: it reports that clearly.
    """

    def __init__(self) -> None:
        self._client: Any = None
        self._fingerprint: SSHFingerprint | None = None

    @staticmethod
    def _paramiko() -> Any:
        try:
            import paramiko  # type: ignore
        except ImportError as exc:
            raise SSHConnectionError(
                "Paramiko is not available in this build; install the ssh extra"
            ) from exc
        return paramiko

    def connect(
        self,
        config: SSHConfig,
        credentials: SSHCredentials,
        options: SSHOptions,
        verify_host_key: Callable[[SSHFingerprint], bool],
    ) -> None:
        paramiko = self._paramiko()
        sock = None
        transport = None
        try:
            sock = socket.create_connection(
                (config.host, config.port), timeout=options.connect_timeout
            )
            transport = paramiko.Transport(sock)
            transport.start_client(timeout=options.connect_timeout)
            key = transport.get_remote_server_key()
            fingerprint = SSHFingerprint(
                host=config.host,
                port=config.port,
                key_type=key.get_name(),
                fingerprint=sha256_fingerprint(key.asbytes()),
            )
            if not verify_host_key(fingerprint):
                raise SSHConnectionError("host key was not accepted")
            if config.auth_method == "password":
                try:
                    transport.auth_password(config.username, credentials.password)
                except paramiko.AuthenticationException:
                    raise SSHAuthenticationError("SSH authentication failed") from None
            elif config.auth_method == "private_key":
                try:
                    key_obj = _load_private_key(paramiko, credentials)
                except Exception as exc:
                    raise SSHAuthenticationError(
                        f"invalid private key: {type(exc).__name__}"
                    ) from None
                try:
                    transport.auth_publickey(config.username, key_obj)
                except paramiko.AuthenticationException:
                    raise SSHAuthenticationError("SSH authentication failed") from None
            elif config.auth_method == "agent":
                agent = paramiko.Agent()
                keys = agent.get_keys()
                for agent_key in keys:
                    try:
                        transport.auth_publickey(config.username, agent_key)
                        break
                    except Exception:
                        continue
                if not transport.is_authenticated():
                    raise SSHAuthenticationError("SSH agent has no accepted key")
            else:
                raise SSHAuthenticationError("unsupported SSH auth method")
            if not transport.is_authenticated():
                raise SSHAuthenticationError("SSH authentication failed")
            if options.keepalive:
                transport.set_keepalive(options.keepalive)
            self._client = transport
            self._fingerprint = fingerprint
        except Exception:
            if transport is not None:
                transport.close()
            elif sock is not None:
                sock.close()
            raise

    def disconnect(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None

    def is_connected(self) -> bool:
        return bool(self._client is not None and self._client.is_active())

    def fingerprint(self) -> SSHFingerprint | None:
        return self._fingerprint

    def execute(self, command: str, timeout: float, max_bytes: int) -> SSHResult:
        if self._client is None:
            raise SSHConnectionError("not connected")
        started = time.monotonic()
        channel = self._client.open_session(timeout=timeout)
        channel.settimeout(timeout)
        try:
            channel.exec_command(command)
            stdout = b""
            stderr = b""
            truncated = False
            deadline = started + timeout
            while True:
                while channel.recv_ready():
                    chunk = channel.recv(65536)
                    if len(stdout) + len(chunk) > max_bytes:
                        stdout += chunk[: max(0, max_bytes - len(stdout))]
                        truncated = True
                    else:
                        stdout += chunk
                while channel.recv_stderr_ready():
                    chunk = channel.recv_stderr(65536)
                    if len(stderr) + len(chunk) > max_bytes:
                        stderr += chunk[: max(0, max_bytes - len(stderr))]
                        truncated = True
                    else:
                        stderr += chunk
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    break
                if time.monotonic() > deadline:
                    raise SSHTimeout("SSH command timed out")
                if channel.closed:
                    break
                time.sleep(0.01)
            status = channel.recv_exit_status()
            return SSHResult(
                command=command,
                exit_status=status,
                stdout=stdout.decode("utf-8", "replace"),
                stderr=stderr.decode("utf-8", "replace"),
                duration_ms=int((time.monotonic() - started) * 1000),
                truncated=truncated,
            )
        except Exception:
            try:
                channel.close()
            except Exception:
                pass
            raise

    def upload(self, local: Path, remote: str, timeout: float) -> None:
        if self._client is None:
            raise SSHConnectionError("not connected")
        sftp = self._client.open_sftp_client()
        try:
            sftp.get_channel().settimeout(timeout)
            sftp.put(str(local), remote)
        finally:
            sftp.close()

    def download(self, remote: str, local: Path, timeout: float) -> None:
        if self._client is None:
            raise SSHConnectionError("not connected")
        sftp = self._client.open_sftp_client()
        try:
            sftp.get_channel().settimeout(timeout)
            # Refuse an unbounded read before writing anything to disk.
            if sftp.stat(remote).st_size > MAX_TRANSFER_BYTES:
                raise SSHCommandError("remote file exceeds the transfer limit")
            local.parent.mkdir(parents=True, exist_ok=True)
            sftp.get(remote, str(local))
        finally:
            sftp.close()

    def open_forward(self, host: str, port: int, timeout: float):
        if self._client is None:
            raise SSHConnectionError("not connected")
        return self._client.open_channel(
            "direct-tcpip",
            (host, int(port)),
            ("127.0.0.1", 0),
            timeout=timeout,
        )

    def sftp_check(self) -> bool:
        if self._client is None:
            return False
        sftp = self._client.open_sftp_client()
        sftp.close()
        return True


class MockSSHTransport:
    """Deterministic transport for registry/discovery/agent tests.

    It records uploaded bytes and returns pre-programmed output.  It is not
    registered by the application factory.
    """

    def __init__(
        self,
        *,
        host_key: bytes = b"mock-host-key",
        password: str = "secret",
        commands: dict[str, str] | None = None,
        fail_command: str | None = None,
        files: dict[str, bytes] | None = None,
        delay: float = 0.0,
        exit_codes: dict[str, int] | None = None,
        default_exit: int = 0,
    ) -> None:
        self.host_key = host_key
        self.password = password
        self.commands = dict(commands or {})
        self.fail_command = fail_command
        self.files = dict(files or {})
        self.uploads: dict[str, bytes] = {}
        self.commands_run: list[str] = []
        self.delay = delay
        self.exit_codes = dict(exit_codes or {})
        self.default_exit = default_exit
        self._connected = False
        self._fingerprint: SSHFingerprint | None = None

    def connect(self, config, credentials, options, verify_host_key) -> None:
        fingerprint = SSHFingerprint(
            config.host,
            config.port,
            "ssh-ed25519",
            sha256_fingerprint(self.host_key),
        )
        verify_host_key(fingerprint)
        if config.auth_method == "password" and credentials.password != self.password:
            raise SSHAuthenticationError("SSH authentication failed")
        if config.auth_method == "private_key" and not credentials.private_key:
            raise SSHAuthenticationError("private key is not set")
        if self.delay:
            time.sleep(self.delay)
        self._connected = True
        self._fingerprint = fingerprint

    def disconnect(self) -> None:
        self._connected = False

    def is_connected(self) -> bool:
        return self._connected

    def fingerprint(self) -> SSHFingerprint | None:
        return self._fingerprint

    def execute(self, command: str, timeout: float, max_bytes: int) -> SSHResult:
        if not self._connected:
            raise SSHConnectionError("not connected")
        self.commands_run.append(command)
        if self.fail_command and self.fail_command in command:
            raise SSHCommandError("mock command failure")
        matches = [
            (prefix, output)
            for prefix, output in self.commands.items()
            if command == prefix or command.startswith(prefix)
        ]
        if matches:
            # Longest prefix wins: "hostname -I" is not "hostname".
            prefix, output = max(matches, key=lambda item: len(item[0]))
            status = next(
                (
                    code
                    for candidate, code in sorted(
                        self.exit_codes.items(), key=lambda item: len(item[0]), reverse=True
                    )
                    if command == candidate or command.startswith(candidate)
                ),
                self.default_exit,
            )
            data = output.encode()
            truncated = len(data) > max_bytes
            return SSHResult(
                command=command,
                exit_status=status,
                stdout=data[:max_bytes].decode("utf-8", "replace"),
                stderr="",
                duration_ms=1,
                truncated=truncated,
            )
        status = next(
            (
                code
                for prefix, code in sorted(
                    self.exit_codes.items(), key=lambda item: len(item[0]), reverse=True
                )
                if command == prefix or command.startswith(prefix)
            ),
            self.default_exit,
        )
        return SSHResult(command=command, exit_status=status, stdout="", stderr="", duration_ms=1)

    def upload(self, local: Path, remote: str, timeout: float) -> None:
        if not self._connected:
            raise SSHConnectionError("not connected")
        self.uploads[remote] = local.read_bytes()

    def download(self, remote: str, local: Path, timeout: float) -> None:
        if not self._connected:
            raise SSHConnectionError("not connected")
        if remote not in self.files:
            raise SSHCommandError("remote file not found")
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_bytes(self.files[remote])


__all__ = [
    "MAX_OUTPUT_BYTES",
    "KnownHostsStore",
    "MockSSHTransport",
    "ParamikoSSHTransport",
    "SSHConfig",
    "SSHConnection",
    "SSHCredentials",
    "SSHFingerprint",
    "SSHOptions",
    "SSHResult",
    "SSHTransport",
    "quote_argument",
    "sha256_fingerprint",
]
