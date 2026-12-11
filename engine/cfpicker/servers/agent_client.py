"""Client for the installed loopback agent.

Production uses a direct-tcpip SSH channel to ``127.0.0.1:8765``.  The agent
never opens a public port.  A small HTTP transport is also available for local
integration tests and for a future explicitly configured TLS endpoint.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from ..secure_store import SecureStoreError, load_payload, save_payload
from .errors import SSHConnectionError
from .ssh import SSHConnection


class AgentAPIError(RuntimeError):
    def __init__(self, message: str, *, status: int = 0, kind: str = "api") -> None:
        super().__init__(message)
        self.status = status
        self.kind = kind


class AgentTransport(Protocol):
    def request(
        self, method: str, path: str, body: dict[str, Any] | None, timeout: float
    ) -> tuple[int, dict[str, Any]]: ...


def agent_token_path(server_dir: Path | str) -> Path:
    return Path(server_dir) / "agent_credentials.enc"


def save_agent_token(server_dir: Path | str, token: str, *, endpoint: str = "127.0.0.1:8765") -> None:
    if not token:
        raise ValueError("agent token must not be empty")
    save_payload(agent_token_path(server_dir), {"token": token, "endpoint": endpoint})


def load_agent_token(server_dir: Path | str) -> dict[str, str]:
    try:
        return load_payload(agent_token_path(server_dir))
    except SecureStoreError as exc:
        raise AgentAPIError("cannot read agent credential", kind="credential") from exc


class HTTPAgentTransport:
    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: float = 8.0,
        allow_remote: bool = False,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise AgentAPIError("invalid agent base URL", kind="config")
        if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "::1", "localhost"} and not allow_remote:
            raise AgentAPIError("plain HTTP agent endpoint must be loopback", kind="config")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(
        self, method: str, path: str, body: dict[str, Any] | None, timeout: float
    ) -> tuple[int, dict[str, Any]]:
        data = None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
            "User-Agent": "CloudflarePicker-Desktop/1.1",
        }
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.base_url + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout or self.timeout) as response:
                raw = response.read(4 * 1024 * 1024 + 1)
                if len(raw) > 4 * 1024 * 1024:
                    raise AgentAPIError("agent response is too large", kind="format")
                payload = json.loads(raw.decode("utf-8"))
                return int(response.status), payload if isinstance(payload, dict) else {}
        except urllib.error.HTTPError as exc:
            try:
                payload = json.loads(exc.read(65536).decode("utf-8"))
            except (ValueError, OSError):
                payload = {}
            return int(exc.code), payload if isinstance(payload, dict) else {}
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AgentAPIError(
                f"agent unavailable: {type(exc).__name__}", kind="network"
            ) from None
        except ValueError:
            raise AgentAPIError("agent returned non-JSON", kind="format") from None


class SSHAgentTransport:
    """HTTP/1.1 over a Paramiko direct-tcpip channel."""

    def __init__(
        self,
        connection: SSHConnection,
        token: str,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
    ) -> None:
        self.connection = connection
        self.token = token
        self.host = host
        self.port = int(port)

    def request(
        self, method: str, path: str, body: dict[str, Any] | None, timeout: float
    ) -> tuple[int, dict[str, Any]]:
        if not self.connection.is_connected():
            raise AgentAPIError("SSH connection is not open", kind="ssh")
        raw_body = b""
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
        lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {self.host}:{self.port}",
            "Accept: application/json",
            "Connection: close",
            f"Authorization: Bearer {self.token}",
            "User-Agent: CloudflarePicker-Desktop/1.1",
        ]
        if body is not None:
            lines.append("Content-Type: application/json")
        lines.append(f"Content-Length: {len(raw_body)}")
        request = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + raw_body
        channel = None
        last_error: BaseException | None = None
        # A direct-tcpip channel can be refused transiently while sshd is busy
        # (observed on an emulated aarch64 host); one immediate retry turns
        # that into a normal request instead of an untyped SSHException.
        for attempt in range(2):
            try:
                channel = self.connection.open_forward(
                    self.host, self.port, timeout=timeout
                )
                break
            except Exception as exc:  # noqa: BLE001 - normalised below
                last_error = exc
                if attempt == 0 and self.connection.is_connected():
                    time.sleep(0.2)
                    continue
                break
        if channel is None:
            raise AgentAPIError(
                f"agent tunnel could not be opened: {type(last_error).__name__}",
                kind="network",
            ) from None
        try:
            channel.sendall(request)
            file = channel.makefile("rb")
            status_line = file.readline(1024).decode("latin-1").strip()
            if not status_line.startswith("HTTP/"):
                raise AgentAPIError("agent returned a malformed HTTP response", kind="format")
            parts = status_line.split()
            status = int(parts[1]) if len(parts) > 1 else 0
            headers: dict[str, str] = {}
            while True:
                line = file.readline(8192)
                if not line or line in {b"\r\n", b"\n"}:
                    break
                key, _, value = line.decode("latin-1").partition(":")
                headers[key.strip().lower()] = value.strip()
            length = int(headers.get("content-length", "0") or 0)
            raw = file.read(max(0, min(length, 4 * 1024 * 1024)))
            try:
                payload = json.loads(raw.decode("utf-8")) if raw else {}
            except ValueError:
                raise AgentAPIError("agent returned non-JSON", kind="format") from None
            return status, payload if isinstance(payload, dict) else {}
        except (OSError, EOFError) as exc:
            raise AgentAPIError(
                f"agent tunnel failed: {type(exc).__name__}", kind="network"
            ) from None
        finally:
            try:
                channel.close()
            except Exception:
                pass


class AgentClient:
    def __init__(self, transport: AgentTransport, *, timeout: float = 30.0) -> None:
        self._transport = transport
        self.timeout = timeout

    def __repr__(self) -> str:
        return "AgentClient(<transport>)"

    def _request(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        status, payload = self._transport.request(method, path, body, self.timeout)
        if status < 200 or status >= 300:
            detail = str(payload.get("detail") or "agent request failed")
            kind = str(payload.get("error_kind") or "http")
            raise AgentAPIError(detail, status=status, kind=kind)
        return payload

    def get(self, path: str) -> dict[str, Any]:
        return self._request("GET", path)

    def post(self, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._request("POST", path, body or {})

    def health(self) -> dict[str, Any]:
        return self.get("/health")

    def system(self) -> dict[str, Any]:
        return self.get("/api/v1/system")

    def services(self) -> dict[str, Any]:
        return self.get("/api/v1/services")

    def xui_status(self) -> dict[str, Any]:
        return self.get("/api/v1/xui/status")

    def xui_inbounds(self) -> dict[str, Any]:
        return self.get("/api/v1/xui/inbounds")

    def xui_clients(self) -> dict[str, Any]:
        return self.get("/api/v1/xui/clients")

    def xui_connections(self) -> dict[str, Any]:
        return self.get("/api/v1/xui/connections")

    def xui_capabilities(self) -> dict[str, Any]:
        return self.get("/api/v1/xui/capabilities")

    def autopicker_status(self) -> dict[str, Any]:
        return self.get("/api/v1/autopicker/status")

    def autopicker_devices(self) -> dict[str, Any]:
        return self.get("/api/v1/autopicker/devices")

    def autopicker_pools(self) -> dict[str, Any]:
        return self.get("/api/v1/autopicker/pools")

    def autopicker_history(self) -> dict[str, Any]:
        return self.get("/api/v1/autopicker/history")

    def snapshot(self) -> dict[str, Any]:
        return self.get("/api/v1/autopicker/snapshot")

    def backups(self) -> dict[str, Any]:
        return self.get("/api/v1/backups")

    def create_backup(self, scopes: list[str] | None = None) -> dict[str, Any]:
        return self.post("/api/v1/backups", {"scopes": scopes} if scopes else {})

    def restore_backup(self, backup_id: str) -> dict[str, Any]:
        return self.post(f"/api/v1/backups/{backup_id}/restore", {"confirm": True})

    def operations(self) -> dict[str, Any]:
        return self.get("/api/v1/operations")

    def rotate_token(self) -> dict[str, Any]:
        return self.post("/api/v1/auth/rotate")

    def revoke_token(self) -> dict[str, Any]:
        return self.post("/api/v1/auth/revoke")


def client_for_connection(
    connection: SSHConnection,
    token: str,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    #: An authorised request costs a PBKDF2 verification (about 4 s of CPU on
    #: an emulated aarch64 VM, 5-13 s wall time under load).  8 s produced
    #: spurious "agent unavailable" errors on healthy agents.
    timeout: float = 30.0,
) -> AgentClient:
    return AgentClient(
        SSHAgentTransport(connection, token, host=host, port=port), timeout=timeout
    )


__all__ = [
    "AgentAPIError",
    "AgentClient",
    "AgentTransport",
    "HTTPAgentTransport",
    "SSHAgentTransport",
    "agent_token_path",
    "client_for_connection",
    "load_agent_token",
    "save_agent_token",
]
