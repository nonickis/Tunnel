"""Connection health: prove the tunnel works before reporting ``CONNECTED``.

The probe is a real SOCKS5 handshake against the engine's loopback inbound
followed by an HTTP request, so a started process that cannot reach the
internet is never mistaken for a working tunnel.  Nothing here trusts a port
being open as proof of connectivity.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from .config import DEFAULT_HEALTH_URL


@dataclass(frozen=True)
class HealthResult:
    ok: bool
    latency_ms: float | None = None
    detail: str = ""
    status_code: int | None = None
    checked_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "latency_ms": self.latency_ms,
            "detail": self.detail,
            "status_code": self.status_code,
            "checked_at": self.checked_at,
        }


class HealthCheckError(RuntimeError):
    def __init__(self, message: str, *, kind: str = "health_failed") -> None:
        self.kind = kind
        super().__init__(message)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buffer = b""
    while len(buffer) < size:
        chunk = sock.recv(size - len(buffer))
        if not chunk:
            raise HealthCheckError("SOCKS proxy closed the connection", kind="socks_closed")
        buffer += chunk
    return buffer


def socks5_connect(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    *,
    timeout: float = 5.0,
) -> socket.socket:
    """Open a SOCKS5 tunnel to ``target`` and return the connected socket."""
    sock = socket.create_connection((proxy_host, int(proxy_port)), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2)
        if greeting[0] != 5 or greeting[1] != 0:
            raise HealthCheckError("SOCKS5 proxy refused anonymous auth", kind="socks_auth")
        host_bytes = target_host.encode("idna") if not _is_ip(target_host) else _pack_ip(target_host)
        if _is_ip(target_host):
            request = b"\x05\x01\x00" + (b"\x01" if ":" not in target_host else b"\x04") + host_bytes
        else:
            request = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes
        request += int(target_port).to_bytes(2, "big")
        sock.sendall(request)
        header = _recv_exact(sock, 4)
        if header[1] != 0:
            raise HealthCheckError(
                f"SOCKS5 CONNECT failed with code {header[1]}", kind="socks_connect_failed"
            )
        if header[3] == 0x01:
            _recv_exact(sock, 4)
        elif header[3] == 0x04:
            _recv_exact(sock, 16)
        elif header[3] == 0x03:
            length = _recv_exact(sock, 1)[0]
            _recv_exact(sock, length)
        else:
            raise HealthCheckError("SOCKS5 proxy returned an unknown address type", kind="socks_protocol")
        _recv_exact(sock, 2)
        return sock
    except Exception:
        sock.close()
        raise


def _is_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _pack_ip(host: str) -> bytes:
    import ipaddress

    return ipaddress.ip_address(host).packed


class HealthChecker:
    """HTTP-over-SOCKS probe with a measurable latency."""

    def __init__(
        self,
        *,
        url: str = DEFAULT_HEALTH_URL,
        timeout: float = 5.0,
        expect_substring: str = "",
        verifier: Callable[[str], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.url = url
        self.timeout = float(timeout)
        self.expect_substring = expect_substring
        self._verifier = verifier
        self._clock = clock

    def check(self, proxy_host: str, proxy_port: int) -> HealthResult:
        parts = urlsplit(self.url)
        host = parts.hostname or "www.cloudflare.com"
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        started = self._clock()
        try:
            raw = socks5_connect(
                proxy_host, int(proxy_port), host, port, timeout=self.timeout
            )
        except (OSError, HealthCheckError) as exc:
            return HealthResult(
                ok=False,
                detail=f"{type(exc).__name__}: {exc}"[:200],
                checked_at=time.time(),
            )
        try:
            sock: socket.socket = raw
            if parts.scheme == "https":
                context = ssl.create_default_context()
                sock = context.wrap_socket(raw, server_hostname=host)
            request = (
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CFPickerVPN/1\r\n"
                "Accept: */*\r\nConnection: close\r\n\r\n"
            )
            sock.sendall(request.encode("ascii"))
            payload = b""
            while len(payload) < 16_384:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                payload += chunk
                if b"\r\n\r\n" in payload:
                    break
            latency = (self._clock() - started) * 1000.0
            text = payload.decode("utf-8", "replace")
            status = _status_code(text)
            body = text.split("\r\n\r\n", 1)[-1]
            ok = status is not None and 200 <= status < 400
            detail = "HTTP 200..399 through the tunnel" if ok else f"unexpected response ({status})"
            if ok and self.expect_substring and self.expect_substring not in body:
                ok = False
                detail = "expected marker missing from the response body"
            if ok and self._verifier is not None and not self._verifier(body):
                ok = False
                detail = "the verifier rejected the response body"
            return HealthResult(
                ok=ok,
                latency_ms=round(latency, 1),
                detail=detail,
                status_code=status,
                checked_at=time.time(),
            )
        except (OSError, ssl.SSLError) as exc:
            return HealthResult(
                ok=False, detail=f"{type(exc).__name__}: {exc}"[:200], checked_at=time.time()
            )
        finally:
            try:
                raw.close()
            except OSError:
                pass


def _status_code(response_head: str) -> int | None:
    first = response_head.split("\r\n", 1)[0]
    parts = first.split()
    if len(parts) >= 2 and parts[0].startswith("HTTP/"):
        try:
            return int(parts[1])
        except ValueError:
            return None
    return None


__all__ = ["HealthCheckError", "HealthChecker", "HealthResult", "socks5_connect"]
