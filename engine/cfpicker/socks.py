"""Minimal SOCKS5 client used to run a real HTTP request through Xray.

``curl`` is not guaranteed to exist on Android or on a clean Windows install,
so the Stage 2 verifier speaks SOCKS5 itself.  Only CONNECT (no auth, IPv4 or
domain target) is implemented - exactly what a local Xray SOCKS inbound needs.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass


class SocksError(RuntimeError):
    def __init__(self, stage: str, detail: str = "") -> None:
        super().__init__(f"{stage}: {detail}" if detail else stage)
        self.stage = stage
        self.detail = detail[:300]


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    connect_ms: float
    total_ms: float


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise SocksError("closed", "unexpected EOF")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def negotiate(sock: socket.socket, host: str, port: int) -> None:
    sock.sendall(b"\x05\x01\x00")
    reply = _recv_exact(sock, 2)
    if reply[0] != 0x05 or reply[1] != 0x00:
        raise SocksError("auth", f"unexpected method reply {reply.hex()}")

    try:
        packed = socket.inet_aton(host)
        address = b"\x01" + packed
    except OSError:
        raw = host.encode("idna")
        if len(raw) > 255:
            raise SocksError("address", "hostname too long") from None
        address = b"\x03" + bytes([len(raw)]) + raw

    sock.sendall(b"\x05\x01\x00" + address + port.to_bytes(2, "big"))
    head = _recv_exact(sock, 4)
    if head[0] != 0x05:
        raise SocksError("protocol", f"bad version {head[0]}")
    if head[1] != 0x00:
        raise SocksError("connect", f"reply code {head[1]}")
    atyp = head[3]
    if atyp == 0x01:
        _recv_exact(sock, 4 + 2)
    elif atyp == 0x03:
        length = _recv_exact(sock, 1)[0]
        _recv_exact(sock, length + 2)
    elif atyp == 0x04:
        _recv_exact(sock, 16 + 2)
    else:
        raise SocksError("protocol", f"bad address type {atyp}")


def _read_response(sock: socket.socket, limit: int = 65536) -> tuple[int, dict[str, str], bytes]:
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > limit:
            raise SocksError("http", "header section too large")

    if b"\r\n\r\n" not in data:
        raise SocksError("http", "incomplete headers")
    head, rest = bytes(data).split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        raise SocksError("http", "malformed status line") from None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" in line:
            key, value = line.split(b":", 1)
            headers[key.decode("latin-1").strip().lower()] = value.decode(
                "latin-1"
            ).strip()

    body = bytearray(rest)
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = bytearray(_dechunk(bytes(body), sock, limit))
    else:
        length = headers.get("content-length")
        if length is not None:
            try:
                expected = int(length)
            except ValueError:
                expected = 0
            while len(body) < expected:
                chunk = sock.recv(min(4096, expected - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
        else:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > limit:
                    break
    return status, headers, bytes(body[:limit])


def _dechunk(initial: bytes, sock: socket.socket, limit: int) -> bytes:
    buffer = bytearray(initial)
    out = bytearray()
    while True:
        while b"\r\n" not in buffer:
            chunk = sock.recv(4096)
            if not chunk:
                return bytes(out)
            buffer.extend(chunk)
        line, rest = bytes(buffer).split(b"\r\n", 1)
        buffer = bytearray(rest)
        size = int(line.split(b";")[0], 16)
        if size == 0:
            return bytes(out)
        while len(buffer) < size + 2:
            chunk = sock.recv(4096)
            if not chunk:
                return bytes(out)
            buffer.extend(chunk)
        out.extend(buffer[:size])
        buffer = bytearray(buffer[size + 2 :])
        if len(out) > limit:
            return bytes(out)


def https_get_via_socks(
    proxy_host: str,
    proxy_port: int,
    host: str,
    path: str = "/cdn-cgi/trace",
    timeout: float = 18.0,
    user_agent: str = "CloudflarePicker/0.1.0",
) -> HttpResponse:
    """GET https://<host><path> through the local SOCKS5 proxy."""
    started = time.perf_counter()
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    except OSError as exc:
        raise SocksError("proxy", str(exc)) from exc
    sock.settimeout(timeout)
    try:
        negotiate(sock, host, 443)
        connect_ms = (time.perf_counter() - started) * 1000.0

        context = ssl.create_default_context()
        context.set_alpn_protocols(["http/1.1"])
        try:
            tls = context.wrap_socket(sock, server_hostname=host)
        except ssl.SSLError as exc:
            raise SocksError("tls", str(exc)) from exc

        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {user_agent}\r\n"
            "Accept: */*\r\n"
            "Accept-Language: en-US,en;q=0.9\r\n"
            "Connection: close\r\n\r\n"
        )
        tls.sendall(request.encode("ascii"))

        status, headers, body = _read_response(tls)
        total_ms = (time.perf_counter() - started) * 1000.0
        try:
            tls.close()
        except OSError:
            pass
        return HttpResponse(status, headers, body, connect_ms, total_ms)
    except socket.timeout as exc:
        raise SocksError("timeout", str(exc)) from exc
    finally:
        try:
            sock.close()
        except OSError:
            pass


def parse_trace(body: bytes) -> dict[str, str]:
    text = body.decode("utf-8", "replace")
    trace: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            trace[key.strip()] = value.strip()
    return trace
