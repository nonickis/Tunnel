"""Server check: what exit address does one profile really give?

The probe starts nothing by itself.  It expects a working local SOCKS5 inbound
(the engine's proxy-only mode) and asks a small web service for the address it
sees.  A wrong address or a timeout means the profile does not carry traffic,
even when the core started without an error.
"""

from __future__ import annotations

import socket
import ssl
import time
from typing import Any
from urllib.parse import urlsplit

from .health import socks5_connect

DEFAULT_EXIT_URL = "https://api.ipify.org"


def exit_ip(
    proxy_host: str,
    proxy_port: int,
    *,
    url: str = DEFAULT_EXIT_URL,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """``{"ok", "ip", "latency_ms", "detail"}`` for one SOCKS5 inbound."""
    parts = urlsplit(url)
    host = parts.hostname or "api.ipify.org"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    started = time.monotonic()
    raw: socket.socket | None = None
    try:
        raw = socks5_connect(proxy_host, int(proxy_port), host, port, timeout=timeout)
        sock: socket.socket = raw
        if parts.scheme == "https":
            sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        request = (
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: CFPicker/1\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
        )
        sock.sendall(request.encode("ascii"))
        payload = b""
        while len(payload) < 8_192:
            chunk = sock.recv(2_048)
            if not chunk:
                break
            payload += chunk
        latency = round((time.monotonic() - started) * 1000.0, 1)
        text = payload.decode("utf-8", "replace")
        status_line = text.split("\r\n", 1)[0]
        body = text.split("\r\n\r\n", 1)[-1].strip()
        code = status_line.split()[1] if len(status_line.split()) > 1 else ""
        if not code.isdigit() or not 200 <= int(code) < 400:
            return {
                "ok": False,
                "ip": "",
                "latency_ms": latency,
                "detail": f"ответ {code or '?'}",
            }
        if not body or len(body) > 64:
            return {"ok": False, "ip": "", "latency_ms": latency, "detail": "пустой ответ"}
        return {"ok": True, "ip": body, "latency_ms": latency, "detail": ""}
    except (OSError, ssl.SSLError) as exc:
        return {
            "ok": False,
            "ip": "",
            "latency_ms": None,
            "detail": f"{type(exc).__name__}: {exc}"[:160],
        }
    finally:
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass


__all__ = ["DEFAULT_EXIT_URL", "exit_ip"]
