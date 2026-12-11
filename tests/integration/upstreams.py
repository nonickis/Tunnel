"""SIMULATED upstream APIs for integration tests.

These are real HTTP servers with realistic payloads, but they are **not** 3x-ui
or Cloudflare Auto-Picker.  Every test that uses them says so explicitly; a
result produced here proves adapter/agent/dashboard wiring, not panel support.
"""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def xui_inbound_payload() -> dict[str, Any]:
    settings = {
        "clients": [
            {
                "id": "11111111-1111-1111-1111-111111111111",
                "email": "alice",
                "enable": True,
                "totalGB": 10,
                "expiryTime": 1893456000000,
                "subId": "sub-alice",
            },
            {
                "id": "22222222-2222-2222-2222-222222222222",
                "email": "bob",
                "enable": False,
                "expiryTime": 0,
            },
        ]
    }
    return {
        "version": "3.11.4",
        "obj": {
            "inbounds": [
                {
                    "id": 7,
                    "remark": "edge-xhttp",
                    "protocol": "vless",
                    "port": 443,
                    "enable": True,
                    "settings": json.dumps(settings),
                    "streamSettings": json.dumps({"network": "xhttp", "security": "tls"}),
                }
            ]
        }
    }


def autopicker_routes() -> dict[str, tuple[int, Any]]:
    return {
        "/health": (200, {"status": "ok"}),
        "/admin/api/version": (200, {"version": "1.4.0"}),
        "/admin/api/overview": (200, {"users": 2, "active_nodes": 3}),
        "/admin/api/users": (
            200,
            {
                "users": [
                    {"id": "dev-1", "display_name": "phone", "status": "active", "scan_count": 4},
                    {"id": "dev-2", "display_name": "laptop", "status": "idle", "scan_count": 1},
                ]
            },
        ),
        "/admin/api/nodes": (
            200,
            {
                "nodes": [
                    {"user_id": "dev-1", "transport": "xhttp", "ip": "198.51.100.10", "status": "active"},
                    {"user_id": "dev-1", "transport": "ws", "ip": "198.51.100.11", "status": "active"},
                    {"user_id": "dev-2", "transport": "xhttp", "ip": "198.51.100.12", "status": "idle"},
                ]
            },
        ),
        "/admin/api/scans": (
            200,
            {
                "scans": [
                    {
                        "id": 1,
                        "user_id": "dev-1",
                        "tested": 10,
                        "found": 3,
                        "uploaded": 2,
                        "started_at": "2026-12-01T10:00:00Z",
                        "finished_at": "2026-12-01T10:02:00Z",
                    }
                ]
            },
        ),
    }


class _ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class SimulatedUpstream:
    """Mutable, header-authenticated JSON server (SIMULATED, not a real panel)."""

    def __init__(
        self,
        routes: dict[str, tuple[int, Any]],
        *,
        required_header: tuple[str, str] | None = None,
        public_paths: tuple[str, ...] = ("/health",),
        port: int | None = None,
    ) -> None:
        self.routes = dict(routes)
        self.required_header = required_header
        self.public_paths = set(public_paths)
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "SimulatedUpstream/1"
            sys_version = ""

            def do_GET(self):  # noqa: N802
                path = self.path.split("?", 1)[0]
                with outer.lock:
                    if (
                        outer.required_header
                        and path not in outer.public_paths
                        and self.headers.get(outer.required_header[0])
                        != outer.required_header[1]
                    ):
                        self._send(401, {"detail": "unauthorized"})
                        return
                    status, payload = outer.routes.get(path, (404, {"detail": "missing"}))
                self._send(status, payload)

            def _send(self, status: int, payload: Any) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *_args):
                pass

        self.port = int(port or free_port())
        self.httpd = _ReusableHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "SimulatedUpstream":
        self.thread.start()
        return self

    def set_route(self, path: str, status: int, payload: Any) -> None:
        with self.lock:
            self.routes[path] = (status, payload)

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(3)

    def __enter__(self) -> "SimulatedUpstream":
        return self.start()

    def __exit__(self, *_exc: Any) -> None:
        self.close()
