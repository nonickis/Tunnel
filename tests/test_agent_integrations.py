from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agent.autopicker import AutoPickerAdapter, AutoPickerError
from agent.xui import XUIAdapter, XUIError


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class FixtureServer:
    def __init__(self, routes: dict[str, tuple[int, object]], *, required_header: tuple[str, str] | None = None):
        self.routes = routes
        self.required_header = required_header
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                path = self.path.split("?", 1)[0]
                if (
                    outer.required_header
                    and path != "/health"
                    and self.headers.get(outer.required_header[0]) != outer.required_header[1]
                ):
                    self.send_response(401)
                    self.end_headers()
                    return
                status, payload = outer.routes.get(path, (404, {"error": "missing"}))
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.port = free_port()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(2)


def inbound(shape: str = "current") -> dict:
    settings = {
        "clients": [
            {"id": "uuid-1", "email": "alice", "enable": True, "totalGB": 10, "subId": "sub-1"},
            {"id": "uuid-2", "email": "bob", "enable": False, "expiryTime": 123},
        ]
    }
    item = {
        "id": 7,
        "remark": "edge",
        "protocol": "vless",
        "port": 443,
        "enable": True,
        "settings": json.dumps(settings),
        "streamSettings": json.dumps({"network": "xhttp", "security": "tls"}),
    }
    if shape == "legacy":
        return {"obj": [item]}
    return {"obj": {"inbounds": [item]}}


def test_xui_current_and_legacy_shapes_are_read_only_and_normalised():
    for shape in ("current", "legacy"):
        fixture = FixtureServer(
            {"/panel/api/inbounds/list": (200, inbound(shape))},
            required_header=("Authorization", "Bearer token"),
        )
        try:
            adapter = XUIAdapter(fixture.url, token="token")
            assert adapter.status()["available"] is True
            assert adapter.inbounds()[0]["network"] == "xhttp"
            clients = adapter.clients()
            assert len(clients) == 2
            assert clients[0]["uuid"] == "uuid-1"
            assert clients[1]["enabled"] is False
            assert "settings" not in clients[0]
        finally:
            fixture.close()


def test_xui_auth_failure_and_malformed_response_are_reported():
    fixture = FixtureServer(
        {"/panel/api/inbounds/list": (200, {"obj": "not-a-list"})},
        required_header=("Authorization", "Bearer token"),
    )
    try:
        adapter = XUIAdapter(fixture.url, token="wrong")
        status = adapter.status()
        assert status["available"] is False
        assert status["error_kind"] == "auth"
        with pytest.raises(XUIError):
            adapter.inbounds()
    finally:
        fixture.close()

    fixture = FixtureServer(
        {"/panel/api/inbounds/list": (200, {"obj": "not-a-list"})},
        required_header=("Authorization", "Bearer token"),
    )
    try:
        adapter = XUIAdapter(fixture.url, token="token")
        assert adapter.inbounds() == []
        assert adapter.clients() == []
    finally:
        fixture.close()


def test_autopicker_snapshot_per_device_and_pool():
    routes = {
        "/health": (200, {"status": "ok"}),
        "/admin/api/overview": (200, {"users": 1, "active_nodes": 2}),
        "/admin/api/users": (
            200,
            {"users": [{"id": "dev-1", "display_name": "phone", "status": "active", "created_at": "now"}]},
        ),
        "/admin/api/nodes": (
            200,
            {
                "nodes": [
                    {"user_id": "dev-1", "transport": "xhttp", "ip": "1.1.1.1", "status": "active"},
                    {"user_id": "dev-1", "transport": "ws", "ip": "8.8.8.8", "status": "active"},
                    {"user_id": "dev-2", "transport": "xhttp", "ip": "9.9.9.9", "status": "active"},
                ]
            },
        ),
        "/admin/api/scans": (
            200,
            {"scans": [{"id": 1, "user_id": "dev-1", "tested": 3, "found": 2, "started_at": "now"}]},
        ),
    }
    fixture = FixtureServer(routes, required_header=("X-Admin-Token", "admin-token"))
    try:
        adapter = AutoPickerAdapter(fixture.url, token="admin-token")
        snapshot = adapter.snapshot()
        assert snapshot["available"] is True
        assert snapshot["devices"][0]["xhttp_nodes"] == 1
        assert snapshot["devices"][0]["ws_nodes"] == 1
        assert snapshot["pools"]["xhttp"][0]["ip"] == "1.1.1.1"
        assert snapshot["history"][0]["found"] == 2
        assert "token" not in json.dumps(snapshot).lower()
        with pytest.raises(AutoPickerError):
            AutoPickerAdapter(fixture.url, token="wrong").devices()
    finally:
        fixture.close()
