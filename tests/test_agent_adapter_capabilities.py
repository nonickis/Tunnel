"""Version-aware 3x-ui and Auto-Picker adapter capabilities.

These use real HTTP fixtures (SIMULATED panels), not a production panel.  The
point is that the adapter declares what it has actually been verified against
instead of assuming every version behaves the same.
"""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent.autopicker import AutoPickerAdapter
from agent.xui import (
    XUI_CAPABILITY_RANGES,
    XUIAdapter,
    capabilities_for,
    parse_version,
)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class Panel:
    def __init__(self, routes: dict[str, tuple[int, object]]) -> None:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                status, payload = outer.routes.get(
                    self.path.split("?", 1)[0], (404, {"detail": "missing"})
                )
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.routes = routes
        self.port = free_port()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(2)


@pytest.mark.parametrize(
    "version,known,supported",
    [
        ("3.11.0", True, True),
        ("3.0.4", True, True),
        ("v3.11", True, True),
        ("2.9.0", True, False),
        ("", False, False),
        ("unknown-build", False, False),
    ],
)
def test_capability_ranges_are_declared_not_guessed(version, known, supported):
    capabilities = capabilities_for(version)
    assert capabilities.known is known
    assert capabilities.supported is supported
    if supported:
        assert "client_uuid" in capabilities.capabilities
    assert XUI_CAPABILITY_RANGES


def test_parse_version_handles_common_panel_formats():
    assert parse_version("3.11.0") == (3, 11, 0)
    assert parse_version("v3.11") == (3, 11)
    assert parse_version("panel 3.1.2 build 9") == (3, 1, 2)
    assert parse_version("") is None


def test_status_reports_supported_version_and_unknown_version():
    supported = Panel({"/panel/api/inbounds/list": (200, {"obj": [], "version": "3.12.1"})})
    unknown = Panel({"/panel/api/inbounds/list": (200, {"obj": []})})
    try:
        status = XUIAdapter(supported.url, token="t").status()
        assert status["capabilities"]["supported"] is True
        assert status["capabilities"]["known"] is True

        status = XUIAdapter(unknown.url, token="t").status()
        assert status["available"] is True
        assert status["capabilities"]["known"] is False
        assert status["capabilities"]["supported"] is False
        assert status["capabilities"]["reason"] == "unknown version"
    finally:
        supported.close()
        unknown.close()


def test_autopicker_version_probe_is_honest_about_older_builds():
    current = Panel(
        {
            "/health": (200, {"status": "ok"}),
            "/admin/api/overview": (200, {"users": 1}),
            "/admin/api/version": (200, {"version": "1.4.0"}),
        }
    )
    older = Panel(
        {
            "/health": (200, {"status": "ok"}),
            "/admin/api/overview": (200, {"users": 1}),
        }
    )
    try:
        status = AutoPickerAdapter(current.url, token="t").status()
        assert status["api_version"] == "1.4.0"
        assert status["api_compatible"] is True

        status = AutoPickerAdapter(older.url, token="t").status()
        assert status["available"] is True
        assert status["api_version"] == ""
        assert status["api_compatible"] is None
    finally:
        current.close()
        older.close()
