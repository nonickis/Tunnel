"""Version-aware capabilities per server, agent HTTP surface and isolation."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent.xui import XUIAdapter
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.registry import ServerRegistry
from cfpicker.servers.service import ServerService


def free_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def inbound(port: int, network: str, security: str, extra: dict | None = None) -> dict:
    stream = {
        "network": network,
        "security": security,
        f"{network}Settings": {"path": f"/{network}", "host": "cdn.example.com"},
    }
    if security == "tls":
        stream["tlsSettings"] = {"serverName": "cdn.example.com", "alpn": ["h2"]}
    if security == "reality":
        stream["realitySettings"] = {
            "serverNames": ["cdn.example.com"],
            "privateKey": "SECRET",
            "shortIds": ["ab"],
            "settings": {"publicKey": "PUB", "fingerprint": "chrome"},
        }
    stream.update(extra or {})
    return {
        "id": port,
        "remark": f"in-{port}",
        "port": port,
        "protocol": "vless",
        "enable": True,
        "settings": json.dumps({"clients": [{"id": f"uuid-{port}", "email": "a", "enable": True}]}),
        "streamSettings": json.dumps(stream),
        "shareAddr": "",
    }


class AgentPanel:
    def __init__(self, routes: dict[str, object]) -> None:
        outer = self
        self.routes = routes
        self.requests: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                path = self.path.split("?", 1)[0]
                outer.requests.append(path)
                payload = outer.routes.get(path, {"success": False, "msg": "missing"})
                body = json.dumps(payload).encode()
                self.send_response(200)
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

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(2)


def test_agent_reports_versions_observed_features_and_lossless_connections():
    panel = AgentPanel(
        {
            "/panel/api/inbounds/list": {
                "success": True,
                "obj": [
                    inbound(443, "xhttp", "tls"),
                    inbound(2053, "ws", "none"),
                    inbound(8443, "tcp", "reality"),
                ],
            },
            "/panel/api/server/status": {
                "success": True,
                "obj": {"xray": {"state": "running", "version": "25.9.11"}, "panelVersion": "3.11.0"},
            },
        }
    )
    try:
        adapter = XUIAdapter(panel.url, token="t")
        caps = adapter.connection_capabilities()
        assert caps["available"] is True
        assert caps["xray_version"] == "25.9.11"
        assert caps["panel_version"] == "3.11.0"
        assert caps["capabilities"]["transports"] == {"tcp": 1, "ws": 1, "xhttp": 1}
        assert caps["capabilities"]["securities"] == {"none": 1, "reality": 1, "tls": 1}

        rows = adapter.inbounds()
        assert all("connection" in row for row in rows)
        xhttp = rows[0]["connection"]
        assert xhttp["params"]["path"] == "/xhttp"
        assert xhttp["params"]["host"] == "cdn.example.com"
        assert xhttp["params"]["sni"] == "cdn.example.com"
        assert xhttp["supported"] is True

        reality = rows[2]["connection"]
        assert "SECRET" not in json.dumps(rows)
        assert reality["params"]["publicKey"] == "PUB"
        assert "realitySettings.privateKey" in reality["omissions"]

        assert adapter.status()["xray_version"] == "25.9.11"
        assert adapter.status()["panel_version"] == "3.11.0"
    finally:
        panel.close()


def test_agent_without_server_status_still_reports_observed_capabilities():
    panel = AgentPanel(
        {"/panel/api/inbounds/list": {"success": True, "obj": [inbound(443, "ws", "tls")]}}
    )
    try:
        adapter = XUIAdapter(panel.url, token="t")
        caps = adapter.connection_capabilities()
        assert caps["available"] is True
        assert caps["xray_version"] == "" and caps["panel_version"] == ""
        assert caps["capabilities"]["transports"] == {"ws": 1}
        assert caps["capabilities"]["known"] is True
    finally:
        panel.close()


def test_agent_connections_refuse_unsupported_transport_instead_of_downgrading():
    raw = inbound(443, "ws", "tls")
    stream = json.loads(raw["streamSettings"])
    stream["network"] = "quantum-tunnel"
    raw["streamSettings"] = json.dumps(stream)
    panel = AgentPanel({"/panel/api/inbounds/list": {"success": True, "obj": [raw]}})
    try:
        adapter = XUIAdapter(panel.url, token="t")
        row = adapter.connections(include_uri=True)[0]
        assert row["connection"]["supported"] is False
        assert row["uri_error"]["kind"] == "unsupported"
        assert "quantum-tunnel" in row["uri_error"]["reason"]
        caps = adapter.connection_capabilities()["capabilities"]
        assert "quantum-tunnel" in caps["unknown"]["transports"]
        assert caps["transports"] == {}
    finally:
        panel.close()


class FakeAgent:
    def __init__(self, payload: dict | Exception) -> None:
        self.payload = payload
        self.calls = 0

    def xui_capabilities(self) -> dict:
        self.calls += 1
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload


def report(transports: dict[str, int], xray_version="25.9.11") -> dict:
    return {
        "available": True,
        "xray_version": xray_version,
        "panel_version": "3.11.0",
        "capabilities": {
            "transports": transports,
            "protocols": {"vless": sum(transports.values())},
            "securities": {"tls": sum(transports.values())},
            "observed_at": "2026-12-06T10:00:00+00:00",
            "known": True,
        },
    }


@pytest.fixture()
def two_servers(tmp_path):
    service = ServerService(ServerRegistry(tmp_path / "servers"))
    server_a = service.add("A", "203.0.113.10", 22, "root", "password", SSHCredentials(password="x"))
    server_b = service.add("B", "203.0.113.11", 22, "root", "password", SSHCredentials(password="x"))
    agents = {
        server_a.server_id: FakeAgent(report({"xhttp": 2, "ws": 1})),
        server_b.server_id: FakeAgent(report({"grpc": 1}, xray_version="24.11.1")),
    }
    service.agent_client = lambda server_id: agents[server_id]  # type: ignore[method-assign]
    return service, server_a, server_b, agents


def test_capabilities_are_isolated_per_server_and_cached(two_servers, tmp_path):
    service, a, b, agents = two_servers
    caps_a = service.xui_capabilities(a.server_id)
    caps_b = service.xui_capabilities(b.server_id)
    assert caps_a["capabilities"]["transports"] == {"xhttp": 2, "ws": 1}
    assert caps_b["capabilities"]["transports"] == {"grpc": 1}
    assert caps_a["xray_version"] == "25.9.11"
    assert caps_b["xray_version"] == "24.11.1"
    assert caps_a["server_id"] == a.server_id and caps_b["server_id"] == b.server_id
    assert caps_a["discovered_at"] and caps_b["discovered_at"]

    # Cache is per server and a fresh read does not call the agent again.
    calls = (agents[a.server_id].calls, agents[b.server_id].calls)
    again = service.xui_capabilities(a.server_id)
    assert again["capabilities"] == caps_a["capabilities"]
    assert agents[a.server_id].calls == calls[0]
    assert agents[b.server_id].calls == calls[1]

    cache_a = tmp_path / "servers" / a.server_id / "xui_capabilities.json"
    cache_b = tmp_path / "servers" / b.server_id / "xui_capabilities.json"
    assert cache_a.is_file() and cache_b.is_file()
    assert json.loads(cache_a.read_text())["capabilities"]["transports"] == {"xhttp": 2, "ws": 1}
    assert json.loads(cache_b.read_text())["capabilities"]["transports"] == {"grpc": 1}


def test_failed_refresh_keeps_last_capabilities_and_marks_them_stale(two_servers):
    service, a, b, agents = two_servers
    first = service.xui_capabilities(a.server_id)
    agents[a.server_id] = FakeAgent(RuntimeError("panel down"))
    stale = service.xui_capabilities(a.server_id, refresh=True)
    assert stale["stale"] is True
    assert stale["capabilities"] == first["capabilities"]
    assert stale["discovered_at"] == first["discovered_at"]
    assert "panel" not in stale["error"] or "down" in stale["error"]
    # B is unaffected by A's failure.
    assert service.xui_capabilities(b.server_id)["stale"] is False


def test_capabilities_before_any_success_are_unknown_not_empty(two_servers):
    service, a, _b, agents = two_servers
    agents[a.server_id] = FakeAgent(TimeoutError("slow panel"))
    result = service.xui_capabilities(a.server_id)
    assert result["available"] is False
    assert result["stale"] is True
    assert result["capabilities"] == {}
    assert result["error_kind"] == "timeout"
    assert result["discovered_at"] == ""
