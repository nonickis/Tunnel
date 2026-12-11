from __future__ import annotations

import json
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from agent.app import create_server
from agent.config import AgentConfig
from agent.security import new_token


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class Runtime:
    def __init__(self, tmp_path: Path) -> None:
        self.token = new_token()
        self.config = AgentConfig(
            server_id="a" * 32,
            port=free_port(),
            data_dir=tmp_path / "data",
            backup_dir=tmp_path / "backups",
            config_path=tmp_path / "config" / "config.json",
        )
        self.config.set_token(self.token)
        self.server = create_server(self.config)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.config.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)

    def request(self, method: str, path: str, body: dict | None = None, token: str | None = None):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if token is not False:
            headers["Authorization"] = f"Bearer {token or self.token}"
        request = urllib.request.Request(
            self.url + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())


@pytest.fixture
def runtime(tmp_path):
    item = Runtime(tmp_path)
    try:
        yield item
    finally:
        item.close()


def test_health_is_public_but_system_requires_bearer(runtime):
    status, body = runtime.request("GET", "/health", token=False)
    assert status == 200
    assert body["status"] == "ok"
    assert body["agent_version"]

    status, body = runtime.request("GET", "/api/v1/system", token=False)
    assert status == 401
    assert "system" not in body

    status, body = runtime.request("GET", "/api/v1/system", token="wrong")
    assert status == 401

    status, body = runtime.request("GET", "/api/v1/system")
    assert status == 200
    assert body["server_id"] == "a" * 32
    assert body["system"]["hostname"]


def test_rotation_revokes_old_token(runtime):
    status, body = runtime.request("POST", "/api/v1/auth/rotate", {})
    assert status == 200
    new = body["token"]
    assert new != runtime.token
    assert runtime.request("GET", "/api/v1/system")[0] == 401
    assert runtime.request("GET", "/api/v1/system", token=new)[0] == 200


def test_revoke_and_oversized_body(runtime):
    runtime.config.max_body_bytes = 80
    runtime.server.config.max_body_bytes = 80
    status, _ = runtime.request("POST", "/api/v1/backups", {"payload": "x" * 200})
    assert status == 413
    status, body = runtime.request("POST", "/api/v1/auth/revoke", {})
    assert status == 200 and body["status"] == "revoked"
    assert runtime.request("GET", "/api/v1/system")[0] == 401


class FakeXUI:
    def status(self):
        return {"available": True, "version": "3.11", "inbound_count": 1, "error": ""}

    def inbounds(self):
        return [{"inbound_id": 1, "remark": "edge", "protocol": "vless", "client_count": 1}]

    def clients(self):
        return [{"client_id": "same", "label": "same", "uuid": "uuid-a", "inbound_id": 1}]


class FakeAutoPicker:
    def status(self):
        return {"available": True, "overview": {"users": 1, "active_nodes": 2}, "health": {}}

    def devices(self):
        return [{"device_id": "dev", "label": "device", "xhttp_nodes": 2, "ws_nodes": 0}]

    def pools(self):
        return {"xhttp": [{"ip": "1.1.1.1"}], "ws": []}

    def history(self):
        return [{"scan_id": 1, "user_id": "dev", "found": 2}]

    def snapshot(self):
        return {
            "available": True,
            "status": self.status(),
            "devices": self.devices(),
            "pools": self.pools(),
            "history": self.history(),
            "error": "",
        }


def test_xui_and_autopicker_endpoints_are_scoped_and_normalised(runtime):
    runtime.server.xui = FakeXUI()
    runtime.server.autopicker = FakeAutoPicker()
    for path, key in (
        ("/api/v1/xui/status", "version"),
        ("/api/v1/xui/inbounds", "inbounds"),
        ("/api/v1/xui/clients", "clients"),
        ("/api/v1/autopicker/status", "overview"),
        ("/api/v1/autopicker/devices", "devices"),
        ("/api/v1/autopicker/pools", "pools"),
        ("/api/v1/autopicker/history", "history"),
    ):
        status, body = runtime.request("GET", path)
        assert status == 200
        assert body["server_id"] == "a" * 32
        assert key in body
    _, clients = runtime.request("GET", "/api/v1/xui/clients")
    assert clients["clients"][0]["uuid"] == "uuid-a"


def test_backup_api_requires_confirmation_and_lists_manifest(runtime):
    (runtime.config.data_dir / "state.json").write_text('{"ok": true}')
    status, manifest = runtime.request("POST", "/api/v1/backups", {})
    assert status == 201
    assert manifest["backup_id"].startswith("bkp_")
    assert manifest["sha256"]
    status, listing = runtime.request("GET", "/api/v1/backups")
    assert status == 200 and listing["backups"][0]["backup_id"] == manifest["backup_id"]
    status, _ = runtime.request(
        "POST", f"/api/v1/backups/{manifest['backup_id']}/restore", {}
    )
    assert status == 400
    status, result = runtime.request(
        "POST", f"/api/v1/backups/{manifest['backup_id']}/restore", {"confirm": True}
    )
    assert status == 200 and result["status"] == "restored"
