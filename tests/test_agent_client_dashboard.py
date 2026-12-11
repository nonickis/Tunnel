from __future__ import annotations

import socket
import threading
from pathlib import Path

from agent.app import create_server
from agent.config import AgentConfig
from agent.security import new_token
from cfpicker.servers.agent_client import AgentClient, AgentAPIError, HTTPAgentTransport
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.registry import ServerRegistry
from cfpicker.servers.service import ServerService


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class FakeXUI:
    def status(self):
        return {"available": True, "version": "3.11.0", "inbound_count": 1, "error": ""}

    def inbounds(self):
        return [{"inbound_id": 1, "remark": "edge", "protocol": "vless", "client_count": 2}]

    def clients(self):
        return [
            {"client_id": "alice", "label": "alice", "uuid": "uuid-a", "inbound_id": 1},
            {"client_id": "bob", "label": "bob", "uuid": "uuid-b", "inbound_id": 1},
        ]


class FakeAutoPicker:
    def snapshot(self):
        return {
            "available": True,
            "status": {"available": True, "overview": {"active_nodes": 2}},
            "devices": [{"device_id": "phone", "label": "phone", "xhttp_nodes": 2}],
            "pools": {"xhttp": [{"ip": "1.1.1.1"}], "ws": []},
            "history": [{"scan_id": 1, "found": 2}],
            "error": "",
        }


def test_agent_client_and_service_dashboard_are_server_scoped(tmp_path):
    token = new_token()
    port = free_port()
    config = AgentConfig(
        server_id="d" * 32,
        port=port,
        data_dir=tmp_path / "agent-data",
        backup_dir=tmp_path / "agent-backups",
        config_path=tmp_path / "agent-config.json",
    )
    config.set_token(token)
    server = create_server(config)
    server.xui = FakeXUI()
    server.autopicker = FakeAutoPicker()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = AgentClient(HTTPAgentTransport(f"http://127.0.0.1:{port}", token))
        assert client.health()["status"] == "ok"
        try:
            AgentClient(HTTPAgentTransport(f"http://127.0.0.1:{port}", "wrong")).system()
        except AgentAPIError as exc:
            assert exc.status == 401
        else:
            raise AssertionError("wrong token was accepted")

        registry = ServerRegistry(tmp_path / "servers")
        service = ServerService(registry)
        a = service.add("VPS-A", "127.0.0.1", 22, "root", "password", SSHCredentials(password="x"))
        # Same endpoint, but deliberately a separate profile: the test needs a
        # second card with its own (empty) scoped data.
        b = service.add(
            "VPS-B",
            "127.0.0.1",
            22,
            "root",
            "password",
            SSHCredentials(password="x"),
            allow_duplicate=True,
        )
        # The installed agent is bound to the same registry id in production.
        server.config.server_id = a.server_id
        result = service.refresh_dashboard(a.server_id, client=client)
        assert result["errors"] == []
        assert len(service.clients(a.server_id)) == 2
        assert service.clients(b.server_id) == []
        inbounds = service.repository(a.server_id).get_document("xui_inbounds.json", {})
        assert inbounds["inbounds"][0]["inbound_id"] == 1
        assert service.agent_dashboard(a.server_id)["health"]["status"] == "ok"
        assert service.history(a.server_id)["devices"][0]["device_id"] == "phone"
        assert service.get(a.server_id).agent_status == "running"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_tunnel_open_failure_is_typed_and_retried():
    from cfpicker.servers.agent_client import AgentAPIError, SSHAgentTransport
    from cfpicker.servers.ssh import SSHConnection, SSHConfig

    class FlakyConnection(SSHConnection):
        def __init__(self) -> None:
            super().__init__(SSHConfig(host="127.0.0.1"))
            self.calls = 0

        def is_connected(self) -> bool:
            return True

        def open_forward(self, host, port, timeout=None):
            self.calls += 1
            raise RuntimeError("sshd busy")

    transport = SSHAgentTransport(FlakyConnection(), "token")
    try:
        transport.request("GET", "/health", None, 5.0)
    except AgentAPIError as exc:
        assert exc.kind == "network"
        assert "tunnel" in str(exc)
        assert "RuntimeError" in str(exc)
    else:
        raise AssertionError("untyped tunnel failure was not converted")
    assert transport.connection.calls == 2


def test_agent_client_default_timeout_covers_slow_pbkdf2_hosts():
    from cfpicker.servers.agent_client import AgentClient, HTTPAgentTransport

    client = AgentClient(HTTPAgentTransport("http://127.0.0.1:8765", "token"))
    assert client.timeout == 30.0
