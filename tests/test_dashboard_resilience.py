from __future__ import annotations

from pathlib import Path

from cfpicker.servers.agent_client import AgentAPIError
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.registry import ServerRegistry
from cfpicker.servers.service import DASHBOARD_STATUSES, ServerService
from desktop.servers_panel import dashboard_component_lines


class FakeClient:
    """Deterministic component source with independently switchable failures."""

    def __init__(self) -> None:
        self.fail: set[str] = set()
        self.calls: list[str] = []

    def _check(self, name: str) -> None:
        self.calls.append(name)
        if name in self.fail:
            raise AgentAPIError(f"{name} unavailable", kind="network")

    def health(self):
        self._check("agent")
        return {"status": "ok", "agent_version": "1.1.0"}

    def system(self):
        self._check("system")
        return {"system": {"os": "Ubuntu", "hostname": "vps-a"}}

    def services(self):
        self._check("services")
        return {"services": [{"name": "3x-ui"}, {"name": "autopicker"}]}

    def xui_status(self):
        self._check("xui")
        return {"available": True, "version": "3.11"}

    def xui_inbounds(self):
        self._check("xui")
        return [{"inbound_id": 1, "remark": "edge"}]

    def xui_clients(self):
        self._check("xui")
        return {"clients": [{"client_id": "a", "uuid": "uuid-a"}]}

    def snapshot(self):
        self._check("autopicker")
        result = {
            "available": True,
            "status": {"available": True, "overview": {"active_nodes": 2}},
            "devices": [{"device_id": "phone", "label": "phone"}],
            "pools": {"xhttp": [{"ip": "1.1.1.1"}], "ws": []},
            "history": [{"scan_id": 1, "found": 2}],
            "error": "",
        }
        if "pools" in self.fail:
            self.calls.append("pools")
            result.pop("pools")
        if "history" in self.fail:
            self.calls.append("history")
            result["history"] = []
            result["history_error"] = "history unavailable"
            result["history_error_kind"] = "network"
        return result


def make_service(tmp_path: Path) -> tuple[ServerService, str, str, FakeClient]:
    service = ServerService(ServerRegistry(tmp_path / "servers"))
    a = service.add("VPS-A", "203.0.113.10", 22, "root", "password", SSHCredentials(password="x"))
    b = service.add("VPS-B", "203.0.113.11", 22, "root", "password", SSHCredentials(password="x"))
    return service, a.server_id, b.server_id, FakeClient()


def all_states(result: dict) -> dict[str, str]:
    return {name: state["status"] for name, state in result["components"].items()}


def test_all_components_refresh_independently(tmp_path):
    service, server_id, _, client = make_service(tmp_path)
    result = service.refresh_dashboard(server_id, client=client)
    assert result["errors"] == []
    assert all(state["status"] in DASHBOARD_STATUSES for state in result["components"].values())
    assert all_states(result) == {
        "agent": "ONLINE",
        "system": "ONLINE",
        "services": "ONLINE",
        "xui": "ONLINE",
        "autopicker": "ONLINE",
        "pools": "ONLINE",
        "history": "ONLINE",
    }
    assert service.clients(server_id)[0]["uuid"] == "uuid-a"
    assert service.repository(server_id).get_document("autopicker_history.json", [])[0]["scan_id"] == 1


def test_xui_failure_is_stale_and_preserves_clients(tmp_path):
    service, server_id, _, client = make_service(tmp_path)
    first = service.refresh_dashboard(server_id, client=client)
    old_clients = service.clients(server_id)
    old_last_success = first["components"]["xui"]["last_success_at"]
    client.fail.add("xui")

    result = service.refresh_dashboard(server_id, client=client)

    assert result["components"]["xui"]["status"] == "STALE"
    assert result["components"]["xui"]["last_success_at"] == old_last_success
    assert result["components"]["xui"]["data_updated_at"] == old_last_success
    assert result["components"]["xui"]["error_kind"] == "network"
    assert "xui" in result["components"]["xui"]["safe_error_message"].lower()
    assert result["errors"]
    assert service.clients(server_id) == old_clients
    assert result["xui_clients"]["clients"][0]["uuid"] == "uuid-a"
    assert result["components"]["agent"]["status"] == "ONLINE"
    assert result["components"]["system"]["status"] == "ONLINE"
    assert result["components"]["autopicker"]["status"] == "ONLINE"


def test_autopicker_failure_preserves_pools_and_history(tmp_path):
    service, server_id, _, client = make_service(tmp_path)
    service.refresh_dashboard(server_id, client=client)
    old_pools = service.repository(server_id).get_document("autopicker_pools.json", {})
    old_history = service.repository(server_id).get_document("autopicker_history.json", [])
    client.fail.add("autopicker")

    result = service.refresh_dashboard(server_id, client=client)

    for name in ("autopicker", "pools", "history"):
        assert result["components"][name]["status"] == "STALE"
    assert {k: v for k, v in result["autopicker_pools"].items() if k != "server_id"} == {
        k: v for k, v in old_pools.items() if k != "server_id"
    }
    assert result["autopicker_history"] == old_history
    assert service.repository(server_id).get_document("autopicker_history.json", []) == old_history
    assert result["components"]["xui"]["status"] == "ONLINE"


def test_agent_failure_is_stale_but_system_and_services_continue(tmp_path):
    service, server_id, _, client = make_service(tmp_path)
    first = service.refresh_dashboard(server_id, client=client)
    old_health = first["health"]
    client.fail.add("agent")

    result = service.refresh_dashboard(server_id, client=client)

    assert result["components"]["agent"]["status"] == "STALE"
    assert result["health"] == old_health
    assert result["components"]["system"]["status"] == "ONLINE"
    assert result["components"]["services"]["status"] == "ONLINE"
    assert service.get(server_id).agent_status == "error"


def test_two_failures_do_not_stop_the_remaining_components(tmp_path):
    service, server_id, _, client = make_service(tmp_path)
    service.refresh_dashboard(server_id, client=client)
    client.fail.update({"xui", "system"})

    result = service.refresh_dashboard(server_id, client=client)

    assert result["components"]["xui"]["status"] == "STALE"
    assert result["components"]["system"]["status"] == "STALE"
    assert result["components"]["agent"]["status"] == "ONLINE"
    assert result["components"]["services"]["status"] == "ONLINE"
    assert result["components"]["pools"]["status"] == "ONLINE"


def test_history_failure_does_not_clear_old_history_or_block_pools(tmp_path):
    service, server_id, _, client = make_service(tmp_path)
    service.refresh_dashboard(server_id, client=client)
    old_history = service.repository(server_id).get_document("autopicker_history.json", [])
    client.fail.add("history")

    result = service.refresh_dashboard(server_id, client=client)

    assert result["components"]["history"]["status"] == "STALE"
    assert result["autopicker_history"] == old_history
    assert result["components"]["pools"]["status"] == "ONLINE"
    assert result["components"]["autopicker"]["status"] == "ONLINE"


def test_pools_failure_is_isolated_from_autopicker_status(tmp_path):
    service, server_id, _, client = make_service(tmp_path)
    service.refresh_dashboard(server_id, client=client)
    old_pools = service.repository(server_id).get_document("autopicker_pools.json", {})
    client.fail.add("pools")

    result = service.refresh_dashboard(server_id, client=client)

    assert result["components"]["pools"]["status"] == "STALE"
    assert result["components"]["autopicker"]["status"] == "ONLINE"
    assert {k: v for k, v in result["autopicker_pools"].items() if k != "server_id"} == {
        k: v for k, v in old_pools.items() if k != "server_id"
    }


def test_refresh_recovers_to_online_after_transient_error(tmp_path):
    service, server_id, _, client = make_service(tmp_path)
    service.refresh_dashboard(server_id, client=client)
    client.fail.add("xui")
    stale = service.refresh_dashboard(server_id, client=client)
    assert stale["components"]["xui"]["status"] == "STALE"

    client.fail.clear()
    recovered = service.refresh_dashboard(server_id, client=client)

    assert recovered["components"]["xui"]["status"] == "ONLINE"
    assert recovered["components"]["xui"]["error_kind"] == ""
    assert recovered["components"]["xui"]["safe_error_message"] == ""
    assert recovered["errors"] == []


def test_no_previous_data_is_not_configured_for_credential_error(tmp_path):
    service, server_id, _, client = make_service(tmp_path)
    client.fail.add("xui")
    client.xui_status = lambda: (_ for _ in ()).throw(
        AgentAPIError("3x-ui token is not configured", kind="token")
    )
    # The first xui client call is status; the fake failure set is not used by
    # this replacement, so make the next call fail as a credential error too.
    client.xui_inbounds = client.xui_status
    result = service.refresh_dashboard(server_id, client=client)
    assert result["components"]["xui"]["status"] == "NOT_CONFIGURED"


def test_vps_namespaces_and_late_old_refresh_do_not_cross(tmp_path):
    service, a_id, b_id, client = make_service(tmp_path)
    service.refresh_dashboard(a_id, client=client)
    assert service.agent_dashboard(b_id) == {}
    assert service.clients(b_id) == []

    b_client = FakeClient()
    service.refresh_dashboard(b_id, client=b_client)
    b_snapshot_before = service.agent_dashboard(b_id)
    b_clients_before = service.clients(b_id)
    assert b_snapshot_before["server_id"] == b_id
    service.refresh_dashboard(a_id, client=client)  # late response for A
    assert service.agent_dashboard(b_id) == b_snapshot_before
    assert service.clients(b_id) == b_clients_before
    assert service.clients(a_id)[0]["uuid"] == "uuid-a"


def test_desktop_dashboard_renders_stale_timestamp_and_safe_error():
    lines = dashboard_component_lines(
        {
            "components": {
                "agent": {"status": "ONLINE"},
                "xui": {
                    "status": "STALE",
                    "last_success_at": "2026-12-03T10:00:00+00:00",
                    "safe_error_message": "AgentAPIError: 3x-ui unavailable",
                },
                "history": {
                    "status": "ERROR",
                    "safe_error_message": "history unavailable",
                },
            }
        }
    )
    assert "Agent — ONLINE" in lines
    assert "3x-ui — STALE · последнее успешное 2026-12-03T10:00:00+00:00" in lines
    assert "History — ERROR · history unavailable" in lines
    assert all("Traceback" not in line for line in lines)
