"""Component adapter contract, typed errors and per-component isolation."""

from __future__ import annotations

import threading
from types import SimpleNamespace

import pytest

import cfpicker.servers.components as components
from cfpicker.servers.agent_client import AgentAPIError
from cfpicker.servers.components import (
    READ_OPERATIONS,
    AgentAdapter,
    AutoPickerAdapter,
    ComponentError,
    ComponentStatus,
    XuiAdapter,
    build_adapter,
    classify_error,
)
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.registry import ServerRegistry
from cfpicker.servers.service import ServerService

A = "a" * 32
B = "b" * 32


class FakeClient:
    def __init__(self, *, health=None, xui=None, snapshot=None) -> None:
        self._health = health or {"status": "ok", "agent_version": "1.1.0"}
        self._xui = xui or {"available": True, "version": "2.4.0", "inbound_count": 1}
        self._snapshot = snapshot or {
            "available": True,
            "status": {"available": True, "api_version": "1.0.0"},
            "devices": [{"device_id": "d"}],
            "pools": {"xhttp": [1], "ws": []},
        }
        self.calls: list[str] = []

    def health(self):
        self.calls.append("health")
        if isinstance(self._health, BaseException):
            raise self._health
        return self._health

    def xui_status(self):
        self.calls.append("xui_status")
        if isinstance(self._xui, BaseException):
            raise self._xui
        return self._xui

    def xui_inbounds(self):
        return {"inbounds": [{"inbound_id": 1}]}

    def xui_clients(self):
        return {"clients": [{"client_id": "c"}]}

    def snapshot(self):
        if isinstance(self._snapshot, BaseException):
            raise self._snapshot
        return self._snapshot


class FakeService:
    def __init__(self, *, records=None, states=None, dashboards=None, clients=None) -> None:
        self.records = records or {}
        self.states = states or {}
        self.dashboards = dashboards or {}
        self.clients = clients or {}

    def get(self, server_id: str):
        record = self.records.get(server_id, {})
        return SimpleNamespace(
            agent_status=record.get("agent_status", "unknown"),
            agent_version=record.get("agent_version", ""),
            name=record.get("name", server_id),
        )

    def agent_state(self, server_id: str) -> dict:
        return self.states.get(server_id, {})

    def agent_dashboard(self, server_id: str) -> dict:
        return self.dashboards.get(server_id, {})

    def agent_client(self, server_id: str):
        client = self.clients.get(server_id)
        if isinstance(client, BaseException):
            raise client
        return client or FakeClient()

    def agent_ownership(self, server_id: str):
        return None


def status_component(name: str, status: str, *, success="", error="", kind=""):
    return {
        "status": status,
        "last_success_at": success,
        "last_attempt_at": success or "2026-12-06T10:00:00+00:00",
        "safe_error_message": error,
        "error_kind": kind,
        "data_updated_at": success,
    }


def test_every_adapter_exposes_the_read_contract():
    service = FakeService()
    for component_id in ("agent", "xui", "autopicker"):
        adapter = build_adapter(component_id, service, A)
        assert isinstance(adapter.capabilities, tuple)
        for operation in READ_OPERATIONS:
            assert operation in adapter.capabilities
            assert callable(getattr(adapter, operation))


def test_mutation_capabilities_are_truthful():
    service = FakeService()
    agent = build_adapter("agent", service, A)
    xui = build_adapter("xui", service, A)
    auto = build_adapter("autopicker", service, A)
    assert "install" in agent.capabilities
    assert "repair" in agent.capabilities
    # The app has no safe install/start/stop for these components yet.
    for operation in ("install", "start", "stop", "restart", "update"):
        assert operation not in xui.capabilities
        assert operation not in auto.capabilities


def test_unknown_is_never_coerced_to_stopped_or_not_installed():
    service = FakeService(records={A: {"agent_status": "unknown"}})
    adapter = AgentAdapter(service, A)
    discovery = adapter.discover()
    assert discovery["installed"] is None
    assert discovery["running"] is None
    status = adapter.status()
    assert status.installed is None
    assert status.running is None
    # The agent itself answered, so health is known even though the install
    # facts are not; neither is coerced to False.
    assert status.health == "ok"


def test_unreachable_agent_is_not_reported_running():
    service = FakeService(
        records={A: {"agent_status": "running"}},
        clients={A: AgentAPIError("tunnel refused", kind="network")},
    )
    status = AgentAdapter(service, A).status()
    assert status.health == "error"
    assert status.error_kind == "network"
    assert status.running is None
    assert status.last_check


def test_xui_api_failure_does_not_claim_component_absent():
    error = AgentAPIError("3x-ui token is not configured", kind="token")
    service = FakeService(clients={A: FakeClient(xui=error)})
    discovery = XuiAdapter(service, A).discover()
    assert discovery["installed"] is None
    assert discovery["running"] is None
    assert discovery["configuration"] == "missing"
    status = XuiAdapter(service, A).status()
    assert status.installed is None
    assert status.error_kind == "configuration"
    assert status.last_check


@pytest.mark.parametrize(
    "exc,expected",
    [
        (AgentAPIError("denied", status=401, kind="api"), "authentication"),
        (AgentAPIError("denied", status=403, kind="api"), "permission"),
        (AgentAPIError("missing", status=404, kind="api"), "unsupported"),
        (AgentAPIError("no token", kind="credential"), "configuration"),
        (AgentAPIError("boom", status=503, kind="api"), "service"),
        (AgentAPIError("slow", kind="timeout"), "timeout"),
        (AgentAPIError("token file missing", kind="token"), "configuration"),
        (AgentAPIError("down", kind="network"), "network"),
        (AgentAPIError("bad config", kind="config"), "configuration"),
        (TimeoutError("slow"), "timeout"),
        (PermissionError("no"), "permission"),
        (ValueError("bad payload"), "internal"),
        (RuntimeError("unexpected"), "internal"),
    ],
)
def test_error_classification_is_typed(exc, expected):
    error = classify_error(exc, component_id="xui")
    assert error.kind == expected
    assert error.component_id == "xui"
    assert error.as_dict()["kind"] == expected


def test_secrets_are_redacted_from_component_errors_and_diagnostics():
    error = AgentAPIError("request failed token=supersecret Bearer abc.def", kind="api")
    service = FakeService(
        clients={A: FakeClient(health=error, xui=error, snapshot=error)}
    )
    with pytest.raises(ComponentError) as caught:
        AgentAdapter(service, A).health()
    message = str(caught.value)
    assert "supersecret" not in message
    assert "abc.def" not in message
    assert "<redacted>" in message
    diagnostics = AgentAdapter(service, A).diagnostics()
    assert "supersecret" not in repr(diagnostics)
    assert "abc.def" not in repr(diagnostics)


def test_component_states_and_timestamps_are_independent():
    dashboard = {
        "components": {
            "agent": status_component("agent", "ONLINE", success="2026-12-06T10:00:00+00:00"),
            "xui": status_component(
                "xui", "ERROR", success="2026-12-06T09:00:00+00:00", error="xui down", kind="network"
            ),
            "autopicker": status_component(
                "autopicker", "STALE", success="2026-12-06T08:00:00+00:00"
            ),
        }
    }
    service = FakeService(
        records={A: {"agent_status": "running", "agent_version": "1.1.0"}},
        dashboards={A: dashboard},
        clients={
            A: FakeClient(
                xui=AgentAPIError("down", kind="network"),
                snapshot={"available": False, "error": "down", "error_kind": "network"},
            )
        },
    )
    agent = AgentAdapter(service, A).status()
    xui = XuiAdapter(service, A).status()
    auto = AutoPickerAdapter(service, A).status()
    assert agent.last_success == "2026-12-06T10:00:00+00:00"
    assert agent.health == "ok"
    assert xui.last_success == "2026-12-06T09:00:00+00:00"
    assert xui.health == "error"
    assert auto.last_success == "2026-12-06T08:00:00+00:00"
    assert auto.health == "degraded"
    # No component inherited another component's error text.
    assert "xui down" not in agent.last_error
    assert "xui down" not in auto.last_error


def test_failure_of_one_component_does_not_hide_another():
    service = FakeService(
        records={A: {"agent_status": "running"}},
        dashboards={A: {"components": {"agent": status_component("agent", "ONLINE")}}},
        clients={A: FakeClient(snapshot=RuntimeError("autopicker exploded"))},
    )
    agent = AgentAdapter(service, A).status()
    assert agent.health == "ok"
    auto = AutoPickerAdapter(service, A)
    discovery = auto.discover()
    assert discovery["error"]["kind"] == "internal"
    assert auto.status().installed is None


def test_two_servers_do_not_share_component_state():
    dashboards = {
        A: {"components": {"agent": status_component("agent", "ONLINE", success="ok-a")}},
        B: {"components": {"agent": status_component("agent", "ERROR", error="bad-b")}},
    }
    service = FakeService(
        records={A: {"agent_status": "running"}, B: {"agent_status": "error"}},
        dashboards=dashboards,
        clients={A: FakeClient(), B: AgentAPIError("tunnel refused", kind="network")},
    )
    status_a = AgentAdapter(service, A).status()
    status_b = AgentAdapter(service, B).status()
    assert status_a.server_id == A and status_b.server_id == B
    assert status_a.health == "ok" and status_a.last_success == "ok-a"
    assert status_b.health == "error" and status_b.last_error == "bad-b"


def test_status_is_read_from_persisted_snapshot_after_restart():
    service = FakeService(
        records={A: {"agent_status": "running"}},
        dashboards={A: {"components": {"agent": status_component("agent", "ONLINE", success="t1")}}},
    )
    first = AgentAdapter(service, A).status()
    reopened = AgentAdapter(service, A).status()
    assert first.to_dict() == reopened.to_dict()
    assert reopened.last_success == "t1"


def test_parallel_component_reads_are_independent():
    service = FakeService(
        records={A: {"agent_status": "running"}},
        dashboards={
            A: {
                "components": {
                    "agent": status_component("agent", "ONLINE"),
                    "xui": status_component("xui", "ONLINE"),
                    "autopicker": status_component("autopicker", "ONLINE"),
                }
            }
        },
    )
    results: dict[str, object] = {}
    errors: list[BaseException] = []

    def read(component_id: str) -> None:
        try:
            results[component_id] = build_adapter(component_id, service, A).health()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=read, args=(cid,)) for cid in ("agent", "xui", "autopicker")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert not errors
    assert set(results) == {"agent", "xui", "autopicker"}
    assert results["agent"]["status"] == "ok"
    assert results["xui"]["available"] is True
    assert results["autopicker"]["available"] is True


def test_unknown_component_is_a_typed_unsupported_error():
    service = FakeService()
    with pytest.raises(ComponentError) as caught:
        build_adapter("nginx", service, A)
    assert caught.value.kind == "unsupported"
    assert caught.value.component_id == "nginx"


def test_service_component_status_is_addressable_and_isolated(monkeypatch, tmp_path):
    service = ServerService(ServerRegistry(tmp_path / "servers"))
    card = service.add(
        "VPS-A", "203.0.113.10", 22, "root", "password", SSHCredentials(password="x")
    )

    class BrokenXui:
        component_id = "xui"
        capabilities = READ_OPERATIONS

        def __init__(self, _service, _server_id):
            pass

        def status(self):
            raise ComponentError("internal", "xui broke", component_id="xui")

    monkeypatch.setitem(components.ADAPTERS, "xui", BrokenXui)
    rows = service.components_status(card.server_id)
    by_id = {row["component_id"]: row for row in rows}
    assert set(by_id) == {"agent", "xui", "autopicker"}
    assert by_id["xui"]["health"] == "error"
    assert by_id["xui"]["installed"] is None
    assert by_id["xui"]["error_kind"] == "internal"
    assert by_id["agent"]["component_id"] == "agent"

    with pytest.raises(ComponentError):
        service.component_status(card.server_id, "nginx")

    # A missing card is refused before any component call.
    with pytest.raises(Exception):
        service.component_status("f" * 32, "agent")


def test_component_status_serialises_all_contract_fields():
    status = ComponentStatus(
        server_id=A,
        component_id="agent",
        installed=True,
        running=False,
        health="error",
        version="1.1.0",
        last_check="t1",
        last_success="t0",
        last_error="boom",
        operation_state="idle",
        capabilities=("health",),
        configuration="ok",
        error_kind="service",
    )
    payload = status.to_dict()
    for field in (
        "installed",
        "running",
        "health",
        "version",
        "last_check",
        "last_success",
        "last_error",
        "operation_state",
        "capabilities",
        "configuration",
        "error_kind",
    ):
        assert field in payload
    assert payload["running"] is False
