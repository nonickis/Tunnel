"""Multi-VPS: two independent Auto-Picker servers behind one adapter.

The Admin App reads any number of VPSes through ``agent.autopicker``.  Each one
has its own devices, pools, history and credentials, and either of the two admin
contracts in the field:

* legacy — ``/admin/api/{overview,users,nodes,scans}``;
* package — ``/api/admin/{version,devices,…}`` (``cf-auto-picker-server``).

What these tests pin: the contract is detected per server and never guessed from
an unrelated failure; a device, token or UUID of one VPS never appears in the
snapshot of another; a dead VPS is reported as unavailable without changing the
protocol of the live one; and every HTTP status the servers can answer is mapped
to a stable error kind.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from agent.autopicker import (  # noqa: E402
    CONTRACT_LEGACY,
    CONTRACT_PACKAGE,
    MAX_DETAIL_DEVICES,
    AutoPickerAdapter,
    AutoPickerError,
)


class FakeVps:
    """A tiny admin server for one VPS, answering one contract."""

    def __init__(
        self,
        contract: str,
        devices: list[dict[str, Any]],
        *,
        pools: dict[str, dict[str, list[dict[str, Any]]]] | None = None,
        history: dict[str, list[dict[str, Any]]] | None = None,
        token: str = "",
        down: bool = False,
        overrides: dict[str, int] | None = None,
    ) -> None:
        self.contract = contract
        self.devices = devices
        self.pools = pools or {}
        self.history = history or {}
        self.token = token
        self.down = down
        self.overrides = overrides or {}
        self.calls: list[str] = []

    # ------------------------------------------------------------------ http
    def __call__(self, path: str, auth: bool) -> Any:
        self.calls.append(path)
        base = path.split("?", 1)[0]
        if self.down:
            raise AutoPickerError("Auto-Picker unavailable: URLError", "network")
        forced = self.overrides.get(base)
        if forced is not None:
            raise self._status(forced)
        if base in {"/api/admin/version", "/admin/api/version"}:
            if self.contract == CONTRACT_LEGACY and base.startswith("/api/"):
                raise self._status(404)
            return {"server_version": "1.4.0", "transports": ["xhttp", "ws"], "pool_size": 5}
        if base == "/health":
            return {"status": "ok"}
        if base == "/admin/api/overview":
            return {"users": len(self.devices), "nodes": 0}
        if base == "/admin/api/users":
            return {
                "users": [
                    {
                        "id": device["device_id"],
                        "display_name": device["label"],
                        "status": "active" if device.get("active") else "blocked",
                        "created_at": device.get("created_at", ""),
                        "scan_count": device.get("scan_count", 0),
                    }
                    for device in self.devices
                ]
            }
        if base == "/admin/api/nodes":
            nodes = []
            for device in self.devices:
                for transport, entries in (self.pools.get(device["device_id"]) or {}).items():
                    for entry in entries:
                        nodes.append(
                            {
                                "user_id": device["device_id"],
                                "transport": transport,
                                "ip": entry["ip"],
                                "latency_ms": entry["latency_ms"],
                                "status": "active",
                            }
                        )
            return {"nodes": nodes}
        if base == "/admin/api/scans":
            rows = []
            for device in self.devices:
                rows.extend(self.history.get(device["device_id"], []))
            return {"scans": rows}
        if base == "/api/admin/devices":
            return {"count": len(self.devices), "devices": self.devices}
        if base.startswith("/api/admin/devices/"):
            parts = base.split("/")
            device_id = parts[4]
            device = self._device(device_id)
            if device is None:
                raise self._status(404)
            if len(parts) == 5:
                return {
                    **device,
                    "node_counts": {
                        transport: len(entries)
                        for transport, entries in (self.pools.get(device_id) or {}).items()
                    },
                }
            if parts[5] == "pool":
                return {"device_id": device_id, "pool": self.pools.get(device_id) or {}}
            if parts[5] == "history":
                return {"entries": self.history.get(device_id, [])}
            raise self._status(404)
        raise self._status(404)

    def _device(self, device_id: str) -> dict[str, Any] | None:
        for device in self.devices:
            if device["device_id"] == device_id:
                return device
        return None

    @staticmethod
    def _status(code: int) -> AutoPickerError:
        if code in {401, 403}:
            return AutoPickerError("Auto-Picker rejected the token", "auth")
        if code == 404:
            return AutoPickerError("Auto-Picker endpoint is unavailable", "not_found")
        return AutoPickerError(f"Auto-Picker HTTP {code}", "http")


def adapter(server: FakeVps) -> AutoPickerAdapter:
    return AutoPickerAdapter(
        "http://127.0.0.1:8000", token="shared-admin-token", fetcher=server
    )


def package_device(device_id: str, label: str, *, active: int = 1) -> dict[str, Any]:
    return {
        "device_id": device_id,
        "label": label,
        "active": active,
        "created_at": "2026-11-01T00:00:00Z",
        "node_count": 2,
        "last_scan_at": "2026-12-01T00:00:00Z",
        # fields the adapter must never pass through to the Admin App
        "uuid": f"uuid-{device_id}",
        "api_token": f"cfc_{device_id}_secret",
        "scan_token_hash": f"hash-{device_id}",
    }


VPS_A = FakeVps(
    CONTRACT_PACKAGE,
    [package_device("dev_a1", "pixel-a"), package_device("dev_a2", "tablet-a")],
    pools={
        "dev_a1": {
            "xhttp": [{"ip": "104.16.1.1", "latency_ms": 30, "slot": 1}],
            "ws": [{"ip": "104.16.1.2", "latency_ms": 40, "slot": 1}],
        }
    },
    history={
        "dev_a1": [
            {"id": 11, "scanned_at": "2026-12-01T00:00:00Z", "transport": "xhttp",
             "ip": "104.16.1.1", "latency_ms": 30, "e2e_ok": 1},
        ]
    },
)

VPS_B = FakeVps(
    CONTRACT_LEGACY,
    [package_device("dev_b1", "pixel-b")],
    pools={"dev_b1": {"xhttp": [{"ip": "104.22.2.1", "latency_ms": 70}]}},
    history={"dev_b1": [{"id": 91, "user_id": "dev_b1", "tested": 10, "found": 1, "uploaded": 1}]},
)


@pytest.fixture(autouse=True)
def reset_servers():
    for server in (VPS_A, VPS_B):
        server.down = False
        server.overrides = {}
        server.calls = []
    yield


def test_two_vpses_keep_their_own_devices_and_pools():
    a, b = adapter(VPS_A), adapter(VPS_B)
    assert a.contract() == CONTRACT_PACKAGE
    assert b.contract() == CONTRACT_LEGACY

    devices_a = {device["device_id"] for device in a.devices()}
    devices_b = {device["device_id"] for device in b.devices()}
    assert devices_a == {"dev_a1", "dev_a2"}
    assert devices_b == {"dev_b1"}
    assert not devices_a & devices_b

    assert [node["ip"] for node in a.pools()["xhttp"]] == ["104.16.1.1"]
    assert [node["ip"] for node in b.pools()["xhttp"]] == ["104.22.2.1"]

    assert {entry["user_id"] for entry in a.history()} == {"dev_a1"}
    assert {entry["user_id"] for entry in b.history()} == {"dev_b1"}


def test_no_credential_of_one_vps_appears_in_another_snapshot():
    texts = [repr(adapter(server).snapshot()) for server in (VPS_A, VPS_B)]
    for text in texts:
        assert "shared-admin-token" not in text
        assert "cfc_" not in text
        assert "uuid-" not in text
        assert "hash-" not in text


def test_a_dead_vps_does_not_change_the_protocol_of_the_live_one():
    live, dead = adapter(VPS_A), adapter(VPS_B)
    assert live.snapshot()["available"] is True

    VPS_B.down = True
    snapshot = dead.snapshot()
    assert snapshot["available"] is False
    assert snapshot["status"]["error_kind"] == "network"
    # nothing was decided: an unreachable server is not a legacy server
    assert snapshot["contract"] is None

    VPS_B.down = False
    recovered = dead.snapshot()
    assert recovered["available"] is True
    assert dead.contract() == CONTRACT_LEGACY
    assert live.snapshot()["available"] is True


@pytest.mark.parametrize(
    "code, kind",
    [(401, "auth"), (403, "auth"), (409, "http"), (422, "http"), (429, "http"), (500, "http")],
)
def test_status_codes_map_to_stable_error_kinds(code, kind):
    VPS_A.overrides = {"/api/admin/devices": code}
    status = adapter(VPS_A).status()
    assert status["available"] is False
    assert status["error_kind"] == kind
    assert str(code) in status["error"] or kind == "auth"


def test_a_404_proves_legacy_only_on_the_version_route():
    """A 404 elsewhere must not be read as "this server has the old API"."""
    VPS_A.overrides = {"/api/admin/devices": 404}
    api = adapter(VPS_A)
    assert api.contract() == CONTRACT_PACKAGE
    snapshot = api.snapshot()
    assert snapshot["contract"] == CONTRACT_PACKAGE
    assert snapshot["available"] is False
    assert all(not path.startswith("/admin/api") for path in VPS_A.calls)


def test_detail_requests_are_bounded():
    devices = [package_device(f"dev_{i:02d}", f"phone-{i}") for i in range(60)]
    server = FakeVps(CONTRACT_PACKAGE, devices)
    api = adapter(server)
    rows = api.devices()
    assert len(rows) == MAX_DETAIL_DEVICES
    detail_calls = [
        path
        for path in server.calls
        if path.startswith("/api/admin/devices/") and path.count("/") == 4
    ]
    assert len(detail_calls) == MAX_DETAIL_DEVICES


def test_legacy_pagination_limits_are_sent():
    server = FakeVps(CONTRACT_LEGACY, VPS_B.devices)
    adapter(server).devices()
    users = [path for path in server.calls if "/admin/api/users" in path]
    nodes = [path for path in server.calls if "/admin/api/nodes" in path]
    assert users and all("limit=" in path for path in users)
    assert nodes and all("limit=" in path for path in nodes)


def test_unknown_device_is_a_structured_error_not_a_crash():
    api = adapter(VPS_A)
    with pytest.raises(AutoPickerError) as excinfo:
        api._get("/api/admin/devices/dev_zzz")
    assert excinfo.value.kind == "not_found"
    # the listing still works after that
    assert len(api.devices()) == 2
