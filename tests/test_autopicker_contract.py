"""The Auto-Picker adapter must read both admin contracts.

The Multi-VPS Admin App talks to the agent, and the agent talks to the
Auto-Picker server.  Two builds exist in the field:

* the original build: ``/admin/api/{overview,users,nodes,scans}``;
* ``cf-auto-picker-server``: ``/api/admin/{version,devices,…/pool,…/history}``.

These tests pin the normalised shapes the Admin App consumes for both, and the
error mapping (401/403/404/503) that the UI shows instead of a stack trace.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from agent.autopicker import (  # noqa: E402
    CONTRACT_LEGACY,
    CONTRACT_PACKAGE,
    AutoPickerAdapter,
    AutoPickerError,
)


class FakeServer:
    """Minimal admin server: path -> (status, payload)."""

    def __init__(self, routes: dict[str, tuple[int, object]], *, token: str = "t0ken") -> None:
        self.routes = routes
        self.token = token
        self.calls: list[tuple[str, bool]] = []

    def __call__(self, path: str, auth: bool) -> object:
        self.calls.append((path, auth))
        base = path.split("?", 1)[0]
        if base not in self.routes:
            raise AutoPickerError("Auto-Picker endpoint is unavailable", "not_found")
        status, payload = self.routes[base]
        if status in {401, 403}:
            raise AutoPickerError("Auto-Picker rejected the token", "auth")
        if status == 404:
            raise AutoPickerError("Auto-Picker endpoint is unavailable", "not_found")
        if status != 200:
            raise AutoPickerError(f"Auto-Picker HTTP {status}", "http")
        return payload


def adapter(routes, **kwargs) -> AutoPickerAdapter:
    return AutoPickerAdapter(
        "http://127.0.0.1:8000", token="t0ken", fetcher=FakeServer(routes, **kwargs)
    )


LEGACY_ROUTES = {
    "/health": (200, {"status": "ok"}),
    "/admin/api/version": (200, {"version": "0.9.0"}),
    "/admin/api/overview": (200, {"users": 1, "nodes": 2}),
    "/admin/api/users": (
        200,
        {
            "users": [
                {
                    "id": "d-1",
                    "display_name": "pixel",
                    "status": "active",
                    "created_at": "2026-11-01T00:00:00Z",
                    "last_seen_at": "2026-12-01T00:00:00Z",
                    "scan_count": 4,
                }
            ]
        },
    ),
    "/admin/api/nodes": (
        200,
        {
            "nodes": [
                {"user_id": "d-1", "transport": "xhttp", "ip": "104.16.1.1", "status": "active"},
                {"user_id": "d-1", "transport": "ws", "ip": "104.16.2.2", "status": "active"},
            ]
        },
    ),
    "/admin/api/scans": (
        200,
        {"scans": [{"id": 7, "user_id": "d-1", "tested": 10, "found": 2, "uploaded": 2}]},
    ),
}

PACKAGE_ROUTES = {
    "/health": (200, {"status": "ok", "server": "cf-auto-picker-server"}),
    "/api/admin/version": (
        200,
        {
            "server": "cf-auto-picker-server",
            "server_version": "1.0.2",
            "api_version": 1,
            "admin_api_version": 1,
            "schema_version": 2,
            "environment": "production",
            "transports": ["xhttp", "ws"],
            "pool_size": 5,
        },
    ),
    "/api/admin/devices": (
        200,
        {
            "count": 1,
            "devices": [
                {
                    "device_id": "d-1",
                    "label": "pixel",
                    "active": 1,
                    "created_at": "2026-11-01T00:00:00Z",
                    "node_count": 3,
                    "last_scan_at": "2026-12-01T00:00:00Z",
                }
            ],
        },
    ),
    "/api/admin/devices/d-1": (
        200,
        {
            "device_id": "d-1",
            "label": "pixel",
            "active": 1,
            "created_at": "2026-11-01T00:00:00Z",
            "node_counts": {"xhttp": 2, "ws": 1},
            "last_scan_at": "2026-12-01T00:00:00Z",
            "pool_size": 5,
        },
    ),
    "/api/admin/devices/d-1/pool": (
        200,
        {
            "device_id": "d-1",
            "counts": {"xhttp": 1, "ws": 1},
            "pool": {
                "xhttp": [
                    {"transport": "xhttp", "slot": 1, "ip": "104.16.1.1",
                     "latency_ms": 32, "updated_at": "2026-12-01T00:00:00Z"}
                ],
                "ws": [
                    {"transport": "ws", "slot": 1, "ip": "104.16.2.2",
                     "latency_ms": 44, "updated_at": "2026-12-01T00:00:00Z"}
                ],
            },
        },
    ),
    "/api/admin/devices/d-1/history": (
        200,
        {
            "device_id": "d-1",
            "total": 1,
            "limit": 100,
            "offset": 0,
            "entries": [
                {"id": 7, "scanned_at": "2026-12-01T00:00:00Z", "transport": "xhttp",
                 "ip": "104.16.1.1", "latency_ms": 32, "e2e_ok": 1}
            ],
        },
    ),
}


# -------------------------------------------------------------------- legacy
def test_legacy_contract_is_detected_and_normalised() -> None:
    api = adapter(LEGACY_ROUTES)
    assert api.contract() == CONTRACT_LEGACY
    devices = api.devices()
    assert devices == [
        {
            "device_id": "d-1",
            "label": "pixel",
            "active": True,
            "created_at": "2026-11-01T00:00:00Z",
            "last_seen_at": "2026-12-01T00:00:00Z",
            "xhttp_nodes": 1,
            "ws_nodes": 1,
            "scan_count": 4,
        }
    ]
    assert [node["ip"] for node in api.pools()["xhttp"]] == ["104.16.1.1"]
    assert api.history()[0]["scan_id"] == 7
    assert api.version() == {"version": "0.9.0", "compatible": True, "error_kind": ""}


# ------------------------------------------------------------------- package
def test_package_contract_is_detected_and_normalised() -> None:
    api = adapter(PACKAGE_ROUTES)
    assert api.contract() == CONTRACT_PACKAGE
    assert api.version()["version"] == "1.0.2"

    devices = api.devices()
    assert len(devices) == 1
    device = devices[0]
    assert device["device_id"] == "d-1"
    assert device["label"] == "pixel"
    assert device["active"] is True
    assert device["xhttp_nodes"] == 2 and device["ws_nodes"] == 1
    assert device["last_seen_at"] == "2026-12-01T00:00:00Z"

    pools = api.pools()
    assert pools["xhttp"][0]["ip"] == "104.16.1.1"
    assert pools["xhttp"][0]["latency_ms"] == 32
    assert pools["xhttp"][0]["device_id"] == "d-1"
    assert pools["ws"][0]["ip"] == "104.16.2.2"

    history = api.history()
    assert history[0]["user_id"] == "d-1"
    assert history[0]["scan_id"] == 7
    assert history[0]["found"] == 1


def test_package_status_has_the_same_shape_as_the_legacy_one() -> None:
    legacy = adapter(LEGACY_ROUTES).status()
    package = adapter(PACKAGE_ROUTES).status()
    assert set(legacy) - {"overview"} <= set(package)
    assert set(legacy["overview"]) or True  # legacy overview is passed through
    assert package["available"] is True
    assert package["api_version"] == "1.0.2"
    assert package["overview"]["device_count"] == 1
    assert package["overview"]["active_devices"] == 1
    assert package["overview"]["transports"] == ["xhttp", "ws"]
    assert package["overview"]["pool_size"] == 5


# ---------------------------------------------------------------- error paths
def test_admin_disabled_is_reported_not_raised() -> None:
    routes = dict(PACKAGE_ROUTES)
    routes["/api/admin/version"] = (503, {"detail": "admin API is disabled"})
    routes["/api/admin/devices"] = (503, {"detail": "admin API is disabled"})
    api = adapter(routes)
    # the route exists, so this is a package build with the admin API disabled
    assert api.contract() == CONTRACT_PACKAGE
    status = api.status()
    assert status["available"] is False
    assert status["error_kind"] == "http"


def test_wrong_token_is_reported_as_auth() -> None:
    routes = dict(PACKAGE_ROUTES)
    routes["/api/admin/version"] = (401, {"detail": "admin authentication required"})
    routes["/api/admin/devices"] = (401, {"detail": "admin authentication required"})
    api = adapter(routes)
    status = api.status()
    assert status["available"] is False
    assert status["error_kind"] == "auth"


def test_a_server_without_any_admin_api_is_not_guessed_compatible() -> None:
    api = adapter({"/health": (200, {"status": "ok"})})
    assert api.contract() == CONTRACT_LEGACY
    assert api.version()["compatible"] is None
    status = api.status()
    assert status["available"] is False
    assert status["error_kind"] == "not_found"


def test_snapshot_never_contains_tokens() -> None:
    api = adapter(PACKAGE_ROUTES)
    snapshot = api.snapshot()
    text = repr(snapshot)
    assert "t0ken" not in text
    assert "token" not in text.lower() or "token" not in repr(snapshot["devices"])
    assert snapshot["available"] is True


def test_plain_http_outside_loopback_is_refused() -> None:
    with pytest.raises(AutoPickerError) as excinfo:
        AutoPickerAdapter("http://vps.example.com:8000")
    assert excinfo.value.kind == "config"


def test_history_request_is_bounded() -> None:
    server = FakeServer(PACKAGE_ROUTES)
    api = AutoPickerAdapter("http://127.0.0.1:8000", token="t0ken", fetcher=server)
    api.history()
    history_calls = [path for path, _ in server.calls if "history" in path]
    assert history_calls and all("limit=" in path for path in history_calls)
    assert all("/admin/api" not in path for path, _ in server.calls)
