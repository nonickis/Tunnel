"""Administrative API of the standalone package.

The admin surface is deliberately separate from the Termux client API:

* different header (``X-Admin-Token``, not ``Authorization: Bearer``),
* a token that only the operator holds — a device scan token is never accepted,
* no secret ever leaves the box (no VLESS UUID, no token, no token hash, no
  invite code after creation),
* every read is scoped to one explicit ``device_id``.
"""

from __future__ import annotations

from conftest import create_invite, verify_nodes

ADMIN = {"X-Admin-Token": "admin-test-token"}


def auth(creds: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {creds['api_token']}"}


def scanned(client, register, label: str = "phone"):
    creds = register(label)
    client.post(
        "/api/scan",
        json={"results": verify_nodes("xhttp", 5) + verify_nodes("ws", 5, base=60)},
        headers=auth(creds),
    )
    return creds


# --------------------------------------------------------------------- auth
def test_admin_requires_its_own_token(client):
    assert client.get("/api/admin/devices").status_code == 401
    assert client.get("/api/admin/version").status_code == 401
    assert client.get("/api/admin/devices", headers={"X-Admin-Token": ""}).status_code == 401
    assert client.get("/api/admin/devices", headers=ADMIN).status_code == 200


def test_scan_token_is_not_an_admin_token(client, register):
    creds = register()
    assert client.get("/api/admin/devices", headers=auth(creds)).status_code == 401
    assert client.get("/api/admin/devices", headers=ADMIN).status_code == 200


def test_admin_token_is_not_a_scan_token(client):
    response = client.post("/api/scan", json={"results": []}, headers={"Authorization": "Bearer admin-test-token"})
    assert response.status_code == 401


def test_admin_is_disabled_when_no_token_is_configured(tmp_path):
    from fastapi.testclient import TestClient

    from app.main import create_app
    from conftest import make_settings

    settings = make_settings(tmp_path, admin_token="")
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/admin/devices", headers=ADMIN).status_code == 503
        assert client.get("/api/admin/version", headers=ADMIN).status_code == 503


# ------------------------------------------------------------------ version
def test_version_reports_versions_without_secrets(client):
    body = client.get("/api/admin/version", headers=ADMIN).json()
    assert body["server"] == "cf-auto-picker-server"
    assert body["admin_api_version"] == 1
    assert body["schema_version"] >= 1
    assert body["transports"] == ["xhttp", "ws"]
    assert "token" not in str(body).lower().replace("admin_api_version", "")
    assert "pepper" not in body


# ------------------------------------------------------------------ devices
def test_device_list_has_no_credentials(client, register):
    scanned(client, register)
    body = client.get("/api/admin/devices", headers=ADMIN).json()
    assert body["count"] == 1
    device = body["devices"][0]
    assert set(device) == {
        "device_id",
        "label",
        "active",
        "created_at",
        "node_count",
        "last_scan_at",
    }
    assert device["node_count"] == 10
    assert device["last_scan_at"]
    text = str(body)
    assert "cfc_" not in text and "cfs_" not in text
    assert "scan_token_hash" not in text and "sub_token_hash" not in text


def test_device_detail_and_unknown_device(client, register):
    creds = scanned(client, register)
    body = client.get(f"/api/admin/devices/{creds['device_id']}", headers=ADMIN).json()
    assert body["device_id"] == creds["device_id"]
    assert body["node_counts"] == {"xhttp": 5, "ws": 5}
    assert body["pool_size"] == 5
    assert "uuid" not in body
    assert "scan_token_hash" not in body
    unknown = client.get("/api/admin/devices/does-not-exist", headers=ADMIN)
    assert unknown.status_code == 404
    assert unknown.json()["detail"] == "unknown device"


def test_admin_pool_matches_the_device_self_view(client, register):
    creds = scanned(client, register)
    admin_pool = client.get(f"/api/admin/devices/{creds['device_id']}/pool", headers=ADMIN).json()
    device_pool = client.get("/api/pool", headers=auth(creds)).json()
    assert admin_pool["pool"] == device_pool["pool"]
    assert admin_pool["counts"] == {"xhttp": 5, "ws": 5}


# ------------------------------------------------------------------ history
def test_history_is_newest_first_and_bounded(client, register):
    creds = scanned(client, register)
    client.post("/api/scan", json={"results": verify_nodes("xhttp", 1, base=99)}, headers=auth(creds))
    body = client.get(f"/api/admin/devices/{creds['device_id']}/history?limit=5", headers=ADMIN).json()
    assert body["total"] == 11
    assert body["limit"] == 5
    assert len(body["entries"]) == 5
    ids = [entry["id"] for entry in body["entries"]]
    assert ids == sorted(ids, reverse=True)
    assert set(body["entries"][0]) == {
        "id",
        "scanned_at",
        "transport",
        "ip",
        "latency_ms",
        "e2e_ok",
    }


def test_history_filters_and_offset(client, register):
    creds = scanned(client, register)
    xhttp = client.get(
        f"/api/admin/devices/{creds['device_id']}/history?transport=xhttp", headers=ADMIN
    ).json()
    assert xhttp["total"] == 10
    assert {entry["transport"] for entry in xhttp["entries"]} == {"xhttp"}

    full = client.get(
        f"/api/admin/devices/{creds['device_id']}/history?limit=1000", headers=ADMIN
    ).json()["entries"]
    offset = client.get(
        f"/api/admin/devices/{creds['device_id']}/history?limit=3&offset=2", headers=ADMIN
    ).json()
    assert len(offset["entries"]) == 3
    assert [entry["id"] for entry in offset["entries"]] == [entry["id"] for entry in full[2:5]]

    assert (
        client.get(
            f"/api/admin/devices/{creds['device_id']}/history?transport=quic", headers=ADMIN
        ).status_code
        == 400
    )
    clamped = client.get(
        f"/api/admin/devices/{creds['device_id']}/history?limit=99999", headers=ADMIN
    ).json()
    assert clamped["limit"] == 1000


def test_history_is_isolated_per_device(client, register):
    first = register("one")
    second = register("two")
    client.post(
        "/api/scan", json={"results": verify_nodes("xhttp", 5, base=10)}, headers=auth(first)
    )
    client.post(
        "/api/scan", json={"results": verify_nodes("xhttp", 5, base=200)}, headers=auth(second)
    )

    def ips(creds) -> set[str]:
        body = client.get(
            f"/api/admin/devices/{creds['device_id']}/history?limit=1000", headers=ADMIN
        ).json()
        assert body["total"] == 5
        return {entry["ip"] for entry in body["entries"]}

    first_ips, second_ips = ips(first), ips(second)
    assert first_ips and second_ips
    assert first_ips.isdisjoint(second_ips)
    assert all(ip.startswith("104.16.10.") for ip in first_ips)
    assert all(ip.startswith("104.16.200.") for ip in second_ips)


# ------------------------------------------------------------------ invites
def test_invites_list_never_returns_a_code(client, db):
    code = create_invite(db)
    created = client.post("/api/admin/invite", json={"ttl_hours": 1}, headers=ADMIN).json()
    assert created["invite_code"].startswith("cfi_")

    body = client.get("/api/admin/invites", headers=ADMIN).json()
    assert body["count"] == 2
    text = str(body)
    assert code not in text
    assert created["invite_code"] not in text
    for entry in body["invites"]:
        assert len(entry["id"]) == 12
        assert set(entry) == {"id", "created_at", "expires_at", "used_at", "used_by"}


def test_invite_creation_is_validated(client):
    assert (
        client.post("/api/admin/invite", json={"ttl_hours": 0}, headers=ADMIN).status_code == 400
    )
    assert (
        client.post("/api/admin/invite", json={"ttl_hours": 9000}, headers=ADMIN).status_code == 400
    )


def test_admin_responses_are_not_cached(client):
    response = client.get("/api/admin/devices", headers=ADMIN)
    assert "no-store" in response.headers["cache-control"]


def test_admin_token_is_only_accepted_as_a_header(client):
    """A query string must never authenticate an administrative read."""
    for query in (
        "?x_admin_token=admin-test-token",
        "?admin_token=admin-test-token",
        "?token=admin-test-token",
    ):
        assert client.get("/api/admin/devices" + query).status_code == 401
    assert client.get("/api/admin/devices", headers=ADMIN).status_code == 200


# --------------------------------------------------------------- empty state
def test_empty_database_answers_with_empty_collections(client):
    assert client.get("/api/admin/devices", headers=ADMIN).json() == {
        "count": 0,
        "devices": [],
    }
    assert client.get("/api/admin/invites", headers=ADMIN).json() == {
        "count": 0,
        "invites": [],
    }
    version = client.get("/api/admin/version", headers=ADMIN)
    assert version.status_code == 200
    assert version.json()["schema_version"] >= 1
    assert client.get("/api/admin/devices/unknown", headers=ADMIN).status_code == 404
    assert client.get("/api/admin/devices/unknown/pool", headers=ADMIN).status_code == 404
    assert client.get("/api/admin/devices/unknown/history", headers=ADMIN).status_code == 404


def test_history_bounds_reject_nonsense_instead_of_failing(client, register):
    creds = scanned(client, register)
    path = f"/api/admin/devices/{creds['device_id']}/history"

    empty = client.get(path + "?offset=1000000000", headers=ADMIN).json()
    assert empty["offset"] == 1000000000
    assert empty["entries"] == []
    assert empty["total"] == 10

    assert client.get(path + "?limit=0", headers=ADMIN).json()["limit"] == 1
    assert client.get(path + "?limit=-5", headers=ADMIN).json()["limit"] == 1
    assert client.get(path + "?offset=-3", headers=ADMIN).json()["offset"] == 0
    assert len(client.get(path + "?limit=0", headers=ADMIN).json()["entries"]) == 1


# ----------------------------------------------------------------- read-only
def _dump(db) -> dict[str, list[tuple]]:
    tables = [
        row["name"]
        for row in db.all("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
    ]
    return {
        table: [tuple(row) for row in db.all(f"SELECT * FROM {table} ORDER BY rowid")]
        for table in tables
    }


def test_get_requests_do_not_modify_the_database(client, register, db):
    creds = scanned(client, register)
    code = create_invite(db)
    assert client.post("/api/admin/invite", json={"ttl_hours": 2}, headers=ADMIN).status_code == 200

    before = _dump(db)
    device_id = creds["device_id"]
    for path in (
        "/api/admin/version",
        "/api/admin/devices",
        f"/api/admin/devices/{device_id}",
        f"/api/admin/devices/{device_id}/pool",
        f"/api/admin/devices/{device_id}/history?limit=1000",
        "/api/admin/invites",
    ):
        assert client.get(path, headers=ADMIN).status_code == 200, path
    # a failing and an unauthenticated read must not write either
    assert client.get(f"/api/admin/devices/{device_id}/history?transport=quic", headers=ADMIN).status_code == 400
    assert client.get("/api/admin/devices").status_code == 401
    assert _dump(db) == before
    assert code not in str(_dump(db))
