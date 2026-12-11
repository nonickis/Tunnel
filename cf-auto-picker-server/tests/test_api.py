"""API behaviour: registration, tokens, device isolation, pools, subscriptions."""

from __future__ import annotations

import base64

from conftest import create_invite, verify_nodes


def auth(creds: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {creds['api_token']}"}


# ------------------------------------------------------------------ register
def test_register_returns_personal_credentials(client, db, register):
    creds = register("pixel")
    assert creds["api_token"].startswith("cfc_")
    assert creds["subscription_token"].startswith("cfs_")
    assert len(creds["vless_uuid"]) == 36
    assert creds["subscription_url"].endswith(creds["subscription_token"])
    assert creds["subscription_url"].startswith("https://picker.example.test/sub/")
    assert creds["token_prefix"] == creds["api_token"][:8]


def test_invite_is_single_use(client, db):
    code = create_invite(db)
    body = {"invite_code": code, "device_name": "a"}
    assert client.post("/api/register", json=body).status_code == 200
    second = client.post("/api/register", json=body)
    # production answers 403 for a used invitation, so a client that only checks
    # the status code sees the same thing it always did
    assert second.status_code == 403
    assert "already used" in second.json()["detail"]


def test_expired_invite_is_rejected(client, db):
    code = create_invite(db, hours=-1)
    response = client.post("/api/register", json={"invite_code": code})
    assert response.status_code == 403
    assert "expired" in response.json()["detail"].lower()


def test_unknown_invite_and_missing_code(client):
    assert client.post("/api/register", json={"invite_code": "cfi_nope"}).status_code == 403
    assert client.post("/api/register", json={}).status_code == 400


def test_devices_get_distinct_credentials(client, register):
    first = register("one")
    second = register("two")
    assert first["api_token"] != second["api_token"]
    assert first["subscription_token"] != second["subscription_token"]
    assert first["vless_uuid"] != second["vless_uuid"]


def test_registration_can_be_disabled(settings, tmp_path):
    from fastapi.testclient import TestClient

    from app.db import Database
    from app.main import create_app
    from conftest import make_settings

    disabled = make_settings(tmp_path, allow_registration=False)
    db = Database(disabled.db_path)
    db.migrate()
    code = create_invite(db)
    with TestClient(create_app(disabled)) as client:
        assert client.post("/api/register", json={"invite_code": code}).status_code == 403


# ---------------------------------------------------------------------- auth
def test_scan_requires_bearer_token(client, register):
    register()
    assert client.post("/api/scan", json={"results": []}).status_code == 401
    bad = client.post(
        "/api/scan", json={"results": []}, headers={"Authorization": "Bearer cfc_wrong"}
    )
    assert bad.status_code == 401
    assert bad.json()["detail"] == "invalid or revoked token"


def test_blocked_device_looks_like_an_unknown_one(client, db, register):
    """Production filtered ``active = 1`` in the token lookup itself."""
    creds = register()
    with db.tx() as tx:
        tx.execute("UPDATE devices SET active = 0")
    response = client.post("/api/scan", json={"results": []}, headers=auth(creds))
    assert response.status_code == 401
    assert client.get(f"/sub/{creds['subscription_token']}").status_code == 404


# ----------------------------------------------------------------------- scan
def test_scan_with_full_pool_fills_five_slots(client, register):
    creds = register()
    response = client.post("/api/scan", json={"results": verify_nodes("xhttp", 7)}, headers=auth(creds))
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["device_id"] == creds["device_id"]
    # production reports both transports on every scan, even the untouched one
    assert body["updated"] == {"xhttp": 5, "ws": 0}
    assert body["preserved_previous"] == {}
    pool = client.get("/api/pool", headers=auth(creds)).json()
    assert pool["counts"]["xhttp"] == 5
    # the five fastest survive
    latencies = [node["latency_ms"] for node in pool["pool"]["xhttp"]]
    assert latencies == [100.0, 101.0, 102.0, 103.0, 104.0]


def test_scan_with_too_few_nodes_reranks_with_the_history(client, register):
    creds = register()
    client.post("/api/scan", json={"results": verify_nodes("xhttp", 5)}, headers=auth(creds))
    response = client.post(
        "/api/scan",
        json={"results": verify_nodes("xhttp", 3, base=99, latency=10)},
        headers=auth(creds),
    )
    body = response.json()
    # the live server ranks the new nodes together with the verified ones of the
    # last 24 hours, so the pool is refreshed rather than frozen
    assert body["updated"] == {"xhttp": 5, "ws": 0}
    pool = client.get("/api/pool", headers=auth(creds)).json()
    assert pool["counts"]["xhttp"] == 5
    assert [n["latency_ms"] for n in pool["pool"]["xhttp"]] == [10.0, 11.0, 12.0, 100.0, 101.0]


def test_first_scan_bootstraps_with_fewer_nodes(client, register):
    creds = register()
    body = client.post(
        "/api/scan", json={"results": verify_nodes("xhttp", 2)}, headers=auth(creds)
    ).json()
    assert body["updated"] == {"xhttp": 2, "ws": 0}


def test_failed_scan_keeps_the_verified_history(client, register):
    """A scan of failing *other* addresses does not evict the verified ones."""
    creds = register()
    client.post("/api/scan", json={"results": verify_nodes("xhttp", 5)}, headers=auth(creds))
    failing = [dict(node, e2e_ok=False) for node in verify_nodes("xhttp", 5, base=200)]
    body = client.post("/api/scan", json={"results": failing}, headers=auth(creds)).json()
    assert body["updated"] == {"xhttp": 5, "ws": 0}
    pool = client.get("/api/pool", headers=auth(creds)).json()["pool"]["xhttp"]
    assert [node["ip"] for node in pool] == [f"104.16.10.{i}" for i in range(1, 6)]


def test_transports_are_independent(client, register):
    creds = register()
    client.post("/api/scan", json={"results": verify_nodes("xhttp", 5)}, headers=auth(creds))
    body = client.post(
        "/api/scan", json={"results": verify_nodes("ws", 6, base=50)}, headers=auth(creds)
    ).json()
    assert body["updated"] == {"xhttp": 5, "ws": 5}
    counts = client.get("/api/pool", headers=auth(creds)).json()["counts"]
    assert counts["xhttp"] == 5 and counts["ws"] == 5


def test_device_pools_and_history_are_isolated(client, db, register):
    first = register("one")
    second = register("two")
    client.post("/api/scan", json={"results": verify_nodes("xhttp", 5)}, headers=auth(first))
    assert client.get("/api/pool", headers=auth(second)).json()["counts"]["xhttp"] == 0
    rows = db.all("SELECT DISTINCT device_id FROM scan_history")
    assert len(rows) == 1
    assert rows[0]["device_id"] != second["device_id"]


def test_envelope_and_legacy_payloads_agree(client, register):
    creds = register()
    legacy = verify_nodes("xhttp", 5)
    nodes = [
        {
            "transport": node["transport"],
            "ip": node["ip"],
            "port": 443,
            "latency_ms": node["latency_ms"],
        }
        for node in legacy
    ]
    body = client.post(
        "/api/scan",
        json={"api_version": 1, "device_name": "phone", "scanned_at": "2026-12-04T00:00:00+00:00", "nodes": nodes},
        headers=auth(creds),
    ).json()
    assert body["updated"] == {"xhttp": 5, "ws": 0}
    assert body["accepted"] == 5


def test_invalid_items_are_counted_not_fatal(client, register):
    creds = register()
    payload = verify_nodes("xhttp", 5) + [
        {"transport": "grpc", "ip": "104.16.1.1", "latency_ms": 10, "e2e_ok": True},
        {"transport": "ws", "ip": "10.0.0.1", "latency_ms": 10, "e2e_ok": True},
        {"transport": "ws", "ip": "104.16.2.1", "latency_ms": 0, "e2e_ok": True},
        {"transport": "ws", "ip": "not-an-ip", "latency_ms": 10, "e2e_ok": True},
        # production ignores ``port``: a custom scanner port is still a node
        {"transport": "ws", "ip": "104.16.3.1", "latency_ms": 10, "e2e_ok": True, "port": 9999},
        "garbage",
    ]
    body = client.post("/api/scan", json={"results": payload}, headers=auth(creds)).json()
    assert body["accepted"] == 6
    assert body["rejected"] == 5
    assert body["received"] == 11
    pool = client.get("/api/pool", headers=auth(creds)).json()
    assert pool["counts"] == {"xhttp": 5, "ws": 1}


def test_oversized_payload_is_rejected(client, register):
    creds = register()
    payload = verify_nodes("xhttp", 2001)
    response = client.post("/api/scan", json={"results": payload}, headers=auth(creds))
    assert response.status_code == 400
    assert "max 2000" in response.json()["detail"]


def test_idempotency_key_replays_stored_response(client, register):
    creds = register()
    headers = dict(auth(creds), **{"Idempotency-Key": "abc123"})
    body = {"results": verify_nodes("xhttp", 5)}
    first = client.post("/api/scan", json=body, headers=headers).json()
    second = client.post("/api/scan", json=body, headers=headers).json()
    assert "replayed" not in first
    assert second["replayed"] is True
    assert second["updated"] == first["updated"]


def test_invalid_idempotency_key_is_refused(client, register):
    creds = register()
    headers = dict(auth(creds), **{"Idempotency-Key": "bad key!"})
    response = client.post("/api/scan", json={"results": []}, headers=headers)
    assert response.status_code == 400


# --------------------------------------------------------------- subscription
def test_subscription_needs_both_transports(client, register):
    creds = register()
    client.post("/api/scan", json={"results": verify_nodes("xhttp", 5)}, headers=auth(creds))
    response = client.get(f"/sub/{creds['subscription_token']}")
    assert response.status_code == 503
    assert "both transports" in response.json()["detail"]


def test_subscription_returns_device_nodes_only(client, register):
    first = register("one")
    second = register("two")
    client.post("/api/scan", json={"results": verify_nodes("xhttp", 5)}, headers=auth(first))
    client.post("/api/scan", json={"results": verify_nodes("ws", 5, base=60)}, headers=auth(first))
    client.post("/api/scan", json={"results": verify_nodes("ws", 5, base=70)}, headers=auth(second))

    response = client.get(f"/sub/{first['subscription_token']}")
    assert response.status_code == 200
    assert "no-store" in response.headers["cache-control"]
    decoded = base64.b64decode(response.text).decode()
    lines = decoded.splitlines()
    assert len(lines) == 10
    assert all(line.startswith(f"vless://{first['vless_uuid']}@") for line in lines)
    assert first["vless_uuid"] not in client.get(f"/sub/{second['subscription_token']}").text
    assert ":443?" in lines[0] and ":2053?" in lines[-1]
    assert "#CF-XHTTP-01" in lines[0] and "#CF-WS-05" in lines[-1]


def test_subscription_unknown_token_is_404(client):
    assert client.get("/sub/cfs_nope").status_code == 404


def test_health_and_version(client):
    assert client.get("/health").json()["status"] == "ok"
    version = client.get("/api/version").json()
    assert version["server"] == "cf-auto-picker-server"
    assert version["schema_version"] == 2


# ------------------------------------------------------------------ admin API
def test_admin_endpoints_require_admin_token(client):
    assert client.get("/api/admin/devices").status_code == 401
    assert client.get("/api/admin/devices", headers={"X-Admin-Token": "wrong"}).status_code == 401
    ok = client.get("/api/admin/devices", headers={"X-Admin-Token": "admin-test-token"})
    assert ok.status_code == 200


def test_admin_can_create_invite_that_registers(client, db):
    created = client.post(
        "/api/admin/invite", json={"ttl_hours": 2}, headers={"X-Admin-Token": "admin-test-token"}
    ).json()
    assert created["invite_code"].startswith("cfi_")
    response = client.post("/api/register", json={"invite_code": created["invite_code"]})
    assert response.status_code == 200


def test_admin_disabled_without_token(settings, tmp_path):
    from fastapi.testclient import TestClient

    from app.main import create_app
    from conftest import make_settings

    no_admin = make_settings(tmp_path, admin_token="")
    with TestClient(create_app(no_admin)) as client:
        assert client.get("/api/admin/devices", headers={"X-Admin-Token": "x"}).status_code == 503


def test_me_reports_pool_state(client, register):
    creds = register()
    body = client.get("/api/me", headers=auth(creds)).json()
    assert body["device_id"] == creds["device_id"]
    assert body["node_counts"] == {"xhttp": 0, "ws": 0}
    assert body["pool_size"] == 5
