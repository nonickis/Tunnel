"""End-to-end API tests: invites, auth, isolation, subscriptions, limits."""

from __future__ import annotations

import base64
import sqlite3

from conftest import ADMIN_HEADERS, ADMIN_TOKEN, auth, register


def node(ip: str = "104.16.1.2", transport: str = "xhttp", port: int = 443, **extra) -> dict:
    return {"transport": transport, "ip": ip, "port": port, "latency_ms": 120.0, "colo": "fra", **extra}


def test_health_and_version(client):
    health = client.get("/health").json()
    assert health["status"] == "ok"
    assert "admin_token" not in str(health).lower()
    version = client.get("/api/version").json()
    assert version["api_version"] == 1
    assert version["min_supported_version"] == 1
    old = client.get("/api/me", headers={"X-API-Version": "0", "Authorization": "Bearer x"})
    assert old.status_code == 426


def test_register_requires_valid_invite(client):
    assert client.post("/api/register", json={"invite_code": "CFP-NOPE-NOPE-NOPE"}).status_code == 400


def test_register_returns_personal_credentials(client, account):
    assert account["api_token"].startswith("cfc_")
    assert account["subscription_token"].startswith("cfs_")
    assert len(account["vless_uuid"]) == 36
    assert account["subscription_url"].endswith(account["subscription_token"])
    assert "picker.example.test" in account["subscription_url"]


def test_token_auth_and_revocation(client, account):
    assert client.get("/api/me").status_code == 401
    assert client.get("/api/me", headers={"Authorization": "Bearer cfc_bogus"}).status_code == 401
    me = client.get("/api/me", headers=auth(account))
    assert me.status_code == 200
    assert me.json()["user_id"] == account["user_id"]

    rotated = client.post(
        f"/admin/api/users/{account['user_id']}/rotate",
        json={"kind": "api"},
        headers=ADMIN_HEADERS,
    )
    assert rotated.status_code == 200
    new_token = rotated.json()["api_token"]
    assert client.get("/api/me", headers=auth(account)).status_code == 401
    assert client.get("/api/me", headers={"Authorization": f"Bearer {new_token}"}).status_code == 200


def test_blocked_user_is_rejected(client, account):
    blocked = client.patch(
        f"/admin/api/users/{account['user_id']}", json={"status": "blocked"}, headers=ADMIN_HEADERS
    )
    assert blocked.status_code == 200
    assert client.get("/api/me", headers=auth(account)).status_code == 403
    assert client.get(f"/sub/{account['subscription_token']}").status_code == 403
    client.patch(
        f"/admin/api/users/{account['user_id']}", json={"status": "active"}, headers=ADMIN_HEADERS
    )
    assert client.get("/api/me", headers=auth(account)).status_code == 200


def test_invite_single_use(client):
    code = client.post(
        "/admin/api/invites",
        json={"max_uses": 1, "ttl_hours": 1},
        headers=ADMIN_HEADERS,
    ).json()["code"]
    register(client, code, "one")
    second = client.post("/api/register", json={"invite_code": code})
    assert second.status_code in {400, 409}


def test_invite_expiry_and_revoke(client, app):
    code = client.post(
        "/admin/api/invites", json={"max_uses": 5, "ttl_hours": 1}, headers=ADMIN_HEADERS
    ).json()
    with app.state.db.tx() as tx:
        tx.execute(
            "UPDATE invite_codes SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?",
            (code["id"],),
        )
    assert client.post("/api/register", json={"invite_code": code["code"]}).status_code == 400

    fresh = client.post(
        "/admin/api/invites", json={"max_uses": 5, "ttl_hours": 1}, headers=ADMIN_HEADERS
    ).json()
    assert client.post(
        f"/admin/api/invites/{fresh['id']}/revoke", headers=ADMIN_HEADERS
    ).status_code == 200
    assert client.post("/api/register", json={"invite_code": fresh["code"]}).status_code == 400


def test_invite_code_not_stored_in_plaintext(client, app, invite):
    with app.state.db.connect() as conn:
        row = conn.execute("SELECT code_hash FROM invite_codes").fetchone()
    assert invite not in row["code_hash"]
    assert len(row["code_hash"]) == 64


def test_user_data_isolation(client, invite, account):
    other = register(client, invite, "beta")
    assert other["user_id"] != account["user_id"]
    assert other["vless_uuid"] != account["vless_uuid"]

    response = client.post("/api/scan", json={"nodes": [node()]}, headers=auth(account))
    assert response.status_code == 200, response.text
    assert response.json()["accepted"] == 1

    mine = client.get("/api/pool", headers=auth(account)).json()
    theirs = client.get("/api/pool", headers=auth(other)).json()
    assert mine["counts"]["xhttp"] == 1
    assert theirs["counts"]["xhttp"] == 0
    assert "104.16.1.2" in str(mine)
    assert "104.16.1.2" not in str(theirs)

    mine_sub = client.get(f"/sub/{account['subscription_token']}").text
    theirs_sub = client.get(f"/sub/{other['subscription_token']}").text
    decoded_mine = base64.b64decode(mine_sub).decode()
    decoded_theirs = base64.b64decode(theirs_sub).decode()
    assert account["vless_uuid"] in decoded_mine
    assert "104.16.1.2" in decoded_mine
    assert account["vless_uuid"] not in decoded_theirs
    assert decoded_theirs == ""


def test_subscription_never_leaks_origin_or_other_users(client, account, app):
    client.post("/api/scan", json={"nodes": [node()]}, headers=auth(account))
    response = client.get(f"/sub/{account['subscription_token']}")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-picker-nodes"] == "1"
    body = base64.b64decode(response.text).decode()
    assert body.startswith("vless://")
    # Every endpoint in the subscription is a node from this user's pool.
    import re

    assert re.findall(r"@([0-9.]+):", body) == ["104.16.1.2"]
    assert "origin" not in body.lower()
    json_body = client.get(f"/sub/{account['subscription_token']}/json").json()
    assert json_body["node_count"] == 1
    assert json_body["nodes"][0]["ip"] == "104.16.1.2"
    assert "origin" not in str(json_body).lower()


def test_empty_pool_subscription(client, account):
    response = client.get(f"/sub/{account['subscription_token']}")
    assert response.status_code == 200
    assert response.headers["x-picker-nodes"] == "0"
    assert base64.b64decode(response.text) == b""
    assert client.get(f"/sub/{account['subscription_token']}/json").json()["note"] == "empty_pool"
    assert client.get("/sub/cfs_does-not-exist").status_code == 404


def test_scan_validation(client, account):
    bad = client.post(
        "/api/scan",
        json={"nodes": [
            node("10.0.0.5"),
            node("104.16.1.3", port=2053),
            node("104.16.1.4", transport="ws", port=443),
            node("104.16.1.2"),
            node("104.16.1.2"),
        ]},
        headers=auth(account),
    )
    assert bad.status_code == 200
    body = bad.json()
    assert body["accepted"] == 1
    assert body["rejected"] == 4
    reasons = {item["reason"] for item in body["rejected_items"]}
    assert {"invalid_ip", "unexpected_port", "duplicate_in_payload"} <= reasons


def test_scan_rejects_oversized_and_bad_types(client, account):
    too_many = {"nodes": [node(f"104.16.1.{i}") for i in range(1, 40)] * 15}
    response = client.post("/api/scan", json=too_many, headers=auth(account))
    assert response.status_code == 413
    invalid = client.post(
        "/api/scan", json={"nodes": [{"transport": "grpc", "ip": "104.16.1.2", "port": 443}]},
        headers=auth(account),
    )
    assert invalid.status_code == 422


def test_idempotent_upload(client, account):
    payload = {"nodes": [node()]}
    headers = {**auth(account), "Idempotency-Key": "batch-0001"}
    first = client.post("/api/scan", json=payload, headers=headers)
    second = client.post("/api/scan", json=payload, headers=headers)
    assert first.status_code == second.status_code == 200
    assert first.json()["replayed"] is False
    assert second.json()["replayed"] is True
    assert client.get("/api/pool", headers=auth(account)).json()["counts"]["xhttp"] == 1


def test_node_limit_is_enforced(client, account):
    client.patch(
        f"/admin/api/users/{account['user_id']}", json={"max_nodes": 2}, headers=ADMIN_HEADERS
    )
    response = client.post(
        "/api/scan",
        json={"nodes": [node("104.16.2.1"), node("104.16.2.2"), node("104.16.2.3")]},
        headers=auth(account),
    )
    body = response.json()
    assert body["accepted"] == 2
    assert body["rejected"] == 1
    assert body["rejected_items"][-1]["reason"] == "user_node_limit"


def test_node_expiry(client, account, app):
    client.post("/api/scan", json={"nodes": [node()]}, headers=auth(account))
    with app.state.db.tx() as tx:
        tx.execute("UPDATE user_nodes SET expires_at = '2000-01-01T00:00:00+00:00'")
    pool = client.get("/api/pool", headers=auth(account)).json()
    assert pool["counts"]["xhttp"] == 0
    assert base64.b64decode(
        client.get(f"/sub/{account['subscription_token']}").text
    ) == b""


def test_quarantine_own_node(client, account):
    client.post("/api/scan", json={"nodes": [node()]}, headers=auth(account))
    assert client.post(
        "/api/nodes/xhttp/104.16.1.2/quarantine", headers=auth(account)
    ).status_code == 200
    assert client.get("/api/pool", headers=auth(account)).json()["counts"]["xhttp"] == 0
    assert client.post(
        "/api/nodes/xhttp/104.16.9.9/quarantine", headers=auth(account)
    ).status_code == 404


def test_subscription_settings(client, account):
    client.post(
        "/api/scan",
        json={"nodes": [node("104.16.3.1"), node("104.16.3.2", "ws", 2053)]},
        headers=auth(account),
    )
    response = client.put(
        "/api/subscription-settings",
        json={"include_xhttp": False, "include_ws": True, "name_template": "only-{transport}"},
        headers=auth(account),
    )
    assert response.status_code == 200
    body = base64.b64decode(client.get(f"/sub/{account['subscription_token']}").text).decode()
    assert "type=ws" in body
    assert "type=xhttp" not in body
    assert client.put(
        "/api/subscription-settings",
        json={"include_xhttp": False, "include_ws": False},
        headers=auth(account),
    ).status_code == 400


def test_admin_requires_token(client):
    assert client.get("/admin/api/overview").status_code == 401
    assert client.get("/admin/api/overview", headers={"X-Admin-Token": "wrong"}).status_code == 401
    assert client.get("/admin/api/overview", headers=ADMIN_HEADERS).status_code == 200


def test_admin_read_only_scans_endpoint(client, account):
    assert client.get("/admin/api/scans").status_code == 401
    response = client.get("/admin/api/scans?limit=10", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    assert isinstance(response.json()["scans"], list)
    assert "payload_hash" not in str(response.json())


def test_admin_disabled(client, tmp_path):
    from app.config import Settings
    from app.main import create_app
    from fastapi.testclient import TestClient

    settings = Settings(
        db_path=tmp_path / "off.db",
        admin_token="",
        token_pepper="p",
        session_secret="s",
    )
    with TestClient(create_app(settings)) as off:
        assert off.get("/admin/api/overview", headers=ADMIN_HEADERS).status_code == 503
        assert "disabled" in off.post("/admin/api/login", json={"token": "x" * 12}).text


def test_admin_cookie_login_and_csrf(client):
    login = client.post("/admin/api/login", json={"token": ADMIN_TOKEN})
    assert login.status_code == 200
    assert "cfp_admin" in login.cookies
    assert client.get("/admin/api/overview").status_code == 200
    # cookie-authenticated mutation without the CSRF header is rejected
    missing = client.patch(
        "/admin/api/users/usr_missing", json={"status": "blocked"}, headers={"X-CSRF": ""}
    )
    assert missing.status_code == 403
    assert client.post("/admin/api/logout").status_code == 200


def test_admin_audit_log(client, account):
    entries = client.get("/admin/api/audit", headers=ADMIN_HEADERS).json()["entries"]
    actions = {item["action"] for item in entries}
    assert "invite.create" in actions
    assert "user.register" in actions


def test_no_secrets_in_error_bodies(client):
    response = client.post("/api/register", json={"invite_code": "CFP-AAAA-BBBB-CCCC"})
    text = response.text.lower()
    assert "pepper" not in text
    assert "admin_token" not in text
    assert "traceback" not in text


def test_database_stores_hashes_only(client, account, app):
    with app.state.db.connect() as conn:
        tokens = conn.execute("SELECT token_hash FROM user_tokens").fetchall()
    hashes = {row["token_hash"] for row in tokens}
    assert account["api_token"] not in hashes
    assert all(len(value) == 64 for value in hashes)
