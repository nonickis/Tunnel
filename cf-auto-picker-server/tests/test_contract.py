"""Contract tests against the existing Termux client.

The client code lives in ``engine/cfpicker`` (uploader.py, register.py) and the
payload it sends is fixed.  These tests do not import the client from a remote
place: they rebuild the exact requests the client makes and the exact URIs the
production server emitted, and assert the new server answers them unchanged.
"""

from __future__ import annotations

import base64
import json

from conftest import create_invite, verify_nodes


def scan_payload_from_client() -> dict:
    """The envelope ``engine/cfpicker/uploader.py`` builds."""
    nodes = [
        {
            "transport": "xhttp",
            "ip": f"104.16.5.{i}",
            "port": 443,
            "latency_ms": 120.5 + i,
            "colo": "ARN",
            "checked_at": "2026-12-04T10:00:00+00:00",
        }
        for i in range(1, 6)
    ] + [
        {
            "transport": "ws",
            "ip": f"104.16.6.{i}",
            "port": 2053,
            "latency_ms": 140.0 + i,
            "colo": "ARN",
            "checked_at": "2026-12-04T10:00:00+00:00",
        }
        for i in range(1, 6)
    ]
    return {
        "api_version": 1,
        "device_name": "pixel",
        "scanned_at": "2026-12-04T10:00:00+00:00",
        "nodes": nodes,
    }


def client_headers(creds: dict, payload: dict) -> dict[str, str]:
    """Headers ``uploader._post`` sends, including the real idempotency key."""
    import hashlib

    material = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    key = hashlib.sha256(material).hexdigest()[:48]
    return {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {creds['api_token']}",
        "X-API-Version": "1",
        "Idempotency-Key": key,
        "Accept": "application/json",
        "Cache-Control": "no-store",
    }


def test_client_scan_payload_is_accepted(client, db, register):
    creds = register("pixel")
    payload = scan_payload_from_client()
    response = client.post("/api/scan", json=payload, headers=client_headers(creds, payload))
    assert response.status_code == 200, response.text
    body = response.json()
    # fields the production server returns and the client may read
    for key in ("status", "updated", "preserved_previous", "received"):
        assert key in body
    assert body["status"] == "ok"
    assert body["received"] == 10
    assert body["updated"] == {"xhttp": 5, "ws": 5}


def test_client_retry_with_same_key_does_not_duplicate(client, register):
    creds = register()
    payload = scan_payload_from_client()
    headers = client_headers(creds, payload)
    first = client.post("/api/scan", json=payload, headers=headers).json()
    second = client.post("/api/scan", json=payload, headers=headers).json()
    assert second.get("replayed") is True
    assert second["updated"] == first["updated"]


def test_registration_matches_client_expectations(client, db):
    """``engine/cfpicker/register.py`` requires these exact keys."""
    code = create_invite(db)
    response = client.post(
        "/api/register",
        json={"invite_code": code, "device_name": "pixel", "api_version": 1},
    )
    assert response.status_code == 200
    payload = response.json()
    required = {"api_token", "subscription_token", "vless_uuid"}
    assert required <= set(payload)
    assert payload["api_token"].startswith("cfc_")


def production_uri(uuid: str, transport: str, slot: int, ip: str) -> str:
    """Verbatim algorithm of the production ``app.py`` (owner's VPS)."""
    from urllib.parse import urlencode

    if transport == "xhttp":
        port = 443
        params = {
            "encryption": "none",
            "security": "tls",
            "sni": "vpn.example.com",
            "alpn": "h2,http/1.1",
            "type": "xhttp",
            "path": "/stream-data/media",
            "mode": "auto",
            "extra": json.dumps(
                {"mode": "auto", "xPaddingBytes": "100-1000"}, separators=(",", ":")
            ),
        }
        name = f"CF-XHTTP-{slot:02d}"
    else:
        port = 2053
        params = {
            "encryption": "none",
            "security": "tls",
            "sni": "vpn.example.com",
            "alpn": "http/1.1",
            "type": "ws",
            "host": "vpn.example.com",
            "path": "/stream/media",
        }
        name = f"CF-WS-{slot:02d}"
    return f"vless://{uuid}@{ip}:{port}?{urlencode(params)}#{name}"


def test_subscription_uri_layout_is_byte_identical(tmp_path):
    """With the production hostname configured, URIs match the old server."""
    from fastapi.testclient import TestClient

    from app.main import create_app
    from conftest import make_settings

    settings = make_settings(tmp_path, sni="vpn.example.com")
    uuid = "11111111-2222-3333-4444-555555555555"
    with TestClient(create_app(settings)) as client:
        db = client.app.state.db
        code = create_invite(db)
        creds = client.post("/api/register", json={"invite_code": code}).json()
        assert creds["vless_uuid"] != uuid  # the server always mints its own
        client.post(
            "/api/scan",
            json={"results": verify_nodes("xhttp", 5) + verify_nodes("ws", 5, base=80)},
            headers={"Authorization": f"Bearer {creds['api_token']}"},
        )
        import base64 as b64

        decoded = b64.b64decode(client.get(f"/sub/{creds['subscription_token']}").text).decode()
        lines = decoded.splitlines()
        for index, line in enumerate(lines[:5], start=1):
            expected = production_uri(creds["vless_uuid"], "xhttp", index, f"104.16.10.{index}")
            assert line == expected
        for index, line in enumerate(lines[5:], start=1):
            expected = production_uri(creds["vless_uuid"], "ws", index, f"104.16.80.{index}")
            assert line == expected


def test_production_error_bodies_are_preserved(client):
    assert client.get("/sub/missing").json() == {"detail": "Not found"}
    assert client.post("/api/scan", json={}).json() == {"detail": "missing bearer token"}
    unauthorized = client.post(
        "/api/scan", json={}, headers={"Authorization": "Bearer cfc_nope"}
    )
    assert unauthorized.status_code == 401
    assert unauthorized.json() == {"detail": "invalid or revoked token"}
