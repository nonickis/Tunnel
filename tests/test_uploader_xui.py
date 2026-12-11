"""Stage 3 uploader and the 3x-ui client, both without real network calls."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from cfpicker.uploader import (
    UploadError,
    build_payload,
    payload_idempotency_key,
    upload_results,
)
from app.xui import XUIClient, XUIError, load_token

SECRET_UUID = "11111111-2222-3333-4444-555555555555"


def e2e(ok: bool, ip: str = "104.16.1.2") -> dict:
    """A Stage 2 row; ``ok=True`` means a full strict PASS."""
    return {
        "transport": "xhttp",
        "ip": ip,
        "port": 443,
        "e2e_ok": ok,
        "mode": "strict",
        "http_code": 200 if ok else 0,
        "trace_complete": bool(ok),
        "exit_ip": "203.0.113.1" if ok else None,
        "exit_ip_verified": bool(ok),
        "error": None if ok else "timeout",
        "e2e_latency_ms": 321.0,
        "colo": "FRA",
    }


def test_payload_contains_only_verified_nodes_and_no_secrets():
    payload = build_payload([e2e(True), e2e(False, "104.16.1.3"), e2e(True)], "desk")
    assert [n["ip"] for n in payload["nodes"]] == ["104.16.1.2"]
    text = json.dumps(payload)
    assert SECRET_UUID not in text
    assert "token" not in text.lower()
    assert "uuid" not in text.lower()
    assert payload["nodes"][0]["port"] == 443


def test_idempotency_key_is_stable():
    payload = build_payload([e2e(True)])
    assert payload_idempotency_key(payload) == payload_idempotency_key(payload)
    other = build_payload([e2e(True, "104.16.1.9")])
    assert payload_idempotency_key(payload) != payload_idempotency_key(other)


def test_upload_retries_server_errors(monkeypatch):
    import urllib.error

    calls = {"n": 0}
    sleeps: list[float] = []

    def fake_post(url, body, token, key, timeout):
        calls["n"] += 1
        if calls["n"] < 3:
            raise urllib.error.HTTPError(url, 503, "busy", {}, None)
        return 200, json.dumps({"accepted": 1, "duplicates": 0}).encode()

    monkeypatch.setattr("cfpicker.uploader._post", fake_post)
    result = upload_results(
        "https://picker.test", "cfc_token", [e2e(True)], sleep=sleeps.append
    )
    assert result.accepted == 1
    assert result.attempts == 3
    assert len(sleeps) == 2


def test_upload_does_not_retry_4xx(monkeypatch):
    import urllib.error

    calls = {"n": 0}

    def fake_post(url, body, token, key, timeout):
        calls["n"] += 1
        raise urllib.error.HTTPError(url, 422, "nope", {}, None)

    monkeypatch.setattr("cfpicker.uploader._post", fake_post)
    with pytest.raises(UploadError) as exc:
        upload_results("https://picker.test", "cfc_token", [e2e(True)])
    assert exc.value.status == 422
    assert calls["n"] == 1


def test_upload_rejects_empty_results():
    with pytest.raises(UploadError):
        upload_results("https://picker.test", "cfc_token", [e2e(False)])
    with pytest.raises(UploadError):
        upload_results("https://picker.test", "", [e2e(True)])


# ----------------------------------------------------------------------- X-UI
def make_client(handler, **kwargs) -> XUIClient:
    return XUIClient(
        "http://127.0.0.1:30626",
        token="top-secret-token",
        transport=httpx.MockTransport(handler),
        **kwargs,
    )


def test_xui_rejects_remote_base_url(tmp_path: Path):
    with pytest.raises(XUIError):
        XUIClient("http://example.com:30626", token="x")


def test_xui_token_loader(tmp_path: Path):
    token_file = tmp_path / "token"
    token_file.write_text("abc123\n")
    assert load_token(token_file) == "abc123"
    with pytest.raises(XUIError):
        load_token(tmp_path / "missing")


def test_xui_auth_header_and_error_redaction():
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization", "")
        return httpx.Response(401, json={"success": False, "msg": "bad token"})

    with make_client(handler) as client:
        with pytest.raises(XUIError) as exc:
            client.list_inbounds()
    assert seen["auth"] == "Bearer top-secret-token"
    assert exc.value.kind == "auth"
    assert "top-secret-token" not in str(exc.value)


def test_xui_reads_inbounds_and_clients():
    inbounds = [
        {
            "id": 1,
            "port": 443,
            "protocol": "vless",
            "settings": json.dumps({"clients": [{"email": "cfp-abcd", "id": SECRET_UUID}]}),
        }
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/panel/api/inbounds/list"
        return httpx.Response(200, json={"success": True, "obj": inbounds})

    with make_client(handler) as client:
        assert client.health()["inbounds"] == 1
        found = client.find_client("cfp-abcd")
    assert found["inbound_id"] == 1
    assert found["client"]["id"] == SECRET_UUID


def test_xui_retries_transient_5xx():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(500, text="boom")
        return httpx.Response(200, json={"success": True, "obj": []})

    with make_client(handler, retries=2) as client:
        assert client.list_inbounds() == []
    assert calls["n"] == 3


def test_xui_add_client_is_idempotent():
    posts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "obj": [
                        {
                            "id": 1,
                            "settings": json.dumps({"clients": [{"email": "cfp-x"}]}),
                        }
                    ],
                },
            )
        posts.append(request.url.path)
        return httpx.Response(200, json={"success": True})

    with make_client(handler) as client:
        result = client.add_client(email="cfp-x", uuid=SECRET_UUID, inbound_ids=[1])
    assert result["created"] is False
    assert posts == []


def test_xui_client_ips_uses_the_bulk_endpoint_that_really_exists():
    """`/panel/api/clients/ips/{email}` is 404 on 3.11.0; only the bulk route works."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(
            200,
            json={
                "success": True,
                "obj": [
                    {"id": 1, "clientEmail": "a@b", "ips": [{"ip": "203.0.113.5", "timestamp": 1}]},
                    {"id": 2, "clientEmail": "other", "ips": [{"ip": "203.0.113.6", "timestamp": 2}]},
                ],
            },
        )

    with make_client(handler) as client:
        assert client.client_ips("a@b") == ["203.0.113.5"]
        assert client.client_ips("missing") == []
    assert seen == ["/panel/api/server/clientIps", "/panel/api/server/clientIps"]
