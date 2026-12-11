"""Uploader: only strict-confirmed Stage 2 passes may reach the payload."""

from __future__ import annotations

import json

import pytest

from cfpicker.uploader import UploadError, build_payload, upload_results

UUID = "11111111-2222-3333-4444-555555555555"


def row(ip: str = "104.16.12.34", transport: str = "xhttp", **overrides) -> dict:
    payload = {
        "transport": transport,
        "ip": ip,
        "port": 443 if transport == "xhttp" else 2053,
        "e2e_ok": True,
        "mode": "strict",
        "http_code": 200,
        "trace_complete": True,
        "exit_ip": "1.2.3.4",
        "exit_ip_verified": True,
        "error": None,
        "error_stage": None,
        "colo": "ARN",
        "e2e_latency_ms": 512.7,
        "tls_latency_ms": 181.4,
    }
    payload.update(overrides)
    return payload


def ips(payload: dict) -> list[tuple[str, str]]:
    return [(node["transport"], node["ip"]) for node in payload["nodes"]]


def test_strict_pass_is_uploaded():
    payload = build_payload([row()], "desktop")
    assert ips(payload) == [("xhttp", "104.16.12.34")]
    assert payload["nodes"][0]["latency_ms"] == 512.7


def test_compat_result_is_excluded_even_with_e2e_ok():
    payload = build_payload([row(mode="compat")])
    assert payload["nodes"] == []


def test_failed_result_is_excluded():
    payload = build_payload([row(e2e_ok=False, http_code=0, trace_complete=False,
                                 exit_ip=None, exit_ip_verified=False, error="timeout")])
    assert payload["nodes"] == []


def test_incomplete_trace_is_excluded():
    payload = build_payload([row(trace_complete=False)])
    assert payload["nodes"] == []


def test_http_403_is_excluded():
    payload = build_payload([row(http_code=403)])
    assert payload["nodes"] == []


@pytest.mark.parametrize("exit_ip", [None, "", "10.0.0.1", "not-an-ip"])
def test_unconfirmed_public_egress_is_excluded(exit_ip):
    payload = build_payload([row(exit_ip=exit_ip, exit_ip_verified=False)])
    assert payload["nodes"] == []


def test_expected_egress_mismatch_is_excluded():
    mismatch = row(
        e2e_ok=False,
        exit_ip="1.2.3.6",
        exit_ip_verified=False,
        error="exit_ip_mismatch",
        error_stage="egress",
    )
    assert build_payload([mismatch])["nodes"] == []

    lying = row(error="exit_ip_mismatch", exit_ip_verified=False, exit_ip="1.2.3.6")
    assert build_payload([lying])["nodes"] == []


def test_xhttp_pass_does_not_make_ws_a_pass():
    payload = build_payload([
        row("104.16.1.5", "xhttp"),
        row("104.16.1.5", "ws", e2e_ok=False, error="timeout", http_code=0,
            trace_complete=False, exit_ip=None, exit_ip_verified=False),
    ])
    assert ips(payload) == [("xhttp", "104.16.1.5")]


def test_ws_pass_does_not_make_xhttp_a_pass():
    payload = build_payload([
        row("104.16.1.6", "ws"),
        row("104.16.1.6", "xhttp", mode="compat"),
    ])
    assert ips(payload) == [("ws", "104.16.1.6")]


def test_duplicate_pairs_produce_one_node():
    payload = build_payload([
        row("104.16.1.7", "xhttp", e2e_latency_ms=900.0),
        row("104.16.1.7", "xhttp", e2e_latency_ms=120.0),
        row("104.16.1.7", "ws"),
    ])
    assert ips(payload) == [("xhttp", "104.16.1.7"), ("ws", "104.16.1.7")]
    assert len(payload["nodes"]) == 2


def test_old_payload_format_is_preserved():
    payload = build_payload([row()], "device-name")
    assert set(payload) == {"api_version", "device_name", "scanned_at", "nodes"}
    node = payload["nodes"][0]
    assert set(node) == {"transport", "ip", "port", "latency_ms", "colo", "checked_at"}
    assert isinstance(node["port"], int)
    assert payload["device_name"] == "device-name"
    text = json.dumps(payload)
    assert UUID not in text
    assert "uuid" not in text.lower()
    assert "token" not in text.lower()


def test_latency_falls_back_to_the_tls_measurement():
    payload = build_payload([row(e2e_latency_ms=None)])
    assert payload["nodes"][0]["latency_ms"] == 181.4


def test_no_strict_pass_creates_no_fake_nodes(monkeypatch):
    payload = build_payload([row(mode="compat"), row(e2e_ok=False, error="timeout")])
    assert payload["nodes"] == []

    def forbidden(*args, **kwargs):  # pragma: no cover - must never run
        raise AssertionError("nothing may be posted without a strict PASS")

    monkeypatch.setattr("cfpicker.uploader._post", forbidden)
    with pytest.raises(UploadError):
        upload_results("https://picker.test", "cfc_token", [row(mode="compat")])


def test_non_dict_rows_are_ignored():
    payload = build_payload([None, "row", {}, row()])  # type: ignore[list-item]
    assert ips(payload) == [("xhttp", "104.16.12.34")]
