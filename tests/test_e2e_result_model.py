"""E2eResult: the optional fingerprint field and JSON compatibility."""

from __future__ import annotations

from cfpicker.models import E2eResult


def make(**overrides) -> E2eResult:
    payload = {
        "ip": "104.16.1.2",
        "prefix": "104.16.1.0/24",
        "prefix16": "104.16",
        "transport": "xhttp",
        "port": 443,
        "tls_latency_ms": 181.4,
        "e2e_latency_ms": 512.7,
        "http_code": 200,
        "body_bytes": 512,
        "trace_complete": True,
        "exit_ip": "1.2.3.4",
        "exit_ip_verified": True,
        "colo": "ARN",
        "e2e_ok": True,
        "mode": "strict",
        "error": None,
        "error_stage": None,
        "error_detail": None,
        "attempts_count": 2,
        "attempt_history": [{"attempt": 1, "ok": True}],
        "final_error": None,
        "transient": False,
    }
    payload.update(overrides)
    return E2eResult(**payload)


def test_fingerprint_roundtrip():
    result = make(fingerprint="a" * 64)
    data = result.to_dict()
    assert data["fingerprint"] == "a" * 64
    restored = E2eResult.from_dict(data)
    assert restored == result
    assert restored.fingerprint == "a" * 64


def test_fingerprint_defaults_to_none():
    result = make()
    assert result.fingerprint is None
    assert E2eResult(
        ip="104.16.1.2", prefix=None, prefix16=None, transport="ws", port=2053
    ).fingerprint is None


def test_old_json_without_fingerprint_still_loads():
    """A result saved before the field existed has no ``fingerprint`` key."""
    data = make(fingerprint="deadbeef").to_dict()
    del data["fingerprint"]
    restored = E2eResult.from_dict(data)
    assert restored.fingerprint is None
    assert restored.ip == "104.16.1.2"
    assert restored.e2e_ok is True


def test_very_old_json_without_retry_fields_still_loads():
    data = {
        "ip": "104.16.1.3",
        "prefix": "104.16.1.0/24",
        "prefix16": "104.16",
        "transport": "ws",
        "port": 2053,
        "e2e_latency_ms": 480.0,
        "http_code": 200,
        "trace_complete": True,
        "exit_ip": "1.2.3.4",
        "exit_ip_verified": True,
        "colo": "FRA",
        "e2e_ok": True,
        "mode": "strict",
        "error": None,
    }
    restored = E2eResult.from_dict(data)
    assert restored.fingerprint is None
    assert restored.attempts_count == 1
    assert restored.attempt_history == []
    assert restored.transient is False


def test_existing_fields_are_unchanged_by_the_new_field():
    result = make(fingerprint="f" * 64)
    data = result.to_dict()
    assert data["mode"] == "strict"
    assert data["attempt_history"] == [{"attempt": 1, "ok": True}]
    assert data["attempts_count"] == 2
    assert data["transient"] is False
    assert "uuid" not in data
    assert set(data) == set(E2eResult.__dataclass_fields__)


def test_unknown_keys_are_still_ignored():
    data = make().to_dict()
    data["future_field"] = {"x": 1}
    restored = E2eResult.from_dict(data)
    assert restored.ip == "104.16.1.2"


def test_positional_calls_are_not_broken():
    """``fingerprint`` was appended last, so existing positional calls work."""
    result = E2eResult("104.16.1.2", "104.16.1.0/24", "104.16", "xhttp", 443)
    assert result.transport == "xhttp"
    assert result.port == 443
    assert result.fingerprint is None

    full = E2eResult(
        "104.16.1.4", "104.16.1.0/24", "104.16", "ws", 2053,
        100.0, 200.0, 200, 512, True, "1.2.3.4", True, "ARN", True,
        "strict", None, None, None,
    )
    assert full.error_detail is None
    assert full.exit_ip_verified is True
    assert full.fingerprint is None


def test_a_fingerprint_is_not_a_uuid():
    result = make(fingerprint="0" * 64)
    assert "1111" not in (result.fingerprint or "")
    assert len(result.fingerprint or "") == 64
