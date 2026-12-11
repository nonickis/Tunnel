"""Stage 2 retries: classification, budget, history and cancellation.

``cfpicker.stage2.verify_candidate`` is replaced with a scripted fake for every
test, so nothing here starts Xray or touches the network.
"""

from __future__ import annotations

import json

import pytest

from cfpicker.config import E2eConfig, Profile
from cfpicker.models import E2eResult
from cfpicker.stage2 import is_transient, verify_candidate_with_retries

UUID = "11111111-2222-3333-4444-555555555555"


def profile() -> Profile:
    return Profile(vless_uuid=UUID, xray_path="xray")


def candidate(transport: str = "xhttp", ip: str = "104.16.1.2") -> dict:
    return {
        "ip": ip,
        "transport": transport,
        "prefix": "104.16.1.0/24",
        "prefix16": "104.16",
        "latency_ms": 150.0,
    }


def make_result(spec: dict, item: dict) -> E2eResult:
    payload = {
        "e2e_ok": False,
        "error": None,
        "error_stage": None,
        "http_code": 0,
        "e2e_latency_ms": None,
        **spec,
    }
    return E2eResult(
        ip=item["ip"],
        prefix=item.get("prefix"),
        prefix16=item.get("prefix16"),
        transport=item["transport"],
        port=443,
        mode="strict",
        **payload,
    )


def install(monkeypatch, specs: list[dict]) -> list[dict]:
    """Replace verify_candidate with a scripted sequence; return the call log."""
    calls: list[dict] = []

    def fake_verify(profile, candidate, cfg=None, transport_name=None):
        calls.append({"transport": transport_name or candidate.get("transport")})
        spec = specs[min(len(calls) - 1, len(specs) - 1)]
        return make_result(spec, candidate)

    monkeypatch.setattr("cfpicker.stage2.verify_candidate", fake_verify)
    return calls


PASS = {"e2e_ok": True, "error": None, "e2e_latency_ms": 480.0}
TIMEOUT = {"error": "timeout", "error_stage": "socks"}
EXIT_MISMATCH = {"error": "exit_ip_mismatch", "error_stage": "egress"}
UNKNOWN = {"error": "weird_failure", "error_stage": "worker"}


def cfg(retries: int = 1) -> E2eConfig:
    return E2eConfig(retries=retries, backoff_s=0.001)


def test_pass_on_first_attempt_is_not_retried(monkeypatch):
    calls = install(monkeypatch, [PASS])
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=3))
    assert len(calls) == 1
    assert result.e2e_ok is True
    assert result.attempts_count == 1
    assert result.transient is False
    assert result.final_error is None
    assert len(result.attempt_history) == 1


def test_transient_failure_then_pass(monkeypatch):
    calls = install(monkeypatch, [TIMEOUT, PASS])
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=1))
    assert len(calls) == 2
    assert result.e2e_ok is True
    assert result.attempts_count == 2
    assert result.final_error is None
    assert result.transient is False
    assert result.attempt_history[0]["error"] == "timeout"
    assert result.attempt_history[1]["ok"] is True


def test_transient_failure_twice_returns_the_final_error(monkeypatch):
    calls = install(monkeypatch, [TIMEOUT, TIMEOUT])
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=1))
    assert len(calls) == 2
    assert result.e2e_ok is False
    assert result.error == "timeout"
    assert result.final_error == "timeout"
    assert result.transient is True
    assert result.attempts_count == 2


def test_permanent_failure_is_not_retried(monkeypatch):
    calls = install(monkeypatch, [EXIT_MISMATCH])
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=3))
    assert len(calls) == 1
    assert result.error == "exit_ip_mismatch"
    assert result.transient is False
    assert result.attempts_count == 1


def test_zero_retries_means_a_single_attempt(monkeypatch):
    calls = install(monkeypatch, [TIMEOUT])
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=0))
    assert len(calls) == 1
    assert result.attempts_count == 1
    assert result.transient is True


def test_one_retry_means_at_most_two_attempts(monkeypatch):
    calls = install(monkeypatch, [TIMEOUT])
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=1))
    assert len(calls) == 2
    assert result.attempts_count == 2


def test_unknown_error_is_treated_as_transient(monkeypatch):
    calls = install(monkeypatch, [UNKNOWN, PASS])
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=1))
    assert is_transient(make_result(UNKNOWN, candidate())) is True
    assert len(calls) == 2
    assert result.e2e_ok is True


@pytest.mark.parametrize("status", [429, 500, 502, 503, 504])
def test_http_4xx_and_5xx_classification_transient(status):
    assert is_transient(make_result({"error": "http_status", "http_code": status}, candidate()))


@pytest.mark.parametrize("status", [400, 403, 404, 451])
def test_http_4xx_except_429_is_permanent(status):
    assert not is_transient(
        make_result({"error": "http_status", "http_code": status}, candidate())
    )


@pytest.mark.parametrize("status", [429, 503])
def test_http_transient_status_is_actually_retried(monkeypatch, status):
    calls = install(
        monkeypatch, [{"error": "http_status", "http_code": status, "error_stage": "http"}, PASS]
    )
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=1))
    assert len(calls) == 2
    assert result.e2e_ok is True


def test_http_400_is_not_retried(monkeypatch):
    calls = install(
        monkeypatch, [{"error": "http_status", "http_code": 400, "error_stage": "http"}]
    )
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=2))
    assert len(calls) == 1
    assert result.error == "http_status"
    assert result.transient is False


def test_confirmed_exit_ip_mismatch_is_permanent(monkeypatch):
    result = make_result(
        {"error": "exit_ip_mismatch", "error_stage": "egress", "http_code": 200}, candidate()
    )
    assert is_transient(result) is False
    calls = install(monkeypatch, [EXIT_MISMATCH])
    verify_candidate_with_retries(profile(), candidate(), cfg(retries=3))
    assert len(calls) == 1


def test_history_contains_every_attempt(monkeypatch):
    calls = install(monkeypatch, [TIMEOUT, TIMEOUT, PASS])
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=2))
    assert len(calls) == 3
    assert [item["attempt"] for item in result.attempt_history] == [1, 2, 3]
    assert [item["ok"] for item in result.attempt_history] == [False, False, True]
    assert result.attempts_count == 3
    for item in result.attempt_history:
        assert set(item) == {"attempt", "ok", "error", "error_stage", "latency_ms"}


def test_uuid_never_appears_in_the_result(monkeypatch):
    install(monkeypatch, [TIMEOUT, PASS])
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=1))
    serialised = json.dumps(result.to_dict(), ensure_ascii=False)
    assert UUID not in serialised
    assert "<redacted>" not in serialised
    for item in result.attempt_history:
        assert UUID not in json.dumps(item, ensure_ascii=False)


def test_cancellation_between_attempts_prevents_the_next_attempt(monkeypatch):
    calls = install(monkeypatch, [TIMEOUT, PASS])
    checks = {"n": 0}

    def cancelled() -> bool:
        checks["n"] += 1
        return checks["n"] > 1  # allow the first attempt, cancel before the retry

    result = verify_candidate_with_retries(
        profile(), candidate(), cfg(retries=1), cancelled=cancelled
    )
    assert len(calls) == 1
    assert result is not None
    assert result.e2e_ok is False
    assert result.attempts_count == 1


def test_cancellation_before_the_first_attempt_returns_none(monkeypatch):
    calls = install(monkeypatch, [PASS])
    result = verify_candidate_with_retries(
        profile(), candidate(), cfg(retries=1), cancelled=lambda: True
    )
    assert result is None
    assert calls == []


def test_retries_and_backoff_arguments_override_config(monkeypatch):
    calls = install(monkeypatch, [TIMEOUT])
    result = verify_candidate_with_retries(
        profile(), candidate(), cfg(retries=0), retries=2, backoff_s=0.001
    )
    assert len(calls) == 3
    assert result.attempts_count == 3


def test_strict_pass_requirements_are_unchanged(monkeypatch):
    """A compat-only success (trace complete, mode compat) is never a PASS."""
    calls = install(monkeypatch, [{"e2e_ok": False, "error": None, "error_stage": "trace"}])
    result = verify_candidate_with_retries(profile(), candidate(), cfg(retries=0))
    assert len(calls) == 1
    assert result.e2e_ok is False
