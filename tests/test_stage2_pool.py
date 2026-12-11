"""Stage 2 pool: strict admission, per-transport ranking and determinism.

Pure, local and network-free: ``build_pool`` only reads dictionaries.
"""

from __future__ import annotations

import json
import random

import pytest

from cfpicker.stage2_pool import PoolSettings, build_pool, rejection_reason

FP = {"xhttp": "fp-xhttp-aaaa", "ws": "fp-ws-bbbb"}
UUID = "11111111-2222-3333-4444-555555555555"


def item(
    ip: str = "104.16.12.34",
    transport: str = "xhttp",
    *,
    ok: bool = True,
    mode: str = "strict",
    http_code: int = 200,
    trace_complete: bool = True,
    exit_ip: str | None = "1.2.3.4",
    exit_ip_verified: bool = True,
    error: str | None = None,
    e2e: float | None = 500.0,
    tls: float | None = 150.0,
    colo: str = "ARN",
    port: int | None = None,
    fingerprint: str | None | object = "auto",
) -> dict:
    if fingerprint == "auto":
        fingerprint = FP.get(transport)
    return {
        "ip": ip,
        "prefix": ".".join(ip.split(".")[:3]) + ".0/24",
        "prefix16": ".".join(ip.split(".")[:2]),
        "transport": transport,
        "port": port if port is not None else (443 if transport == "xhttp" else 2053),
        "tls_latency_ms": tls,
        "e2e_latency_ms": e2e,
        "http_code": http_code,
        "trace_complete": trace_complete,
        "exit_ip": exit_ip,
        "exit_ip_verified": exit_ip_verified,
        "colo": colo,
        "e2e_ok": ok,
        "mode": mode,
        "error": error,
        "error_stage": None,
        "error_detail": None,
        "fingerprint": fingerprint,
    }


def pool(results, *, fps=FP, **settings):
    return build_pool(results, fps, PoolSettings(**settings))


def reasons(result) -> list[tuple[str, str, str]]:
    return [(r["ip"], r["transport"], r["reason"]) for r in result["rejected"]]


# ----------------------------------------------------------- independent pools
def test_transports_form_independent_pools():
    result = pool(
        [
            item("104.16.1.1", "xhttp"),
            item("104.16.1.2", "ws"),
        ]
    )
    assert [entry["ip"] for entry in result["transports"]["xhttp"]] == ["104.16.1.1"]
    assert [entry["ip"] for entry in result["transports"]["ws"]] == ["104.16.1.2"]


def test_one_ip_can_be_in_both_pools_after_two_passes():
    result = pool(
        [
            item("104.16.1.5", "xhttp", e2e=400.0),
            item("104.16.1.5", "ws", e2e=600.0),
        ]
    )
    assert result["transports"]["xhttp"][0]["ip"] == "104.16.1.5"
    assert result["transports"]["ws"][0]["ip"] == "104.16.1.5"
    assert result["stats"]["xhttp"]["pass"] == 1
    assert result["stats"]["ws"]["pass"] == 1


def test_pass_on_xhttp_does_not_imply_pass_on_ws():
    result = pool(
        [
            item("104.16.1.6", "xhttp"),
            item("104.16.1.6", "ws", ok=False, error="timeout"),
        ]
    )
    assert len(result["transports"]["xhttp"]) == 1
    assert result["transports"]["ws"] == []
    assert ("104.16.1.6", "ws", "has_error") in reasons(result)


# ------------------------------------------------------------------ admission
def test_compat_result_is_never_admitted():
    result = pool([item("104.16.1.7", "xhttp", mode="compat", ok=True)])
    assert result["transports"]["xhttp"] == []
    assert reasons(result) == [("104.16.1.7", "xhttp", "compat_mode")]


def test_http_500_is_not_admitted():
    result = pool([item("104.16.1.8", "xhttp", ok=True, http_code=500, trace_complete=False)])
    assert result["transports"]["xhttp"] == []
    assert reasons(result) == [("104.16.1.8", "xhttp", "http_status")]


def test_incomplete_trace_is_not_admitted():
    result = pool([item("104.16.1.9", "xhttp", trace_complete=False)])
    assert result["transports"]["xhttp"] == []
    assert reasons(result) == [("104.16.1.9", "xhttp", "incomplete_trace")]


def test_error_excludes_the_result():
    result = pool([item("104.16.1.10", "xhttp", ok=False, error="timeout")])
    assert result["transports"]["xhttp"] == []
    assert reasons(result) == [("104.16.1.10", "xhttp", "has_error")]


def test_e2e_ok_false_with_clean_fields_is_not_admitted():
    result = pool([item("104.16.1.11", "xhttp", ok=False)])
    assert result["transports"]["xhttp"] == []
    assert reasons(result) == [("104.16.1.11", "xhttp", "not_passed")]


def test_pinned_egress_must_be_verified():
    bad = pool(
        [item("104.16.1.12", "xhttp", exit_ip_verified=False)],
        expected_exit_ip="1.2.3.4",
    )
    assert bad["transports"]["xhttp"] == []
    assert reasons(bad) == [("104.16.1.12", "xhttp", "egress_unverified")]

    good = pool(
        [item("104.16.1.12", "xhttp", exit_ip_verified=True)],
        expected_exit_ip="1.2.3.4",
    )
    assert len(good["transports"]["xhttp"]) == 1


def test_public_exit_ip_is_enough_without_a_pin():
    result = pool([item("104.16.1.13", "xhttp", exit_ip_verified=False)], fps=FP)
    assert len(result["transports"]["xhttp"]) == 1
    assert result["transports"]["xhttp"][0]["exit_ip"] == "1.2.3.4"


def test_private_exit_ip_is_rejected_without_a_pin():
    result = pool([item("104.16.1.14", "xhttp", exit_ip="10.0.0.1", exit_ip_verified=False)])
    assert result["transports"]["xhttp"] == []
    assert reasons(result) == [("104.16.1.14", "xhttp", "egress_unverified")]


# ---------------------------------------------------------------------- dedup
def test_duplicate_keeps_the_best_result():
    result = pool(
        [
            item("104.16.2.1", "xhttp", e2e=900.0, tls=50.0, colo="AAA"),
            item("104.16.2.1", "xhttp", e2e=120.0, tls=200.0, colo="BBB"),
            item("104.16.2.1", "xhttp", e2e=400.0, tls=100.0, colo="CCC"),
        ]
    )
    assert len(result["transports"]["xhttp"]) == 1
    entry = result["transports"]["xhttp"][0]
    assert entry["latency_ms"] == 120.0
    assert entry["colo"] == "BBB"
    assert result["stats"]["duplicates"] == 2
    assert result["stats"]["xhttp"]["rejected"] == 2


def test_duplicate_tie_break_uses_tls_latency():
    result = pool(
        [
            item("104.16.3.1", "xhttp", e2e=200.0, tls=90.0),
            item("104.16.3.1", "xhttp", e2e=200.0, tls=40.0),
        ]
    )
    assert result["transports"]["xhttp"][0]["tls_latency_ms"] == 40.0


def test_duplicates_resolve_identically_regardless_of_input_order():
    base = [
        item("104.16.4.1", "xhttp", e2e=300.0, colo="AAA"),
        item("104.16.4.1", "xhttp", e2e=300.0, colo="BBB"),
        item("104.16.4.2", "ws", e2e=100.0),
    ]
    expected = pool(base)
    for seed in range(6):
        shuffled = list(base)
        random.Random(seed).shuffle(shuffled)
        assert json.dumps(pool(shuffled), sort_keys=True) == json.dumps(
            expected, sort_keys=True
        )


# ----------------------------------------------------------------- fingerprint
def test_mismatched_fingerprint_is_excluded():
    result = pool([item("104.16.5.1", "xhttp", fingerprint="fp-other")])
    assert result["transports"]["xhttp"] == []
    assert reasons(result) == [("104.16.5.1", "xhttp", "stale_fingerprint")]
    assert result["stats"]["stale_fingerprint"] == 1


def test_missing_fingerprint_is_excluded():
    result = pool([item("104.16.5.2", "xhttp", fingerprint=None)])
    assert result["transports"]["xhttp"] == []
    assert reasons(result) == [("104.16.5.2", "xhttp", "stale_fingerprint")]


def test_missing_current_fingerprints_rejects_everything():
    result = build_pool([item("104.16.5.3", "xhttp")], None, PoolSettings())
    assert result["transports"]["xhttp"] == []
    assert result["stats"]["stale_fingerprint"] == 1


def test_fingerprint_is_checked_per_transport():
    result = pool(
        [
            item("104.16.5.4", "xhttp", fingerprint=FP["xhttp"]),
            item("104.16.5.4", "ws", fingerprint="fp-wrong"),
        ]
    )
    assert len(result["transports"]["xhttp"]) == 1
    assert result["transports"]["ws"] == []


def test_fingerprint_can_be_disabled():
    result = pool(
        [item("104.16.5.5", "xhttp", fingerprint=None)],
        require_fingerprint=False,
    )
    assert len(result["transports"]["xhttp"]) == 1
    assert result["transports"]["xhttp"][0]["fingerprint"] is None


def test_mismatched_fingerprint_is_allowed_when_not_required():
    result = pool(
        [item("104.16.5.6", "xhttp", fingerprint="fp-other")],
        require_fingerprint=False,
    )
    assert len(result["transports"]["xhttp"]) == 1


def test_fingerprint_does_not_rescue_a_failed_result():
    result = pool(
        [item("104.16.5.7", "xhttp", mode="compat", fingerprint=FP["xhttp"])]
    )
    assert result["transports"]["xhttp"] == []
    assert reasons(result) == [("104.16.5.7", "xhttp", "compat_mode")]


# --------------------------------------------------------------- sorting/limit
def test_limit_is_applied_per_transport():
    results = [
        item("104.16.6.1", "xhttp", e2e=100.0),
        item("104.16.6.2", "xhttp", e2e=200.0),
        item("104.16.6.3", "xhttp", e2e=300.0),
        item("104.16.6.4", "ws", e2e=400.0),
        item("104.16.6.5", "ws", e2e=500.0),
    ]
    result = pool(results, max_per_transport=1)
    assert [e["ip"] for e in result["transports"]["xhttp"]] == ["104.16.6.1"]
    assert [e["ip"] for e in result["transports"]["ws"]] == ["104.16.6.4"]
    assert result["stats"]["xhttp"]["truncated"] == 2
    assert result["stats"]["ws"]["truncated"] == 1
    assert result["stats"]["xhttp"]["pass"] == 1
    assert result["stats"]["ws"]["pass"] == 1
    assert ("104.16.6.2", "xhttp", "over_limit") in reasons(result)


def test_ranks_start_at_one_per_transport():
    results = [
        item("104.16.7.1", "xhttp", e2e=300.0),
        item("104.16.7.2", "xhttp", e2e=100.0),
        item("104.16.7.3", "ws", e2e=50.0),
    ]
    result = pool(results)
    assert [e["rank"] for e in result["transports"]["xhttp"]] == [1, 2]
    assert [e["rank"] for e in result["transports"]["ws"]] == [1]
    assert [e["ip"] for e in result["transports"]["xhttp"]] == ["104.16.7.2", "104.16.7.1"]


def test_missing_latency_sorts_last():
    results = [
        item("104.16.8.1", "xhttp", e2e=None),
        item("104.16.8.2", "xhttp", e2e=250.0),
        item("104.16.8.3", "xhttp", e2e=100.0, tls=None),
    ]
    result = pool(results)
    assert [e["ip"] for e in result["transports"]["xhttp"]] == [
        "104.16.8.3",
        "104.16.8.2",
        "104.16.8.1",
    ]


def test_equal_latency_sorts_by_numeric_ip():
    results = [
        item("104.16.9.10", "xhttp", e2e=100.0),
        item("104.16.9.2", "xhttp", e2e=100.0),
        item("104.16.9.1", "xhttp", e2e=100.0),
    ]
    result = pool(results)
    assert [e["ip"] for e in result["transports"]["xhttp"]] == [
        "104.16.9.1",
        "104.16.9.2",
        "104.16.9.10",
    ]


# -------------------------------------------------------------- invalid input
def test_empty_input():
    result = pool([])
    assert result["transports"] == {"xhttp": [], "ws": []}
    assert result["rejected"] == []
    assert result["stats"]["xhttp"] == {"pass": 0, "rejected": 0, "truncated": 0}
    assert result["stats"]["duplicates"] == 0
    assert result["stats"]["stale_fingerprint"] == 0


def test_none_input_is_handled():
    assert build_pool(None, FP, PoolSettings())["transports"]["xhttp"] == []


def test_all_failed_input_produces_empty_pools():
    result = pool(
        [
            item("104.16.10.1", "xhttp", ok=False, error="timeout"),
            item("104.16.10.2", "ws", mode="compat"),
            item("104.16.10.3", "xhttp", http_code=404, trace_complete=False),
        ]
    )
    assert result["transports"] == {"xhttp": [], "ws": []}
    assert result["stats"]["xhttp"] == {"pass": 0, "rejected": 2, "truncated": 0}
    assert result["stats"]["ws"] == {"pass": 0, "rejected": 1, "truncated": 0}


def test_malformed_rows_are_rejected_with_specific_reasons():
    result = pool(
        [
            None,
            "row",
            {},
            {"ip": "104.16.11.1", "transport": "grpc"},
            {"ip": "not-an-ip", "transport": "xhttp", "mode": "strict"},
            {"transport": "xhttp", "mode": "strict", "http_code": 200},
        ]
    )
    assert result["transports"] == {"xhttp": [], "ws": []}
    assert set(reasons(result)) == {
        ("", "", "invalid_result"),
        ("", "", "unsupported_transport"),
        ("104.16.11.1", "grpc", "unsupported_transport"),
        ("not-an-ip", "xhttp", "invalid_ip"),
        ("", "xhttp", "invalid_ip"),
    }
    assert len(result["rejected"]) == 6


def test_custom_transport_order_and_names():
    settings = PoolSettings(transports=("ws",))
    result = build_pool(
        [item("104.16.12.1", "xhttp"), item("104.16.12.2", "ws")], FP, settings
    )
    assert set(result["transports"]) == {"ws"}
    assert len(result["transports"]["ws"]) == 1
    assert ("104.16.12.1", "xhttp", "unsupported_transport") in reasons(result)


@pytest.mark.parametrize("value", [-1, -10])
def test_negative_limit_is_rejected(value):
    with pytest.raises(ValueError):
        PoolSettings(max_per_transport=value)


def test_empty_transports_are_rejected():
    with pytest.raises(ValueError):
        PoolSettings(transports=())


# --------------------------------------------------------------------- output
def test_entries_contain_only_pool_fields_and_no_secrets():
    result = pool([item("104.16.13.1", "xhttp")])
    entry = result["transports"]["xhttp"][0]
    assert set(entry) == {
        "rank",
        "ip",
        "transport",
        "port",
        "latency_ms",
        "tls_latency_ms",
        "colo",
        "exit_ip",
        "fingerprint",
    }
    text = json.dumps(result, ensure_ascii=False)
    assert UUID not in text
    assert "token" not in text.lower()
    assert "uuid" not in text.lower()


def test_output_has_no_timestamp():
    result = pool([item("104.16.13.2", "xhttp")])
    assert "generated_at" not in result
    assert json.dumps(pool([item("104.16.13.2", "xhttp")]), sort_keys=True) == json.dumps(
        result, sort_keys=True
    )


def test_stats_match_the_pool_contents():
    results = [
        item("104.16.14.1", "xhttp", e2e=100.0),
        item("104.16.14.2", "xhttp", e2e=200.0),
        item("104.16.14.2", "xhttp", e2e=150.0),  # duplicate, better
        item("104.16.14.3", "xhttp", ok=False, error="timeout"),
        item("104.16.14.4", "ws", fingerprint="stale"),
        item("104.16.14.5", "ws", e2e=50.0),
    ]
    result = pool(results, max_per_transport=1)
    stats = result["stats"]
    assert stats["xhttp"]["pass"] == 1
    assert stats["xhttp"]["truncated"] == 1
    assert stats["xhttp"]["rejected"] == 2  # has_error + duplicate
    assert stats["ws"]["pass"] == 1
    assert stats["ws"]["truncated"] == 0
    assert stats["ws"]["rejected"] == 1  # stale fingerprint
    assert stats["duplicates"] == 1
    assert stats["stale_fingerprint"] == 1
    assert sum(item["pass"] for item in (stats["xhttp"], stats["ws"])) == 2


def test_rejection_reason_helper_is_diagnostic_only():
    assert rejection_reason(None) == "invalid_result"
    assert rejection_reason(item("104.16.15.1", mode="compat")) == "compat_mode"
    assert rejection_reason(item("104.16.15.1", http_code=403)) == "http_status"
    assert rejection_reason(item("104.16.15.1", trace_complete=False)) == "incomplete_trace"
    assert rejection_reason(item("104.16.15.1", ok=False, error="reset")) == "has_error"
    assert rejection_reason(item("104.16.15.1", exit_ip_verified=False), "1.2.3.4") == (
        "egress_unverified"
    )
    assert rejection_reason(item("104.16.15.1")) == "not_passed"
