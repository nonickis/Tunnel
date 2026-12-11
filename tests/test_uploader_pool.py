"""Pool-gated upload: pool.json permits nodes, Stage 2 proves them."""

from __future__ import annotations

import json

from cfpicker.config import Profile
from cfpicker.models import E2eResult
from cfpicker.runner import Scanner
from cfpicker.stage2 import Stage2Results
from cfpicker.stage2_checkpoint import pair_fingerprint
from cfpicker.uploader import (
    build_payload,
    build_payload_from_pool,
    prepare_payload_from_pool,
)

UUID = "11111111-2222-3333-4444-555555555555"
FP_XHTTP = "a" * 64
FP_WS = "b" * 64


def row(ip="104.16.40.1", transport="xhttp", fp=FP_XHTTP, **over) -> dict:
    base = {
        "ip": ip,
        "prefix": "104.16.40.0/24",
        "prefix16": "104.16",
        "transport": transport,
        "port": 443 if transport == "xhttp" else 2053,
        "e2e_ok": True,
        "mode": "strict",
        "http_code": 200,
        "trace_complete": True,
        "exit_ip": "1.2.3.4",
        "exit_ip_verified": True,
        "colo": "ARN",
        "e2e_latency_ms": 400.0,
        "tls_latency_ms": 120.0,
        "fingerprint": fp,
    }
    base.update(over)
    return base


def entry(ip="104.16.40.1", transport="xhttp", fp=FP_XHTTP, **over) -> dict:
    base = {
        "rank": 1,
        "ip": ip,
        "transport": transport,
        "port": 443 if transport == "xhttp" else 2053,
        "latency_ms": 400.0,
        "tls_latency_ms": 120.0,
        "colo": "ARN",
        "exit_ip": "1.2.3.4",
        "fingerprint": fp,
    }
    base.update(over)
    return base


def make_pool(*entries, status="complete") -> dict:
    xhttp = [e for e in entries if e["transport"] == "xhttp"]
    ws = [e for e in entries if e["transport"] == "ws"]
    return {
        "generated_at": "2026-11-30T15:32:22+00:00",
        "status": status,
        "partial": status != "complete",
        "fingerprints": {"xhttp": FP_XHTTP, "ws": FP_WS},
        "counts": {"xhttp": len(xhttp), "ws": len(ws)},
        "xhttp": xhttp,
        "ws": ws,
    }


def ips(payload: dict) -> list[tuple[str, str]]:
    return [(node["transport"], node["ip"]) for node in payload["nodes"]]


# ------------------------------------------------------------ matching rules
def test_matching_pool_entry_is_uploaded():
    payload, stats = prepare_payload_from_pool(make_pool(entry()), [row()])
    assert ips(payload) == [("xhttp", "104.16.40.1")]
    assert stats == {
        "pool_nodes": 1,
        "matched": 1,
        "strict_pass": 1,
        "rejected_missing": 0,
        "rejected_fingerprint": 0,
        "rejected_strict": 0,
        "duplicates": 0,
        "prepared": 1,
    }


def test_node_absent_from_the_pool_is_not_uploaded():
    payload, stats = prepare_payload_from_pool(make_pool(), [row()])
    assert payload["nodes"] == []
    assert stats["prepared"] == 0
    assert stats["pool_nodes"] == 0


def test_pool_ip_without_source_is_rejected():
    payload, stats = prepare_payload_from_pool(make_pool(entry("104.16.40.9")), [row()])
    assert payload["nodes"] == []
    assert stats["rejected_missing"] == 1
    assert stats["prepared"] == 0


def test_pool_transport_without_source_is_rejected():
    payload, stats = prepare_payload_from_pool(
        make_pool(entry(transport="ws", fp=FP_WS)), [row()]
    )
    assert payload["nodes"] == []
    assert stats["rejected_missing"] == 1


def test_mismatched_fingerprint_is_rejected():
    payload, stats = prepare_payload_from_pool(make_pool(entry(fp="c" * 64)), [row()])
    assert payload["nodes"] == []
    assert stats["rejected_fingerprint"] == 1


def test_missing_pool_fingerprint_is_rejected():
    bad = entry()
    del bad["fingerprint"]
    payload, stats = prepare_payload_from_pool(make_pool(bad), [row()])
    assert payload["nodes"] == []
    assert stats["rejected_fingerprint"] == 1


def test_missing_source_fingerprint_is_rejected():
    source = row()
    del source["fingerprint"]
    payload, stats = prepare_payload_from_pool(make_pool(entry()), [source])
    assert payload["nodes"] == []
    assert stats["rejected_missing"] == 1


def test_compat_source_is_rejected_even_with_a_pool_entry():
    payload, stats = prepare_payload_from_pool(make_pool(entry()), [row(mode="compat")])
    assert payload["nodes"] == []
    assert stats["matched"] == 1
    assert stats["strict_pass"] == 0
    assert stats["rejected_strict"] == 1


def test_failed_source_is_rejected():
    failed = row(e2e_ok=False, http_code=0, trace_complete=False, exit_ip=None,
                 exit_ip_verified=False, error="timeout")
    payload, stats = prepare_payload_from_pool(make_pool(entry()), [failed])
    assert payload["nodes"] == []
    assert stats["rejected_strict"] == 1


def test_incomplete_trace_is_rejected():
    payload, stats = prepare_payload_from_pool(
        make_pool(entry()), [row(trace_complete=False)]
    )
    assert payload["nodes"] == []
    assert stats["rejected_strict"] == 1


def test_unconfirmed_egress_is_rejected():
    payload, stats = prepare_payload_from_pool(
        make_pool(entry()), [row(exit_ip="10.0.0.1", exit_ip_verified=False)]
    )
    assert payload["nodes"] == []
    assert stats["rejected_strict"] == 1


def test_expected_egress_mismatch_is_rejected():
    payload, stats = prepare_payload_from_pool(
        make_pool(entry()),
        [row(exit_ip="1.2.3.6", exit_ip_verified=False, error="exit_ip_mismatch")],
        expected_exit_ip="1.2.3.4",
    )
    assert payload["nodes"] == []
    assert stats["rejected_strict"] == 1


# --------------------------------------------------------- shape and isolation
def test_duplicate_pool_entries_produce_one_node():
    payload, stats = prepare_payload_from_pool(
        make_pool(entry(), entry(rank=2, latency_ms=900.0)), [row()]
    )
    assert len(payload["nodes"]) == 1
    assert stats["duplicates"] == 1


def test_transports_do_not_mix():
    pool = make_pool(entry(), entry("104.16.40.2", "ws", FP_WS))
    sources = [row(), row("104.16.40.2", "ws", FP_WS)]
    payload = build_payload_from_pool(pool, sources)
    assert ips(payload) == [("xhttp", "104.16.40.1"), ("ws", "104.16.40.2")]

    only_ws = build_payload_from_pool(
        make_pool(entry(transport="ws", fp=FP_WS)), [row()]
    )
    assert only_ws["nodes"] == []


def test_payload_format_stays_compatible():
    payload = build_payload_from_pool(make_pool(entry()), [row()], "desktop")
    assert set(payload) == {"api_version", "device_name", "scanned_at", "nodes"}
    node = payload["nodes"][0]
    assert set(node) == {"transport", "ip", "port", "latency_ms", "colo", "checked_at"}
    assert node["port"] == 443 and isinstance(node["port"], int)
    text = json.dumps(payload).lower()
    assert UUID not in text and "uuid" not in text and "token" not in text


def test_old_build_payload_is_unchanged():
    payload = build_payload([row(mode="compat"), row("104.16.40.5")])
    assert ips(payload) == [("xhttp", "104.16.40.5")]
    assert set(payload) == {"api_version", "device_name", "scanned_at", "nodes"}


def test_best_matching_source_result_is_used():
    sources = [row(e2e_latency_ms=900.0), row(e2e_latency_ms=120.0)]
    payload = build_payload_from_pool(make_pool(entry()), sources)
    assert payload["nodes"][0]["latency_ms"] == 120.0


# --------------------------------------------------------------- runner gate
def profile() -> Profile:
    return Profile(vless_uuid=UUID, xray_path="xray")


def scanner(tmp_path, events=None) -> Scanner:
    return Scanner(
        profile(),
        workdir=tmp_path,
        log_path=tmp_path / "scanner.log",
        on_event=(events.append if events is not None else None),
    )


def stamped(ip="104.16.41.1", transport="xhttp", latency=400.0) -> dict:
    prof = profile()
    transport_obj = next(t for t in prof.transports if t.name == transport)
    result = E2eResult(
        ip=ip,
        prefix="104.16.41.0/24",
        prefix16="104.16",
        transport=transport,
        port=443 if transport == "xhttp" else 2053,
        e2e_ok=True,
        mode="strict",
        http_code=200,
        trace_complete=True,
        exit_ip="1.2.3.4",
        exit_ip_verified=True,
        colo="ARN",
        e2e_latency_ms=latency,
    ).to_dict()
    result["fingerprint"] = pair_fingerprint(prof, transport_obj, prof.e2e)
    return result


def never_upload(*args, **kwargs):  # pragma: no cover - must not run
    raise AssertionError("upload must not be attempted")


def test_partial_pool_is_not_uploaded(tmp_path, monkeypatch):
    s = scanner(tmp_path)
    source = stamped()
    s.report["pool"] = make_pool(entry(source["ip"], fp=source["fingerprint"]), status="partial")
    monkeypatch.setattr(s, "upload", never_upload)
    assert s.upload_from_pool([source]) is None
    assert s.report["upload_skipped"] == "pool_partial"


def test_cancelled_pool_is_not_uploaded(tmp_path, monkeypatch):
    s = scanner(tmp_path)
    source = stamped()
    s.report["pool"] = make_pool(entry(source["ip"], fp=source["fingerprint"]), status="cancelled")
    monkeypatch.setattr(s, "upload", never_upload)
    assert s.upload_from_pool([source]) is None
    assert s.report["upload_skipped"] == "pool_cancelled"


def test_missing_pool_skips_upload(tmp_path, monkeypatch):
    s = scanner(tmp_path)
    monkeypatch.setattr(s, "upload", never_upload)
    assert s.upload_from_pool([stamped()]) is None
    assert s.report["upload_skipped"] == "pool_missing"


def test_corrupt_pool_skips_upload(tmp_path, monkeypatch):
    s = scanner(tmp_path)
    s.report["pool"] = {"status": "complete", "xhttp": "not-a-list", "ws": []}
    monkeypatch.setattr(s, "upload", never_upload)
    assert s.upload_from_pool([stamped()]) is None
    assert s.report["upload_skipped"] == "no_pooled_nodes"


def test_prepare_error_never_falls_back_to_all_results(tmp_path, monkeypatch):
    s = scanner(tmp_path)
    source = stamped()
    s.report["pool"] = make_pool(entry(source["ip"], fp=source["fingerprint"]))
    monkeypatch.setattr(s, "upload", never_upload)
    monkeypatch.setattr(
        "cfpicker.runner.prepare_payload_from_pool",
        lambda *a, **k: (_ for _ in ()).throw(ValueError("broken pool")),
    )
    assert s.upload_from_pool([source]) is None
    assert s.report["upload_skipped"].startswith("payload_preparation_failed")
    assert "ValueError" in s.report["upload_skipped"]


def test_runner_sends_only_pool_nodes(tmp_path, monkeypatch):
    s = scanner(tmp_path)
    allowed = stamped("104.16.41.2")
    other = stamped("104.16.41.3")
    s.report["pool"] = make_pool(entry(allowed["ip"], fp=allowed["fingerprint"]))
    captured: dict = {}

    def fake_upload(e2e_results, payload=None):
        captured["payload"] = payload
        captured["rows"] = e2e_results
        return None

    monkeypatch.setattr(s, "upload", fake_upload)
    assert s.upload_from_pool([allowed, other]) is None
    assert [n["ip"] for n in captured["payload"]["nodes"]] == ["104.16.41.2"]
    assert s.report["upload_prep"]["prepared"] == 1
    assert "upload_skipped" not in s.report


def test_full_scan_records_the_skip_reason(tmp_path, monkeypatch):
    s = scanner(tmp_path)
    s.scan_stage1 = lambda *a, **k: [{"ip": "104.16.41.4", "transport": "xhttp"}]  # type: ignore[assignment]
    s.screen_tls = lambda candidates, limit=None: [{"ip": "104.16.41.4", "transport": "xhttp", "tls_ok": True}]  # type: ignore[assignment]

    def fake_run_stage2(profile_, rows, **kwargs):
        payload = Stage2Results([stamped("104.16.41.4")])
        payload.summary = {
            "total_jobs": 1, "completed": 1, "reused": 0, "checked": 1,
            "cancelled": 1, "failed": 0, "transports": {},
        }
        return payload

    monkeypatch.setattr("cfpicker.runner.run_stage2", fake_run_stage2)
    monkeypatch.setattr(s, "upload", never_upload)
    report = s.full_scan(do_upload=True)

    assert report["upload_skipped"] == "pool_partial"
    assert report["stats"]["pool_xhttp"] == 1
    assert report["stats"]["pool_prepared"] == 0
    assert report["stats"]["uploaded"] == 0
    assert report["pool"]["partial"] is True
