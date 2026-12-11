"""Runner: Stage 2 pools wired into the pipeline, artifacts and status."""

from __future__ import annotations

import json

from cfpicker.config import Profile
from cfpicker.models import E2eResult
from cfpicker.runner import POOL_ARTIFACT, POOL_SUMMARY_ARTIFACT, Scanner
from cfpicker.stage2 import Stage2Results
from cfpicker.stage2_checkpoint import pair_fingerprint
from cfpicker.stage2_pool import PoolSettings

UUID = "11111111-2222-3333-4444-555555555555"


def profile() -> Profile:
    return Profile(vless_uuid=UUID, xray_path="xray")


def scanner(tmp_path, events=None) -> Scanner:
    return Scanner(
        profile(),
        workdir=tmp_path,
        log_path=tmp_path / "scanner.log",
        on_event=(events.append if events is not None else None),
    )


def tls_row(ip="104.16.20.1", transport="xhttp") -> dict:
    return {
        "ip": ip,
        "prefix": "104.16.20.0/24",
        "prefix16": "104.16",
        "transport": transport,
        "port": 443 if transport == "xhttp" else 2053,
        "tls_ok": True,
        "latency_ms": 100.0,
    }


def e2e(ip="104.16.20.1", transport="xhttp", *, ok=True, latency=400.0, **over) -> E2eResult:
    fields = dict(
        ip=ip,
        prefix="104.16.20.0/24",
        prefix16="104.16",
        transport=transport,
        port=443 if transport == "xhttp" else 2053,
        e2e_ok=ok,
        mode="strict",
        http_code=200 if ok else 0,
        trace_complete=ok,
        exit_ip="1.2.3.4" if ok else None,
        exit_ip_verified=ok,
        colo="ARN",
        e2e_latency_ms=latency if ok else None,
    )
    if not ok:
        fields.update(error="timeout", error_stage="socks")
    fields.update(over)
    result = E2eResult(**fields)
    return result


def with_fingerprint(result: E2eResult, prof: Profile | None = None) -> dict:
    prof = prof or profile()
    transport = next(t for t in prof.transports if t.name == result.transport)
    row = result.to_dict()
    row["fingerprint"] = pair_fingerprint(prof, transport, prof.e2e)
    return row


def _stamped(result: E2eResult) -> dict:
    prof = profile()
    row = result.to_dict()
    transport = next(t for t in prof.transports if t.name == row["transport"])
    row["fingerprint"] = pair_fingerprint(prof, transport, prof.e2e)
    return row


def fake_stage2(monkeypatch, results, summary=None):
    def fake_run_stage2(profile_, rows, **kwargs):
        payload = Stage2Results([_stamped(result) for result in results])
        payload.summary = summary or {
            "total_jobs": len(results),
            "completed": len(results),
            "reused": 0,
            "checked": len(results),
            "cancelled": 0,
            "failed": 0,
            "transports": {},
        }
        return payload

    monkeypatch.setattr("cfpicker.runner.run_stage2", fake_run_stage2)


# ------------------------------------------------------- pipeline integration
def test_runner_builds_pools_after_stage2(tmp_path, monkeypatch):
    captured: dict = {}

    def fake_build_pool(results, fingerprints, settings):
        captured["results"] = list(results)
        captured["fingerprints"] = dict(fingerprints)
        captured["settings"] = settings
        return {
            "transports": {"xhttp": [], "ws": []},
            "rejected": [],
            "stats": {
                "xhttp": {"pass": 0, "rejected": 0, "truncated": 0},
                "ws": {"pass": 0, "rejected": 0, "truncated": 0},
                "duplicates": 0,
                "stale_fingerprint": 0,
            },
        }

    monkeypatch.setattr("cfpicker.runner.build_transport_pools", fake_build_pool)
    fake_stage2(monkeypatch, [e2e()])
    s = scanner(tmp_path)
    s.verify_e2e([tls_row()])

    assert captured["results"], "build_pool receives the Stage 2 rows"
    assert set(captured["fingerprints"]) == {"xhttp", "ws"}
    assert captured["settings"].require_fingerprint is True
    assert captured["settings"].max_per_transport == 0
    assert (tmp_path / POOL_ARTIFACT).exists()
    assert (tmp_path / POOL_SUMMARY_ARTIFACT).exists()


def test_strict_pass_enters_the_pool(tmp_path, monkeypatch):
    fake_stage2(monkeypatch, [e2e()])
    s = scanner(tmp_path)
    s.verify_e2e([tls_row()])
    pool = json.loads((tmp_path / POOL_ARTIFACT).read_text(encoding="utf-8"))
    assert [n["ip"] for n in pool["xhttp"]] == ["104.16.20.1"]
    assert pool["ws"] == []


def test_compat_and_fail_never_enter_the_pool(tmp_path, monkeypatch):
    compat = e2e(ip="104.16.20.2", mode="compat")
    failed = e2e(ip="104.16.20.3", ok=False)
    fake_stage2(monkeypatch, [compat, failed])
    s = scanner(tmp_path)
    s.verify_e2e([tls_row("104.16.20.2"), tls_row("104.16.20.3")])

    pool = json.loads((tmp_path / POOL_ARTIFACT).read_text(encoding="utf-8"))
    summary = json.loads((tmp_path / POOL_SUMMARY_ARTIFACT).read_text(encoding="utf-8"))
    assert pool["xhttp"] == []
    assert summary["rejected_by_reason"].get("compat_mode") == 1
    assert summary["rejected_by_reason"].get("http_status") == 1


def test_transports_are_separated(tmp_path, monkeypatch):
    fake_stage2(monkeypatch, [e2e("104.16.21.1", "xhttp"), e2e("104.16.21.2", "ws")])
    s = scanner(tmp_path)
    s.verify_e2e([tls_row("104.16.21.1", "xhttp"), tls_row("104.16.21.2", "ws")])
    pool = json.loads((tmp_path / POOL_ARTIFACT).read_text(encoding="utf-8"))
    assert [n["ip"] for n in pool["xhttp"]] == ["104.16.21.1"]
    assert [n["ip"] for n in pool["ws"]] == ["104.16.21.2"]
    assert pool["counts"] == {"xhttp": 1, "ws": 1}


def test_duplicates_collapse_to_the_best_result(tmp_path):
    s = scanner(tmp_path)
    slow = with_fingerprint(e2e(latency=900.0))
    fast = with_fingerprint(e2e(latency=120.0))
    pool = s.build_pools([slow, fast], {"completed": 2})
    assert len(pool["xhttp"]) == 1
    assert pool["xhttp"][0]["latency_ms"] == 120.0
    assert s.report["pool_summary"]["duplicates"] == 1


def test_limits_apply_independently_per_transport(tmp_path):
    s = scanner(tmp_path)
    rows = [
        with_fingerprint(e2e(f"104.16.22.{i}", "xhttp", latency=100.0 + i)) for i in range(1, 4)
    ] + [
        with_fingerprint(e2e(f"104.16.23.{i}", "ws", latency=100.0 + i)) for i in range(1, 4)
    ]
    pool = s.build_pools(rows, {"completed": 6}, PoolSettings(max_per_transport=2))
    summary = s.report["pool_summary"]
    assert pool["counts"] == {"xhttp": 2, "ws": 2}
    assert summary["truncated"] == {"xhttp": 1, "ws": 1}
    assert summary["rejected_by_reason"]["over_limit"] == 2


def test_zero_limit_means_no_limit(tmp_path):
    s = scanner(tmp_path)
    rows = [with_fingerprint(e2e(f"104.16.24.{i}", "xhttp")) for i in range(1, 7)]
    pool = s.build_pools(rows, {"completed": 6}, PoolSettings(max_per_transport=0))
    assert pool["counts"]["xhttp"] == 6
    assert s.report["pool_summary"]["truncated"]["xhttp"] == 0


def test_stale_fingerprint_is_rejected(tmp_path):
    s = scanner(tmp_path)
    stale = with_fingerprint(e2e())
    stale["fingerprint"] = "0" * 64
    pool = s.build_pools([stale], {"completed": 1})
    summary = s.report["pool_summary"]
    assert pool["counts"]["xhttp"] == 0
    assert summary["stale_fingerprint"] == 1
    assert summary["rejected_by_reason"]["stale_fingerprint"] == 1


def test_missing_fingerprint_follows_the_settings(tmp_path):
    s = scanner(tmp_path)
    missing = e2e().to_dict()
    assert s.build_pools([missing], {"completed": 1})["counts"]["xhttp"] == 0
    assert s.report["pool_summary"]["stale_fingerprint"] == 1

    relaxed = s.build_pools([missing], {"completed": 1}, PoolSettings(require_fingerprint=False))
    assert relaxed["counts"]["xhttp"] == 1


# ---------------------------------------------------------------- artifacts
def test_pool_json_has_a_stable_structure(tmp_path):
    s = scanner(tmp_path)
    s.build_pools([with_fingerprint(e2e())], {"completed": 1})
    pool = json.loads((tmp_path / POOL_ARTIFACT).read_text(encoding="utf-8"))
    assert set(pool) == {
        "generated_at", "status", "partial", "fingerprints", "counts", "xhttp", "ws",
    }
    assert isinstance(pool["generated_at"], str) and pool["generated_at"]
    assert pool["status"] == "complete" and pool["partial"] is False
    assert set(pool["fingerprints"]) == {"xhttp", "ws"}
    node = pool["xhttp"][0]
    assert set(node) == {
        "rank", "ip", "transport", "port", "latency_ms",
        "tls_latency_ms", "colo", "exit_ip", "fingerprint",
    }
    assert node["rank"] == 1 and node["transport"] == "xhttp" and node["port"] == 443


def test_pool_artifacts_contain_no_secrets(tmp_path):
    s = scanner(tmp_path)
    s.build_pools([with_fingerprint(e2e())], {"completed": 1})
    for name in (POOL_ARTIFACT, POOL_SUMMARY_ARTIFACT):
        text = (tmp_path / name).read_text(encoding="utf-8").lower()
        assert UUID not in text
        assert "uuid" not in text
        assert "token" not in text
        assert "private" not in text


def test_pool_summary_statistics_are_correct(tmp_path):
    s = scanner(tmp_path)
    strict = with_fingerprint(e2e("104.16.25.1"))
    duplicate = with_fingerprint(e2e("104.16.25.1", latency=800.0))
    compat = e2e("104.16.25.2", mode="compat").to_dict()
    stale = with_fingerprint(e2e("104.16.25.3"))
    stale["fingerprint"] = "f" * 64
    s.build_pools([strict, duplicate, compat, stale], {"completed": 4, "reused": 1})

    summary = json.loads((tmp_path / POOL_SUMMARY_ARTIFACT).read_text(encoding="utf-8"))
    assert summary["received"] == 4
    # strict + duplicate + stale all pass the strict verdict
    assert summary["strict_pass"] == 3
    assert summary["unique_after_dedup"] == 1
    assert summary["duplicates"] == 1
    assert summary["stale_fingerprint"] == 1
    # compat + stale + the collapsed duplicate (limits are counted separately)
    assert summary["rejected"] == 3
    assert summary["rejected_by_reason"] == {
        "compat_mode": 1,
        "duplicate": 1,
        "stale_fingerprint": 1,
    }
    assert summary["pool"] == {"xhttp": 1, "ws": 0}
    assert summary["stage2"]["completed"] == 4
    assert summary["stage2"]["reused"] == 1


# ------------------------------------------------------ cancellation, errors
def test_cancelled_stage2_produces_a_partial_pool(tmp_path):
    s = scanner(tmp_path)
    strict = with_fingerprint(e2e())
    pool = s.build_pools([strict], {"completed": 1, "cancelled": 2})
    summary = s.report["pool_summary"]
    assert pool["status"] == "partial" and pool["partial"] is True
    assert summary["status"] == "partial"
    assert summary["stage2"]["cancelled"] == 2
    assert pool["counts"]["xhttp"] == 1


def test_fully_cancelled_stage2_is_marked_cancelled(tmp_path):
    s = scanner(tmp_path)
    pool = s.build_pools([], {"completed": 0, "cancelled": 3})
    assert pool["status"] == "cancelled" and pool["partial"] is True
    assert s.report["pool_summary"]["pool"] == {"xhttp": 0, "ws": 0}


def test_pool_write_error_keeps_stage2_artifacts(tmp_path, monkeypatch):
    fake_stage2(monkeypatch, [e2e()])
    import cfpicker.runner as runner_module

    real_write = runner_module.write_json_atomic

    def flaky_write(path, body):
        if path.name == POOL_ARTIFACT:
            raise OSError("disk full")
        return real_write(path, body)

    monkeypatch.setattr(runner_module, "write_json_atomic", flaky_write)
    events: list[dict] = []
    s = scanner(tmp_path, events)
    s.verify_e2e([tls_row()])

    assert (tmp_path / "stage2.json").exists()
    assert json.loads((tmp_path / "stage2.json").read_text(encoding="utf-8"))[0]["ip"] == "104.16.20.1"
    assert (tmp_path / "stage2_summary.json").exists()
    assert "disk full" in s.report["pool_error"]
    assert any(e["event"] == "artifact_write_failed" for e in events)


def test_pool_builder_error_keeps_stage2_artifacts(tmp_path, monkeypatch):
    fake_stage2(monkeypatch, [e2e()])
    monkeypatch.setattr(
        "cfpicker.runner.build_transport_pools",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("pool exploded")),
    )
    s = scanner(tmp_path)
    s.verify_e2e([tls_row()])
    assert (tmp_path / "stage2.json").exists()
    assert "pool exploded" in s.report["pool_error"]
    assert s.report["e2e"]


# ------------------------------------------------------------ compatibility
def test_old_artifacts_still_work(tmp_path, monkeypatch):
    fake_stage2(monkeypatch, [e2e()])
    s = scanner(tmp_path)
    s.verify_e2e([tls_row()])
    legacy = json.loads((tmp_path / "stage2.json").read_text(encoding="utf-8"))
    assert isinstance(legacy, list) and legacy[0]["e2e_ok"] is True
    assert isinstance(
        json.loads((tmp_path / "stage2_summary.json").read_text(encoding="utf-8")), dict
    )
    report = s.report
    assert report["e2e"] == legacy
    assert isinstance(report["e2e_summary"], dict)
    assert report["pool"]["status"] == "complete"


def test_report_exposes_pool_counts(tmp_path, monkeypatch):
    s = scanner(tmp_path)
    s.scan_stage1 = lambda *a, **k: [tls_row()]  # type: ignore[assignment]
    s.screen_tls = lambda candidates, limit=None: [tls_row()]  # type: ignore[assignment]

    real_verify = s.verify_e2e

    def verify(rows, **kwargs):
        fake_stage2(monkeypatch, [e2e()])
        return real_verify(rows, **kwargs)

    s.verify_e2e = verify  # type: ignore[assignment]
    report = s.full_scan(do_upload=False)
    assert report["stats"]["pool_xhttp"] == 1
    assert report["stats"]["pool_ws"] == 0
    assert report["stats"]["pool_error"] is None
    assert json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))["stats"]["pool_xhttp"] == 1
