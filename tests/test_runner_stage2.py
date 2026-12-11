"""runner.verify_e2e(): checkpoint wiring, strict stats, limits, cancellation.

`verify_candidate_with_retries` is scripted; no Xray, no network.
"""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

from cfpicker import cli, stage2 as stage2_module
from cfpicker.config import E2eConfig, Profile
from cfpicker.models import E2eResult
from cfpicker.runner import STAGE2_CHECKPOINT_NAME, Scanner
from cfpicker.stage2 import Stage2Results
from cfpicker.stage2_checkpoint import CheckpointStore, checkpoint_key

UUID = "11111111-2222-3333-4444-555555555555"


def profile() -> Profile:
    return Profile(vless_uuid=UUID, xray_path="xray")


def scanner(tmp_path: Path, events: list | None = None) -> Scanner:
    return Scanner(
        profile(),
        workdir=tmp_path,
        log_path=tmp_path / "scanner.log",
        on_event=(events.append if events is not None else None),
    )


def tls_row(ip: str, transport: str = "xhttp", *, ok: bool = True, latency: float = 100.0) -> dict:
    octets = ip.split(".")
    return {
        "ip": ip,
        "prefix": ".".join(octets[:3]) + ".0/24",
        "prefix16": ".".join(octets[:2]),
        "transport": transport,
        "port": 443 if transport == "xhttp" else 2053,
        "tls_ok": ok,
        "latency_ms": latency,
    }


def ok(candidate: dict, e2e: float = 400.0) -> E2eResult:
    return E2eResult(
        ip=candidate["ip"],
        prefix=candidate.get("prefix"),
        prefix16=candidate.get("prefix16"),
        transport=candidate["transport"],
        port=443,
        e2e_ok=True,
        mode="strict",
        http_code=200,
        trace_complete=True,
        exit_ip="1.2.3.4",
        exit_ip_verified=True,
        colo="ARN",
        e2e_latency_ms=e2e,
    )


def fail(candidate: dict, error: str = "timeout") -> E2eResult:
    return E2eResult(
        ip=candidate["ip"],
        prefix=candidate.get("prefix"),
        prefix16=candidate.get("prefix16"),
        transport=candidate["transport"],
        port=443,
        e2e_ok=False,
        mode="strict",
        error=error,
        error_stage="socks",
        transient=True,
    )


def install(monkeypatch, fn) -> list[dict]:
    calls: list[dict] = []

    def fake(profile, candidate, cfg=None, transport_name=None, **kwargs):
        calls.append(candidate)
        return fn(candidate)

    monkeypatch.setattr(stage2_module, "verify_candidate_with_retries", fake)
    return calls


# ----------------------------------------------------------------- checkpoint
def test_runner_passes_a_stable_checkpoint_path(tmp_path, monkeypatch):
    captured: dict = {}

    def fake_run_stage2(profile, rows, **kwargs):
        captured.update(kwargs)
        results = Stage2Results()
        results.summary = {
            "total_jobs": 0, "completed": 0, "reused": 0, "checked": 0,
            "cancelled": 0, "failed": 0, "transports": {},
        }
        return results

    monkeypatch.setattr("cfpicker.runner.run_stage2", fake_run_stage2)
    scanner(tmp_path).verify_e2e([tls_row("104.16.1.1")], max_pairs=7)

    assert captured["checkpoint_path"] == tmp_path / STAGE2_CHECKPOINT_NAME
    assert captured["resume"] is True
    assert captured["recheck_failed"] is False
    assert captured["max_pairs"] == 7
    assert "top_n" not in captured


def test_second_run_reuses_the_checkpoint(tmp_path, monkeypatch):
    row = tls_row("104.16.2.1")
    install(monkeypatch, ok)
    first = scanner(tmp_path).verify_e2e([row])
    assert len(first) == 1
    assert (tmp_path / STAGE2_CHECKPOINT_NAME).exists()
    assert checkpoint_key("104.16.2.1", "xhttp") in CheckpointStore(
        tmp_path / STAGE2_CHECKPOINT_NAME
    ).load()

    calls = install(monkeypatch, ok)
    second = scanner(tmp_path).verify_e2e([row])
    assert calls == []
    assert len(second) == 1
    assert second[0]["e2e_ok"] is True
    assert second[0]["mode"] == "strict"


# -------------------------------------------------------------------- summary
def test_stage2_summary_json_is_written(tmp_path, monkeypatch):
    def behaviour(candidate):
        return ok(candidate) if candidate["transport"] == "xhttp" else fail(candidate, "reset")

    install(monkeypatch, behaviour)
    rows = [tls_row("104.16.3.1", "xhttp"), tls_row("104.16.3.1", "ws")]
    s = scanner(tmp_path)
    s.verify_e2e(rows)

    summary = json.loads((tmp_path / "stage2_summary.json").read_text(encoding="utf-8"))
    assert summary["total_jobs"] == 2
    assert summary["completed"] == 2
    assert summary["checked"] == 2
    assert summary["reused"] == 0
    assert summary["failed"] == 1
    assert summary["transports"]["xhttp"]["pass"] == 1
    assert summary["transports"]["ws"]["pass"] == 0
    assert summary["checkpoint"] == str(tmp_path / STAGE2_CHECKPOINT_NAME)
    assert s.report["e2e_summary"] == summary


def test_pass_statistics_use_the_strict_verdict(tmp_path, monkeypatch):
    def behaviour(candidate):
        compat = ok(candidate)
        compat.mode = "compat"
        return compat

    install(monkeypatch, behaviour)
    events: list[dict] = []
    s = scanner(tmp_path, events)
    rows = [tls_row("104.16.4.1")]
    s.verify_e2e(rows)

    summary = json.loads((tmp_path / "stage2_summary.json").read_text(encoding="utf-8"))
    assert summary["transports"]["xhttp"]["pass"] == 0
    assert summary["failed"] == 1
    assert s.report["e2e"][0]["e2e_ok"] is True  # the raw flag is still kept

    done = [event for event in events if event["event"] == "e2e_done"][-1]
    assert done["passed"] == 0
    assert done["failed"] == 1


def test_transports_are_counted_independently(tmp_path, monkeypatch):
    def behaviour(candidate):
        return ok(candidate) if candidate["transport"] == "xhttp" else fail(candidate)

    install(monkeypatch, behaviour)
    rows = [tls_row("104.16.5.1", "xhttp"), tls_row("104.16.5.2", "ws")]
    s = scanner(tmp_path)
    s.verify_e2e(rows)
    summary = s.report["e2e_summary"]
    assert summary["transports"]["xhttp"] == {
        "jobs": 1, "pass": 1, "fail": 0, "reused": 0, "checked": 1,
    }
    assert summary["transports"]["ws"] == {
        "jobs": 1, "pass": 0, "fail": 1, "reused": 0, "checked": 1,
    }


# ---------------------------------------------------------------------- limits
def test_max_pairs_is_forwarded_to_stage2(tmp_path, monkeypatch):
    calls = install(monkeypatch, ok)
    rows = [
        tls_row("104.16.6.1", "xhttp", latency=10.0),
        tls_row("104.16.6.2", "xhttp", latency=20.0),
        tls_row("104.16.6.3", "ws", latency=30.0),
    ]
    result = scanner(tmp_path).verify_e2e(rows, max_pairs=2)
    assert len(calls) == 2
    assert len(result) == 2


def test_legacy_top_n_does_not_limit_stage2(tmp_path, monkeypatch):
    calls = install(monkeypatch, ok)
    rows = [tls_row(f"104.16.7.{i}", "xhttp") for i in range(1, 4)]
    result = scanner(tmp_path).verify_e2e(rows, top_n=1)
    assert len(calls) == 3
    assert len(result) == 3


# ---------------------------------------------------- cancellation and failure
def test_cancellation_keeps_previous_results_in_the_checkpoint(tmp_path, monkeypatch):
    done_row = tls_row("104.16.8.1", "xhttp", latency=10.0)
    todo_row = tls_row("104.16.8.2", "xhttp", latency=20.0)
    install(monkeypatch, ok)
    scanner(tmp_path).verify_e2e([done_row])

    s = scanner(tmp_path)
    s.cancel()
    calls = install(monkeypatch, ok)
    result = s.verify_e2e([done_row, todo_row])
    assert calls == []
    assert len(result) == 1
    assert s.report["e2e_summary"]["reused"] == 1
    assert s.report["e2e_summary"]["cancelled"] == 1
    records = CheckpointStore(tmp_path / STAGE2_CHECKPOINT_NAME).load()
    assert checkpoint_key("104.16.8.1", "xhttp") in records


def test_stage2_error_keeps_previous_stage_artifacts(tmp_path):
    stage1_path = tmp_path / "stage1.json"
    tls_path = tmp_path / "stage1_5.json"
    stage1_path.write_text(json.dumps([tls_row("104.16.9.1")]), encoding="utf-8")
    tls_path.write_text(json.dumps([tls_row("104.16.9.1")]), encoding="utf-8")

    s = scanner(tmp_path)
    s.scan_stage1 = lambda *args, **kwargs: [tls_row("104.16.9.1")]  # type: ignore[assignment]
    s.screen_tls = lambda candidates, limit=None: [tls_row("104.16.9.1")]  # type: ignore[assignment]

    def boom(*args, **kwargs):
        raise ValueError("stage2 exploded")

    s.verify_e2e = boom  # type: ignore[assignment]
    report = s.full_scan(do_upload=False)

    assert report["e2e_error"].startswith("ValueError")
    assert report["stats"]["e2e_error"].startswith("ValueError")
    assert report["stats"]["e2e_pass"] == 0
    assert json.loads(stage1_path.read_text(encoding="utf-8"))
    assert json.loads(tls_path.read_text(encoding="utf-8"))


def test_full_scan_counts_only_strict_pass(tmp_path):
    s = scanner(tmp_path)
    s.scan_stage1 = lambda *args, **kwargs: [tls_row("104.16.10.1")]  # type: ignore[assignment]
    s.screen_tls = lambda candidates, limit=None: [tls_row("104.16.10.1")]  # type: ignore[assignment]

    compat = ok(tls_row("104.16.10.1"))
    compat.mode = "compat"

    def fake_verify(rows, **kwargs):
        s.report["e2e_summary"] = {"reused": 0, "failed": 1, "cancelled": 0}
        return [compat.to_dict()]

    s.verify_e2e = fake_verify  # type: ignore[assignment]
    report = s.full_scan(do_upload=False)
    assert report["stats"]["e2e_tested"] == 1
    assert report["stats"]["e2e_pass"] == 0
    assert report["stats"]["e2e_failed"] == 1


# --------------------------------------------------------------- compat check
def test_stage2_json_keeps_the_old_list_format(tmp_path, monkeypatch):
    install(monkeypatch, ok)
    scanner(tmp_path).verify_e2e([tls_row("104.16.11.1")])
    payload = json.loads((tmp_path / "stage2.json").read_text(encoding="utf-8"))
    assert isinstance(payload, list)
    assert payload[0]["ip"] == "104.16.11.1"
    for key in ("transport", "e2e_ok", "mode", "http_code", "trace_complete"):
        assert key in payload[0]


def test_cli_switches_e2e_limit_to_max_pairs():
    source = inspect.getsource(cli.cmd_scan)
    assert "max_pairs=args.e2e_limit" in source
    assert "top_n=" not in source


def test_cli_parser_defaults_and_resume_flags():
    parser = cli.build_parser()
    args = parser.parse_args(["scan"])
    assert args.e2e_limit is None
    assert args.no_resume is False
    assert args.recheck_failed is False

    args = parser.parse_args(
        ["scan", "--e2e-limit", "5", "--no-resume", "--recheck-failed"]
    )
    assert args.e2e_limit == 5
    assert args.no_resume is True
    assert args.recheck_failed is True
