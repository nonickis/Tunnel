"""run_stage2(): full coverage, retries, checkpoint resume and summary.

``verify_candidate_with_retries`` is replaced with a scripted fake everywhere
except the cleanup test, which uses a fake launcher that only opens a local
port.  No Xray, no sockets to the internet, no network requests.
"""

from __future__ import annotations

import socket
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from cfpicker import stage2 as stage2_module
from cfpicker.config import E2eConfig, Profile
from cfpicker.models import E2eResult
from cfpicker.socks import SocksError
from cfpicker.stage2 import (
    PORT_ALLOCATOR,
    PortAllocator,
    run_stage2,
    summarize_stage2,
    verify_candidate,
)
from cfpicker.stage2_checkpoint import (
    CheckpointStore,
    checkpoint_key,
    pair_fingerprint,
)

UUID = "11111111-2222-3333-4444-555555555555"


def profile(uuid: str = UUID, xray_path: str = "xray") -> Profile:
    return Profile(vless_uuid=uuid, xray_path=xray_path)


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


def fail(candidate: dict, error: str = "timeout", *, transient: bool = True) -> E2eResult:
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
        transient=transient,
    )


def install(monkeypatch, fn) -> list[dict]:
    calls: list[dict] = []

    def fake(profile, candidate, cfg=None, transport_name=None, **kwargs):
        calls.append(candidate)
        return fn(candidate)

    monkeypatch.setattr(stage2_module, "verify_candidate_with_retries", fake)
    return calls


def presave(path: Path, prof: Profile, cfg: E2eConfig, row: dict, result: E2eResult, fingerprint=None) -> str:
    store = CheckpointStore(path, expected_exit_ip=cfg.expected_exit_ip)
    transport = prof.transport(row["transport"])
    value = fingerprint or pair_fingerprint(prof, transport, cfg)
    store.save(result, value)
    return value


# --------------------------------------------------------------- full coverage
def test_every_tls_pair_is_checked_and_top_n_is_ignored(monkeypatch, tmp_path):
    cfg = E2eConfig(top_n=1, workers=2)
    calls = install(monkeypatch, ok)
    rows = [
        tls_row("104.16.1.1", "xhttp", latency=10.0),
        tls_row("104.16.1.2", "xhttp", latency=20.0),
        tls_row("104.16.1.3", "ws", latency=30.0),
        tls_row("104.16.1.4", "ws", ok=False),  # never scheduled
    ]
    result = run_stage2(profile(), rows, cfg, checkpoint_path=tmp_path / "s2.jsonl")
    assert len(calls) == 3
    assert result.summary["total_jobs"] == 3
    assert result.summary["completed"] == 3


def test_duplicate_pairs_are_checked_once(monkeypatch, tmp_path):
    calls = install(monkeypatch, ok)
    rows = [
        tls_row("104.16.2.1", "xhttp", latency=10.0),
        tls_row("104.16.2.1", "xhttp", latency=20.0),
        tls_row("104.16.2.1", "ws", latency=30.0),
        tls_row("104.16.2.1", "ws", latency=40.0),
    ]
    result = run_stage2(profile(), rows, E2eConfig(), checkpoint_path=tmp_path / "s2.jsonl")
    assert len(calls) == 2
    assert result.summary["total_jobs"] == 2


def test_transports_are_verified_independently(monkeypatch):
    def behaviour(candidate):
        return ok(candidate) if candidate["transport"] == "xhttp" else fail(candidate, "reset")

    install(monkeypatch, behaviour)
    rows = [tls_row("104.16.3.1", "xhttp"), tls_row("104.16.3.1", "ws")]
    result = run_stage2(profile(), rows, E2eConfig())
    summary = result.summary
    assert summary["transports"]["xhttp"]["pass"] == 1
    assert summary["transports"]["xhttp"]["fail"] == 0
    assert summary["transports"]["ws"]["pass"] == 0
    assert summary["transports"]["ws"]["fail"] == 1
    assert summary["failed"] == 1


# ------------------------------------------------------------------- checkpoint
def test_pass_is_written_to_the_checkpoint(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"
    install(monkeypatch, ok)
    prof, cfg = profile(), E2eConfig()
    rows = [tls_row("104.16.4.1", "xhttp")]
    run_stage2(prof, rows, cfg, checkpoint_path=path)

    records = CheckpointStore(path).load()
    assert checkpoint_key("104.16.4.1", "xhttp") in records
    expected = pair_fingerprint(prof, prof.transport("xhttp"), cfg)
    assert records[checkpoint_key("104.16.4.1", "xhttp")]["fingerprint"] == expected


def test_pass_is_reused_on_the_next_run(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"
    prof, cfg = profile(), E2eConfig()
    row = tls_row("104.16.5.1", "xhttp")
    presave(path, prof, cfg, row, ok(row))

    calls = install(monkeypatch, ok)
    result = run_stage2(prof, [row], cfg, checkpoint_path=path)
    assert calls == []
    assert len(result) == 1
    assert result[0]["e2e_ok"] is True
    assert result.summary["reused"] == 1
    assert result.summary["checked"] == 0


def test_transient_failure_is_rechecked(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"
    prof, cfg = profile(), E2eConfig()
    row = tls_row("104.16.6.1", "xhttp")
    presave(path, prof, cfg, row, fail(row, "timeout"))

    calls = install(monkeypatch, ok)
    result = run_stage2(prof, [row], cfg, checkpoint_path=path)
    assert len(calls) == 1
    assert result.summary["checked"] == 1
    assert result.summary["transports"]["xhttp"]["pass"] == 1
    assert len(CheckpointStore(path).load()) == 1  # same key, last line wins


def test_permanent_failure_is_reused_when_enabled(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"
    prof, cfg = profile(), E2eConfig(reuse_permanent=True)
    row = tls_row("104.16.7.1", "xhttp")
    presave(path, prof, cfg, row, fail(row, "incomplete_trace", transient=False))

    calls = install(monkeypatch, ok)
    result = run_stage2(prof, [row], cfg, checkpoint_path=path)
    assert calls == []
    assert result.summary["reused"] == 1
    assert result.summary["failed"] == 1
    assert result[0]["error"] == "incomplete_trace"


def test_permanent_failure_is_rechecked_when_disabled(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"
    prof, cfg = profile(), E2eConfig(reuse_permanent=False)
    row = tls_row("104.16.7.2", "xhttp")
    presave(path, prof, cfg, row, fail(row, "exit_ip_mismatch", transient=False))

    calls = install(monkeypatch, ok)
    result = run_stage2(prof, [row], cfg, checkpoint_path=path)
    assert len(calls) == 1
    assert result.summary["checked"] == 1


def test_fingerprint_mismatch_forces_reverification(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"
    prof, cfg = profile(), E2eConfig()
    row = tls_row("104.16.8.1", "xhttp")
    presave(path, prof, cfg, row, ok(row), fingerprint="b" * 64)

    calls = install(monkeypatch, ok)
    result = run_stage2(prof, [row], cfg, checkpoint_path=path)
    assert len(calls) == 1
    assert result.summary["checked"] == 1


def test_uuid_or_sni_change_invalidates_the_checkpoint(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"
    cfg = E2eConfig()
    row = tls_row("104.16.8.2", "xhttp")
    presave(path, profile(), cfg, row, ok(row))

    other_uuid = profile("22222222-2222-3333-4444-555555555555")
    calls = install(monkeypatch, ok)
    run_stage2(other_uuid, [row], cfg, checkpoint_path=path)
    assert len(calls) == 1

    # A changed SNI does the same for the same UUID.
    presave(path, profile(), cfg, row, ok(row))
    calls.clear()
    cfg_sni = E2eConfig(test_url=cfg.test_url, expected_exit_ip="1.2.3.6")
    run_stage2(profile(), [row], cfg_sni, checkpoint_path=path)
    assert len(calls) == 1


def test_resume_false_checks_again_and_keeps_the_file(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"
    prof, cfg = profile(), E2eConfig()
    row = tls_row("104.16.9.1", "xhttp")
    presave(path, prof, cfg, row, ok(row))
    before = path.read_text(encoding="utf-8")

    calls = install(monkeypatch, ok)
    result = run_stage2(prof, [row], cfg, checkpoint_path=path, resume=False)
    assert len(calls) == 1
    assert result.summary["reused"] == 0
    text = path.read_text(encoding="utf-8")
    assert text.startswith(before.splitlines()[0])
    assert len(text.splitlines()) == 2  # old record preserved, new one appended


def test_recheck_failed_reverifies_failures_but_reuses_passes(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"
    prof, cfg = profile(), E2eConfig()
    passing = tls_row("104.16.10.1", "xhttp")
    broken = tls_row("104.16.10.2", "xhttp")
    presave(path, prof, cfg, passing, ok(passing))
    presave(path, prof, cfg, broken, fail(broken, "incomplete_trace", transient=False))

    calls = install(monkeypatch, ok)
    result = run_stage2(prof, [passing, broken], cfg, checkpoint_path=path, recheck_failed=True)
    assert [c["ip"] for c in calls] == ["104.16.10.2"]
    assert result.summary["reused"] == 1
    assert result.summary["checked"] == 1


def test_cancellation_does_not_destroy_the_checkpoint(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"
    prof, cfg = profile(), E2eConfig()
    done_row = tls_row("104.16.11.1", "xhttp", latency=10.0)
    todo_row = tls_row("104.16.11.2", "xhttp", latency=20.0)
    presave(path, prof, cfg, done_row, ok(done_row))

    calls = install(monkeypatch, ok)
    result = run_stage2(
        prof, [done_row, todo_row], cfg, checkpoint_path=path, cancelled=lambda: True
    )
    assert calls == []
    assert len(result) == 1
    assert result.summary["cancelled"] == 1
    assert checkpoint_key("104.16.11.1", "xhttp") in CheckpointStore(path).load()


def test_a_worker_exception_does_not_stop_other_results(monkeypatch, tmp_path):
    path = tmp_path / "s2.jsonl"

    def behaviour(candidate):
        if candidate["ip"].endswith(".99"):
            raise RuntimeError("boom")
        return ok(candidate)

    install(monkeypatch, behaviour)
    rows = [
        tls_row("104.16.12.1", "xhttp"),
        tls_row("104.16.12.99", "xhttp"),
        tls_row("104.16.12.3", "xhttp"),
    ]
    result = run_stage2(profile(), rows, E2eConfig(), checkpoint_path=path)
    assert len(result) == 3
    assert result.summary["transports"]["xhttp"]["pass"] == 2
    assert result.summary["failed"] == 1
    assert len(CheckpointStore(path).load()) == 3


# ------------------------------------------------------------------ max_pairs
def test_max_pairs_zero_means_every_pair(monkeypatch):
    calls = install(monkeypatch, ok)
    rows = [tls_row(f"104.16.13.{i}", "xhttp") for i in range(1, 5)]
    result = run_stage2(profile(), rows, E2eConfig(max_pairs=0))
    assert len(calls) == 4
    assert result.summary["total_jobs"] == 4


def test_max_pairs_caps_the_total_number_of_pairs(monkeypatch):
    calls = install(monkeypatch, ok)
    rows = [
        tls_row("104.16.14.1", "xhttp", latency=10.0),
        tls_row("104.16.14.2", "xhttp", latency=20.0),
        tls_row("104.16.14.3", "ws", latency=30.0),
        tls_row("104.16.14.4", "ws", latency=40.0),
    ]
    result = run_stage2(profile(), rows, E2eConfig(), max_pairs=2)
    assert len(calls) == 2
    assert {c["ip"] for c in calls} == {"104.16.14.1", "104.16.14.2"}
    assert result.summary["total_jobs"] == 2


# ------------------------------------------------------------- ports / cleanup
def test_port_allocator_is_unique_under_concurrency():
    allocator = PortAllocator()
    ports: list[int] = []
    lock = threading.Lock()

    def work():
        mine = [allocator.acquire() for _ in range(4)]
        with lock:
            ports.extend(mine)
        for port in mine:
            allocator.release(port)

    threads = [threading.Thread(target=work) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert len(ports) == 64
    assert len(set(ports)) == 64
    assert allocator.in_use == frozenset()


def make_fake_launcher(tmp_path: Path, hold: float = 20.0) -> str:
    script = tmp_path / "fake_socks_server.py"
    script.write_text(
        "import json, socket, sys, time\n"
        "cfg = json.load(open(sys.argv[3]))\n"
        "port = cfg['inbounds'][0]['port']\n"
        "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('127.0.0.1', port)); s.listen(1)\n"
        f"time.sleep({hold})\n",
        encoding="utf-8",
    )
    if sys.platform.startswith("win"):
        launcher = tmp_path / "fake_xray.cmd"
        launcher.write_text(f'@"{sys.executable}" "{script}" %*\n', encoding="utf-8")
    else:
        launcher = tmp_path / "fake_xray.sh"
        launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
        launcher.chmod(0o755)
    return str(launcher)


def test_port_and_temp_directory_are_released_after_a_check(tmp_path, monkeypatch):
    def fake_get(*args, **kwargs):
        raise SocksError("connect", "stop before any request")

    monkeypatch.setattr(stage2_module, "https_get_via_socks", fake_get)
    before = set(Path(tempfile.gettempdir()).glob("cfpicker-e2e-*"))

    prof = profile(xray_path=make_fake_launcher(tmp_path))
    result = verify_candidate(
        prof,
        {"ip": "104.16.15.1", "transport": "xhttp"},
        E2eConfig(socks_timeout=5.0, request_timeout=2.0, shutdown_timeout=1.0),
    )

    assert result.error == "connect"
    assert PORT_ALLOCATOR.in_use == frozenset()
    assert set(Path(tempfile.gettempdir()).glob("cfpicker-e2e-*")) == before


# --------------------------------------------------------------------- summary
def test_summary_splits_transports():
    jobs = [
        {"ip": "104.16.16.1", "transport": "xhttp"},
        {"ip": "104.16.16.2", "transport": "xhttp"},
        {"ip": "104.16.16.3", "transport": "ws"},
    ]
    results = [
        ok(jobs[0]),
        ok(jobs[1]),
        fail(jobs[2], "timeout"),
    ]
    summary = summarize_stage2(jobs, results, E2eConfig(), reused_keys={("104.16.16.1", "xhttp")})
    assert summary == {
        "total_jobs": 3,
        "completed": 3,
        "reused": 1,
        "checked": 2,
        "cancelled": 0,
        "failed": 1,
        "transports": {
            "xhttp": {"jobs": 2, "pass": 2, "fail": 0, "reused": 1, "checked": 1},
            "ws": {"jobs": 1, "pass": 0, "fail": 1, "reused": 0, "checked": 1},
        },
    }


def test_summary_pass_uses_the_full_strict_verdict():
    job = {"ip": "104.16.17.1", "transport": "xhttp"}
    compat = ok(job)
    compat.mode = "compat"
    summary = summarize_stage2([job], [compat.to_dict()], E2eConfig())
    assert summary["transports"]["xhttp"]["pass"] == 0
    assert summary["failed"] == 1


def test_old_call_signature_still_returns_a_list(monkeypatch, tmp_path):
    install(monkeypatch, ok)
    rows = [tls_row("104.16.18.1", "xhttp"), tls_row("104.16.18.2", "ws")]
    result = run_stage2(profile(), rows)
    assert isinstance(result, list)
    assert len(result) == 2
    assert result[0]["transport"] in {"xhttp", "ws"}
    assert result.summary["total_jobs"] == 2
    assert not (tmp_path / "s2.jsonl").exists()
