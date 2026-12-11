"""Pipelined Stage1 -> Stage2 scanner (transferred from 132/cf-auto-picker)."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from cfpicker.clients.importer import parse_uri
from cfpicker.clients.store import ClientProfileStore
from cfpicker.local.import_service import LocalPickerImportService
from cfpicker.local.pipeline import (
    PipelineConfig,
    PipelineError,
    PipelineScanner,
    build_ip_pool,
    build_xray_config,
)
from cfpicker.local.pools import LocalPickerStore


UUID = "11111111-1111-4111-8111-111111111111"
XHTTP_URI = (
    f"vless://{UUID}@origin.example:443?type=xhttp&security=tls&sni=s.example"
    "&path=%2Fx&host=cdn.example&fp=chrome#xhttp"
)


def strict_row(ip: str, transport: str, port: int, ok: bool = True, **extra):
    row = {
        "ip": ip,
        "port": port,
        "transport": transport,
        "mode": "strict",
        "e2e_ok": ok,
        "http_code": 200 if ok else 0,
        "trace_complete": ok,
        "exit_ip": "9.9.9.9" if ok else None,
        "exit_ip_verified": ok,
        "colo": "FRA",
        "e2e_latency_ms": 20,
        "error": None if ok else "e2e_failed",
    }
    row.update(extra)
    return row


class FakeProbe:
    def __init__(self, *, delay=0.0, delays=None, outcomes=None, latency=10):
        self.delay = delay
        self.delays = delays or {}
        self.outcomes = outcomes or {}
        self.latency = latency
        self.active = 0
        self.peak = 0
        self.calls: list[str] = []

    async def probe(self, ip):
        self.active += 1
        self.peak = max(self.peak, self.active)
        self.calls.append(ip)
        try:
            await asyncio.sleep(self.delays.get(ip, self.delay))
        finally:
            self.active -= 1
        result = {}
        for transport in ("xhttp", "ws"):
            ok = self.outcomes.get((ip, transport), self.outcomes.get(transport, True))
            result[transport] = {"ok": ok, "latency_ms": self.latency, "error": None if ok else "fail"}
        return result


class FakeVerifier:
    def __init__(self, *, delay=0.0, outcomes=None, default=True, port_map=None):
        self.delay = delay
        self.outcomes = outcomes or {}
        self.default = default
        self.port_map = port_map or {}
        self.active = 0
        self.peak = 0
        self.calls: list[tuple[str, str]] = []

    async def verify(self, ip, transport, *, port):
        self.active += 1
        self.peak = max(self.peak, self.active)
        self.calls.append((ip, transport))
        try:
            await asyncio.sleep(self.delay)
        finally:
            self.active -= 1
        ok = self.outcomes.get((ip, transport), self.default)
        return strict_row(ip, transport, port, ok)


def config(**overrides):
    values = dict(
        stage1_workers=4,
        e2e_ip_workers=2,
        max_xray=2,
        target_configs=0,
        queue_size=0,
        max_per_prefix16=0,  # tests reuse one /16; the explicit limit test sets it
    )
    values.update(overrides)
    return PipelineConfig(**values)


def ips(count: int, prefix: str = "104.16.1.") -> list[str]:
    return [f"{prefix}{index}" for index in range(1, count + 1)]


def run(coro):
    return asyncio.run(coro)


def test_e2e_starts_before_stage1_finishes():
    """The defining property of the reference pipeline."""
    candidates = ips(30)
    delays = {ip: 0.25 for ip in candidates[:2]}
    probe = FakeProbe(delay=0.01, delays=delays)
    verifier = FakeVerifier(delay=0.03)

    scanner = PipelineScanner(
        config(stage1_workers=4, e2e_ip_workers=2),
        profile_id="p1",
        stage1_probe=probe,
        e2e_verifier=verifier,
    )
    report = run(scanner.run(candidates))

    assert report.overlap is True
    assert report.first_stage2_started_at is not None
    assert report.last_stage1_finished_at is not None
    first_e2e = min(event["ts"] for event in report.events if event["event"] == "e2e_start")
    last_s1 = max(event["ts"] for event in report.events if event["event"] == "stage1_done")
    assert first_e2e < last_s1
    assert len(report.strict_passes) > 0


def test_stage1_keeps_running_while_e2e_verifies():
    candidates = ips(24)
    probe = FakeProbe(delay=0.02)
    verifier = FakeVerifier(delay=0.04)
    scanner = PipelineScanner(
        config(stage1_workers=4, e2e_ip_workers=1, max_xray=1),
        profile_id="p1",
        stage1_probe=probe,
        e2e_verifier=verifier,
    )
    report = run(scanner.run(candidates))
    first_e2e = min(event["ts"] for event in report.events if event["event"] == "e2e_start")
    during = [
        event
        for event in report.events
        if event["event"] == "stage1_done" and event["ts"] > first_e2e
    ]
    assert during, "Stage 1 stopped while E2E was running"
    assert probe.peak > 1


def test_stage1_worker_limit_is_enforced():
    probe = FakeProbe(delay=0.02)
    scanner = PipelineScanner(
        config(stage1_workers=3, e2e_ip_workers=1, max_xray=1),
        profile_id="p1",
        stage1_probe=probe,
        e2e_verifier=FakeVerifier(),
    )
    report = run(scanner.run(ips(18)))
    assert probe.peak <= 3
    assert report.counters["stage1_peak"] <= 3
    assert report.counters["stage1_done"] == 18


def test_xray_process_limit_is_enforced():
    verifier = FakeVerifier(delay=0.03)
    scanner = PipelineScanner(
        config(stage1_workers=8, e2e_ip_workers=4, max_xray=2),
        profile_id="p1",
        stage1_probe=FakeProbe(delay=0.001),
        e2e_verifier=verifier,
    )
    report = run(scanner.run(ips(16)))
    assert report.counters["xray_peak"] <= 2
    assert report.counters["xray_peak"] >= 1
    assert verifier.peak <= 4  # both transports of one IP may overlap


def test_candidate_queue_is_bounded_and_gives_backpressure():
    scanner = PipelineScanner(
        config(stage1_workers=8, e2e_ip_workers=1, max_xray=1, queue_size=1),
        profile_id="p1",
        stage1_probe=FakeProbe(delay=0.001),
        e2e_verifier=FakeVerifier(delay=0.04),
    )
    samples: list[int] = []

    async def scenario():
        task = asyncio.create_task(scanner.run(ips(20)))
        while not task.done():
            samples.append(scanner.progress().queue_candidates)
            await asyncio.sleep(0.005)
        return await task

    report = run(scenario())
    assert scanner.config.queue_capacity == 1
    assert max(samples) <= 1
    assert report.counters["admitted"] > 0


def test_cancel_keeps_partial_results_and_checkpoint(tmp_path: Path):
    store = LocalPickerStore(tmp_path / "local")
    scanner = PipelineScanner(
        config(stage1_workers=6, e2e_ip_workers=2),
        profile_id="p1",
        stage1_probe=FakeProbe(delay=0.005),
        e2e_verifier=FakeVerifier(delay=0.03),
        store=store,
    )
    candidates = ips(60)

    async def scenario():
        task = asyncio.create_task(scanner.run(candidates))
        await asyncio.sleep(0.12)
        assert scanner.progress().confirmed > 0
        scanner.cancel()
        return await asyncio.wait_for(task, timeout=5)

    report = run(scenario())
    assert report.state == "cancelled"
    assert len(report.strict_passes) > 0
    assert len(report.strict_passes) < len(candidates)
    assert scanner.checkpoint_path is not None and scanner.checkpoint_path.is_file()


def test_resume_does_not_repeat_finished_work(tmp_path: Path):
    store = LocalPickerStore(tmp_path / "local")
    candidates = ips(40)
    probe = FakeProbe(delay=0.005)
    verifier = FakeVerifier(delay=0.02)
    first = PipelineScanner(
        config(stage1_workers=6, e2e_ip_workers=2),
        profile_id="p1",
        stage1_probe=probe,
        e2e_verifier=verifier,
        store=store,
    )

    async def cancelled():
        task = asyncio.create_task(first.run(candidates))
        await asyncio.sleep(0.1)
        first.cancel()
        return await asyncio.wait_for(task, timeout=5)

    report_one = run(cancelled())
    done_ips = len(first._stage1_done_ips)
    probe_calls = len(probe.calls)

    second = PipelineScanner(
        config(stage1_workers=6, e2e_ip_workers=2),
        profile_id="p1",
        stage1_probe=probe,
        e2e_verifier=verifier,
        checkpoint_path=first.checkpoint_path,
        scan_id=first.scan_id,
    )
    report_two = run(second.run(candidates, resume=True))

    assert len(probe.calls) == len(set(probe.calls)), "a candidate was probed twice"
    assert len(second._stage1_done_ips) >= done_ips
    assert len(probe.calls) >= probe_calls
    keys = [(result.ip, result.transport) for result in report_two.results]
    assert len(keys) == len(set(keys)), "resume produced duplicate confirmed rows"
    assert len(report_two.results) >= len(report_one.results)


def test_transports_are_independent():
    outcomes = {("104.16.1.2", "ws"): False}
    scanner = PipelineScanner(
        config(),
        profile_id="p1",
        stage1_probe=FakeProbe(outcomes={"ws": False}),
        e2e_verifier=FakeVerifier(outcomes=outcomes),
    )
    report = run(scanner.run(ips(3)))
    assert report.counters["stage1_pass"] == {"xhttp": 3, "ws": 0}
    assert {result.transport for result in report.results} == {"xhttp"}
    assert report.counters["stage2_fail"]["ws"] == 0  # WS never entered Stage 2


def test_strict_pass_is_the_only_admission():
    class LiarVerifier:
        async def verify(self, ip, transport, *, port):
            return strict_row(ip, transport, port, True, mode="compat", trace_complete=False)

    scanner = PipelineScanner(
        config(), profile_id="p1", stage1_probe=FakeProbe(), e2e_verifier=LiarVerifier()
    )
    report = run(scanner.run(ips(2)))
    assert report.results == []
    assert len(report.diagnostics) == 4  # two IPs x two independent transports
    assert all(not result.e2e_ok for result in report.diagnostics)


def test_prefix_limit_and_duplicate_candidates():
    probe = FakeProbe()
    scanner = PipelineScanner(
        config(stage1_workers=2, max_per_prefix16=2),
        profile_id="p1",
        stage1_probe=probe,
        e2e_verifier=FakeVerifier(),
    )
    candidates = ["104.16.5.1", "104.16.5.1", "104.16.5.2", "104.16.5.3", "104.16.5.4"]
    report = run(scanner.run(candidates))
    assert sorted(probe.calls) == ["104.16.5.1", "104.16.5.2", "104.16.5.3", "104.16.5.4"]
    assert report.counters["admitted"] == 2
    assert report.counters["skipped_prefix"] == 2


def test_pause_and_resume():
    scanner = PipelineScanner(
        config(stage1_workers=4, e2e_ip_workers=2),
        profile_id="p1",
        stage1_probe=FakeProbe(delay=0.01),
        e2e_verifier=FakeVerifier(delay=0.02),
    )

    async def scenario():
        task = asyncio.create_task(scanner.run(ips(40)))
        await asyncio.sleep(0.08)
        scanner.pause()
        assert scanner.progress().paused is True
        await asyncio.sleep(0.05)  # let in-flight probes finish
        paused_done = scanner.progress().stage1_done
        await asyncio.sleep(0.12)
        assert scanner.progress().stage1_done == paused_done
        scanner.resume()
        return await asyncio.wait_for(task, timeout=10)

    report = run(scenario())
    assert report.state == "completed"
    assert report.counters["stage1_done"] == 40


def test_latency_threshold_is_configurable_and_optional():
    probe = FakeProbe(latency=800)
    scanner = PipelineScanner(
        config(latency_threshold_ms=400),
        profile_id="p1",
        stage1_probe=probe,
        e2e_verifier=FakeVerifier(),
    )
    report = run(scanner.run(ips(3)))
    assert report.counters["stage1_pass"] == {"xhttp": 0, "ws": 0}
    assert report.results == []

    scanner_allowed = PipelineScanner(
        config(latency_threshold_ms=None),
        profile_id="p1",
        stage1_probe=FakeProbe(latency=800),
        e2e_verifier=FakeVerifier(),
    )
    assert run(scanner_allowed.run(ips(1))).counters["admitted"] == 1


def test_pipeline_is_faster_than_sequential_on_the_same_fixture():
    candidates = ips(10)

    async def scenario():
        scanner = PipelineScanner(
            config(stage1_workers=6, e2e_ip_workers=3, max_xray=3),
            profile_id="p1",
            stage1_probe=FakeProbe(delay=0.02),
            e2e_verifier=FakeVerifier(delay=0.02),
        )
        started = time.perf_counter()
        report = await scanner.run(candidates)
        return report, time.perf_counter() - started

    report, pipeline_seconds = run(scenario())
    assert len(report.results) == len(candidates) * 2

    async def sequential():
        probe, verifier = FakeProbe(delay=0.02), FakeVerifier(delay=0.02)
        started = time.perf_counter()
        for ip in candidates:
            ports = await probe.probe(ip)
            for transport in ("xhttp", "ws"):
                if ports[transport]["ok"]:
                    await verifier.verify(ip, transport, port=443)
        return time.perf_counter() - started

    sequential_seconds = run(sequential())
    assert pipeline_seconds < sequential_seconds * 0.75, (
        f"pipeline {pipeline_seconds:.3f}s vs sequential {sequential_seconds:.3f}s"
    )


def test_recommended_config_caps_workers_and_xray():
    small = PipelineConfig.recommended(cpu_count=1)
    large = PipelineConfig.recommended(cpu_count=64)
    assert small.stage1_workers == 4
    assert large.stage1_workers == 64
    assert large.max_xray <= 6
    assert small.max_xray <= 6


def test_pipeline_results_import_into_existing_pool(tmp_path: Path):
    profiles = ClientProfileStore(tmp_path / "profiles")
    profile = profiles.add(parse_uri(XHTTP_URI))
    store = LocalPickerStore(tmp_path / "local")
    scanner = PipelineScanner(
        config(),
        profile_id=profile.profile_id,
        stage1_probe=FakeProbe(outcomes={"ws": False}),
        e2e_verifier=FakeVerifier(),
        store=store,
    )
    report = run(scanner.run(ips(3)))
    service = LocalPickerImportService(store, profiles)
    imported = service.import_json(report.export_document(), profile=profile)
    assert imported.imported == len(report.strict_passes) == 3
    pool = store.pool(profile)
    assert len(pool.usable_nodes()) == 3


def test_stage1_error_does_not_stop_the_scan():
    class FlakyProbe(FakeProbe):
        async def probe(self, ip):
            if ip.endswith(".2"):
                raise RuntimeError("socket exploded")
            return await super().probe(ip)

    scanner = PipelineScanner(
        config(), profile_id="p1", stage1_probe=FlakyProbe(), e2e_verifier=FakeVerifier()
    )
    report = run(scanner.run(ips(4)))
    assert any(item["ip"].endswith(".2") for item in report.errors)
    assert report.counters["stage1_done"] == 4  # failures count as completed probes
    assert report.counters["admitted"] == 3
    assert len(report.results) == 6


def test_ip_pool_sampling_and_limits():
    pool, networks = build_ip_pool("104.16.0.0/16\nbad-line\n10.0.0.0/8\n", ips_per_24=5)
    assert networks == 1
    assert len(pool) == 256 * 5
    assert len(set(pool)) == len(pool)


def test_scanner_requires_verifier_and_profile():
    with pytest.raises(PipelineError):
        PipelineScanner(config(), profile_id="")
    scanner = PipelineScanner(config(), profile_id="p1", stage1_probe=FakeProbe())
    with pytest.raises(PipelineError):
        run(scanner.run(ips(1)))


def test_xray_config_matches_reference_parameters():
    cfg = PipelineConfig(sni="s.example", xhttp_path="/x", ws_path="/w", ws_host="cdn.example")
    xhttp = build_xray_config("104.16.1.2", "xhttp", UUID, 19000, Path("x.log"), cfg)
    ws = build_xray_config("104.16.1.2", "ws", UUID, 19001, Path("w.log"), cfg)
    assert xhttp["outbounds"][0]["settings"]["vnext"][0]["port"] == 443
    assert xhttp["outbounds"][0]["streamSettings"]["xhttpSettings"]["path"] == "/x"
    assert xhttp["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"] == ["h2", "http/1.1"]
    assert ws["outbounds"][0]["settings"]["vnext"][0]["port"] == 2053
    assert ws["outbounds"][0]["streamSettings"]["wsSettings"] == {"path": "/w", "host": "cdn.example"}
    assert ws["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"] == ["http/1.1"]
