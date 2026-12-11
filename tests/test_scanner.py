"""Stage 1 tests: DrunkLeen parity knobs and the corrected scoring."""

from __future__ import annotations

import asyncio
import random
from dataclasses import replace
from pathlib import Path

import pytest

from cfpicker.config import DEFAULT_SNI, DEFAULT_TRANSPORTS, Stage1Config, TlsConfig
from cfpicker.paths import default_reference_source
from cfpicker.stage1 import (
    ProbeError,
    build_pool,
    inspect_source,
    measure_ip,
    parse_networks,
    probe_once,
    run_stage1,
)
from cfpicker.tls import check_one


def run(coro):
    return asyncio.run(coro)


def fast_probe(ip, cfg, timeout):
    async def inner():
        return 100.0
    return inner()


def make_probe(delays):
    calls = {"n": 0}

    async def probe(ip, cfg, timeout):
        value = delays[calls["n"] % len(delays)]
        calls["n"] += 1
        return value

    return probe


def test_bundled_reference_snapshot_is_stable():
    source = default_reference_source()
    info = inspect_source(source)
    assert source.exists()
    assert info.prefixes == 4240
    assert info.sha256 == "ab010e879d1950aba450168f160fa1180adbe251f616edad89feb306a0ff7335"
    assert info.bytes == 66220


def test_probe_uses_a_hostname_sni_not_the_candidate_ip(monkeypatch):
    """Regression: SNI equal to the bare IP made Cloudflare answer every probe
    with `handshake failure`, so a live run found 0 candidates out of 500."""
    seen: dict[str, str] = {}

    async def fake_open(host, port, **kwargs):
        seen["host"] = host
        seen["sni"] = kwargs.get("server_hostname")
        raise ConnectionResetError("stop after capture")

    monkeypatch.setattr("cfpicker.stage1.asyncio.open_connection", fake_open)
    with pytest.raises(OSError):
        run(probe_once("104.16.1.2", Stage1Config(), 0.5))
    assert seen["host"] == "104.16.1.2"
    assert seen["sni"] == DEFAULT_SNI


def test_parse_ignores_comments_and_duplicates(tmp_path: Path):
    path = tmp_path / "list.txt"
    path.write_text(
        "// header\n# comment\n5.226.179.0/24\n5.226.179.0/24\n"
        "10.0.0.0/8\nnot-a-cidr\n2001:db8::/32\n172.64.0.0/16\n",
        encoding="utf-8",
    )
    networks = parse_networks(path)
    assert [str(n) for n in networks] == ["5.226.179.0/24", "172.64.0.0/16"]


def test_pool_sampling_is_seeded_and_spread(tmp_path: Path):
    path = tmp_path / "list.txt"
    path.write_text("5.226.179.0/24\n5.226.180.0/24\n172.64.0.0/24\n", encoding="utf-8")
    networks = parse_networks(path)
    first = build_pool(networks, 2, random.Random(7))
    second = build_pool(networks, 2, random.Random(7))
    assert first == second
    assert len(first) == 6
    assert len(set(first)) == 6
    assert {ip.rsplit(".", 1)[0] for ip in first} == {"5.226.179", "5.226.180", "172.64.0"}


def test_strict_mode_never_counts_an_exception_as_success():
    cfg = Stage1Config(strict=True)

    async def failing(ip, cfg, timeout):
        raise ConnectionResetError("refused")

    result = run(measure_ip("104.16.1.2", cfg, failing))
    assert result["stage1_ok"] is False
    assert result["attempts_ok"] == 0
    assert result["attempts"][0]["error"] == "reset"
    assert result["attempts_total"] == 1
    assert all(a["ok"] is False for a in result["attempts"])


def test_legacy_mode_reproduces_the_old_inflated_scoring():
    cfg = Stage1Config(strict=False)

    async def failing(ip, cfg, timeout):
        raise ConnectionResetError("refused")

    result = run(measure_ip("104.16.1.2", cfg, failing))
    # This is exactly the reference bug, preserved only for comparison runs.
    assert result["attempts_ok"] == 5
    assert result["stage1_ok"] is True
    assert result["legacy_score"] is True


def test_strict_latency_is_the_mean_of_real_attempts():
    cfg = Stage1Config(strict=True, max_latency_ms=400)
    probe = make_probe([100.0, 200.0, 300.0, 400.0, 500.0])
    result = run(measure_ip("104.16.1.3", cfg, probe))
    assert result["stage1_ok"] is True
    assert result["latency_ms"] == 300
    assert result["attempts_total"] == 5


def test_timeout_aborts_remaining_attempts():
    cfg = Stage1Config(strict=False)

    async def slow(ip, cfg, timeout):
        raise asyncio.TimeoutError()

    result = run(measure_ip("104.16.1.4", cfg, slow))
    assert len(result["attempts"]) == 5
    assert result["attempts_total"] == 1
    assert result["attempts"][0]["error"] == "timeout"
    assert result["attempts"][-1]["error"] == "not_attempted"
    assert result["stage1_ok"] is False


def test_run_stage1_respects_prefix16_limit(tmp_path: Path):
    path = tmp_path / "list.txt"
    path.write_text("5.226.179.0/24\n5.226.180.0/24\n", encoding="utf-8")
    cfg = Stage1Config(
        max_ips=10,
        max_per_prefix16=1,
        ips_per_24=5,
        seed=3,
        strict=True,
    )
    outcome = run(run_stage1(cfg, path, probe=fast_probe))
    assert len(outcome.candidates) == 1
    assert outcome.tested == 1
    assert outcome.skipped == 9
    assert outcome.candidates[0]["stage1_ok"] is True
    assert outcome.stats()["different_prefix16"] == 1


def test_cancellation_stops_the_loop(tmp_path: Path):
    path = tmp_path / "list.txt"
    path.write_text("5.226.179.0/24\n172.64.0.0/24\n", encoding="utf-8")
    cfg = Stage1Config(max_ips=50, ips_per_24=10, strict=True, seed=1)

    async def cancel_probe(ip, cfg, timeout):
        return 10.0

    calls = {"n": 0}

    def cancelled() -> bool:
        calls["n"] += 1
        return calls["n"] > 2

    outcome = run(run_stage1(cfg, path, probe=cancel_probe, cancelled=cancelled))
    assert outcome.cancelled is True
    assert outcome.tested < 20


def test_tls_screening_refused_port_is_reported_not_raised():
    transport = replace(DEFAULT_TRANSPORTS[0], port=1, sni="localhost")
    cfg = TlsConfig(timeout=0.4, retries=0)
    result = run(check_one("127.0.0.1", transport, cfg))
    assert result.tls_ok is False
    assert result.error in {"refused", "timeout", "network"}
    assert result.tcp_ok is False


def test_tls_screening_never_sets_tls_ok_without_handshake():
    async def scenario():
        server = await asyncio.start_server(lambda r, w: asyncio.sleep(2), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        transport = replace(DEFAULT_TRANSPORTS[0], port=port, sni="localhost")
        cfg = TlsConfig(timeout=0.4, retries=0)
        try:
            return await check_one("127.0.0.1", transport, cfg)
        finally:
            server.close()
            await server.wait_closed()

    result = run(scenario())
    assert result.tls_ok is False
    assert result.error in {"timeout", "tls_handshake", "reset", "closed"}
