"""Stage 2 scheduling: `build_jobs` covers every TLS-passing (ip, transport).

All tests are pure and local: nothing here opens a socket, starts Xray or
touches the network.
"""

from __future__ import annotations

import random
import socket
import subprocess

import pytest

from cfpicker.config import E2eConfig
from cfpicker.stage2 import JOB_TRANSPORTS, build_jobs


def tls_row(
    ip: str,
    transport: str,
    *,
    ok: bool = True,
    latency: float | None = 100.0,
    prefix: str | None = None,
) -> dict:
    """A Stage 1.5 row shaped exactly like ``TlsResult.to_dict()``."""
    octets = ip.split(".")
    return {
        "ip": ip,
        "prefix": prefix or f"{'.'.join(octets[:3])}.0/24",
        "prefix16": ".".join(octets[:2]),
        "transport": transport,
        "port": 443 if transport == "xhttp" else 2053,
        "tcp_ok": True,
        "tls_ok": ok,
        "tcp_ms": 10.0,
        "tls_ms": 20.0,
        "latency_ms": latency,
        "alpn": "h2" if transport == "xhttp" else "http/1.1",
        "sni": "vpn.example.com",
        "cert_subject": "vpn.example.com",
        "cert_expires": "2027-01-01T00:00:00+00:00",
        "attempts": 1,
        "error": None if ok else "timeout",
        "error_detail": None,
    }


def test_all_successful_candidates_are_scheduled():
    rows = [
        tls_row("104.16.1.10", "xhttp"),
        tls_row("104.16.1.10", "ws"),
        tls_row("104.16.1.11", "xhttp"),
        tls_row("104.16.1.11", "ws"),
        tls_row("104.16.1.12", "xhttp"),
    ]
    jobs = build_jobs(rows)
    assert len(jobs) == 5
    assert {(job["ip"], job["transport"]) for job in jobs} == {
        ("104.16.1.10", "xhttp"),
        ("104.16.1.10", "ws"),
        ("104.16.1.11", "xhttp"),
        ("104.16.1.11", "ws"),
        ("104.16.1.12", "xhttp"),
    }


def test_failed_tls_candidates_are_excluded():
    rows = [
        tls_row("104.16.1.10", "xhttp", ok=False),
        tls_row("104.16.1.10", "ws", ok=False),
        tls_row("104.16.1.11", "xhttp", ok=True),
    ]
    jobs = build_jobs(rows)
    assert [(job["ip"], job["transport"]) for job in jobs] == [("104.16.1.11", "xhttp")]


def test_transports_are_independent_per_ip():
    rows = [
        tls_row("104.16.2.20", "xhttp", ok=True),
        tls_row("104.16.2.20", "ws", ok=False),
    ]
    jobs = build_jobs(rows)
    assert len(jobs) == 1
    assert jobs[0]["transport"] == "xhttp"


def test_one_ip_can_produce_two_jobs():
    rows = [
        tls_row("104.16.2.21", "xhttp", latency=180.0),
        tls_row("104.16.2.21", "ws", latency=240.0),
    ]
    jobs = build_jobs(rows)
    assert len(jobs) == 2
    assert {job["ip"] for job in jobs} == {"104.16.2.21"}
    assert [job["transport"] for job in jobs] == ["xhttp", "ws"]


def test_duplicate_pairs_are_collapsed_to_the_fastest_record():
    rows = [
        tls_row("104.16.3.30", "xhttp", latency=900.0, prefix="104.16.3.0/24"),
        tls_row("104.16.3.30", "xhttp", latency=120.0),
        tls_row("104.16.3.30", "xhttp", latency=500.0),
    ]
    jobs = build_jobs(rows)
    assert len(jobs) == 1
    assert jobs[0]["latency_ms"] == 120.0


def test_max_pairs_zero_means_every_pair():
    rows = [tls_row(f"104.16.4.{i}", name) for i in range(1, 6) for name in JOB_TRANSPORTS]
    assert len(build_jobs(rows, max_pairs=0)) == 10
    assert len(build_jobs(rows)) == 10  # default comes from E2eConfig.max_pairs = 0
    assert len(build_jobs(rows, cfg=E2eConfig())) == 10


def test_max_pairs_one_returns_a_single_job():
    rows = [tls_row(f"104.16.5.{i}", "xhttp", latency=float(i)) for i in range(1, 5)]
    jobs = build_jobs(rows, max_pairs=1)
    assert len(jobs) == 1
    assert jobs[0]["ip"] == "104.16.5.1"  # fastest first, then the cap applies


def test_positive_max_pairs_caps_the_number_of_jobs():
    rows = [tls_row(f"104.16.6.{i}", "xhttp", latency=float(100 + i)) for i in range(1, 8)]
    assert len(build_jobs(rows, max_pairs=3)) == 3


def test_max_pairs_from_config_is_used_and_argument_wins():
    rows = [tls_row(f"104.16.7.{i}", "xhttp") for i in range(1, 6)]
    cfg = E2eConfig(max_pairs=2)
    assert len(build_jobs(rows, cfg=cfg)) == 2
    assert len(build_jobs(rows, cfg=cfg, max_pairs=4)) == 4


def test_slow_ips_are_not_dropped_without_a_limit():
    rows = [
        tls_row("104.16.8.1", "xhttp", latency=5000.0),
        tls_row("104.16.8.2", "xhttp", latency=100.0),
        tls_row("104.16.8.3", "xhttp", latency=None),
    ]
    jobs = build_jobs(rows)
    assert len(jobs) == 3
    assert [job["ip"] for job in jobs] == ["104.16.8.2", "104.16.8.1", "104.16.8.3"]
    assert jobs[-1]["latency_ms"] is None


def test_equal_latency_has_a_deterministic_order():
    rows = [
        tls_row("104.16.9.5", "ws", latency=200.0),
        tls_row("104.16.9.4", "xhttp", latency=200.0),
        tls_row("104.16.9.3", "xhttp", latency=200.0),
        tls_row("104.16.9.2", "ws", latency=200.0),
    ]
    expected = [(j["ip"], j["transport"]) for j in build_jobs(rows)]
    assert expected == [
        ("104.16.9.3", "xhttp"),
        ("104.16.9.4", "xhttp"),
        ("104.16.9.2", "ws"),
        ("104.16.9.5", "ws"),
    ]
    for seed in range(5):
        shuffled = list(rows)
        random.Random(seed).shuffle(shuffled)
        assert [(j["ip"], j["transport"]) for j in build_jobs(shuffled)] == expected


def test_empty_input_is_handled():
    assert build_jobs([]) == []
    assert build_jobs(None) == []


def test_malformed_and_incomplete_rows_are_skipped_safely():
    rows = [
        None,
        "not-a-row",
        42,
        {},
        {"ip": "104.16.10.1", "transport": "xhttp"},  # no tls_ok
        {"ip": "104.16.10.1", "transport": "xhttp", "tls_ok": "yes"},
        {"ip": "104.16.10.1", "transport": "xhttp", "tls_ok": 1},
        {"ip": "not-an-ip", "transport": "xhttp", "tls_ok": True},
        {"ip": "", "transport": "xhttp", "tls_ok": True},
        {"transport": "xhttp", "tls_ok": True},
        {"ip": "104.16.10.9", "transport": "grpc", "tls_ok": True},
        {"ip": "104.16.10.8", "transport": "xhttp", "tls_ok": True, "latency_ms": "fast"},
    ]
    jobs = build_jobs(rows)
    assert len(jobs) == 1
    assert jobs[0]["ip"] == "104.16.10.8"
    assert jobs[0]["latency_ms"] is None
    assert jobs[0]["prefix"] == "104.16.10.0/24"  # derived when omitted
    assert jobs[0]["prefix16"] == "104.16"


def test_legacy_top_n_does_not_limit_the_job_list():
    rows = [tls_row(f"104.16.11.{i}", "xhttp") for i in range(1, 7)]
    cfg = E2eConfig(top_n=1)
    assert len(build_jobs(rows, cfg=cfg)) == 6


def test_build_jobs_starts_no_process_and_opens_no_socket(monkeypatch):
    def forbidden(*args, **kwargs):  # pragma: no cover - must never run
        raise AssertionError("build_jobs must not use the network or start processes")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)

    rows = [tls_row("104.16.12.1", "xhttp"), tls_row("104.16.12.1", "ws")]
    assert len(build_jobs(rows)) == 2
