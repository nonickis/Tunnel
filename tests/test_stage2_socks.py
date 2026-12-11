"""Stage 2 tests: config building, SOCKS5 client, trace parsing, cleanup."""

from __future__ import annotations

import asyncio
import socket
import threading
from pathlib import Path

import pytest

from cfpicker.config import DEFAULT_TRANSPORTS, E2eConfig, Profile
from cfpicker.socks import SocksError, https_get_via_socks, negotiate, parse_trace
from cfpicker.stage2 import _secure_remove, build_xray_config, trace_is_complete, verify_candidate


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_xray_config_matches_the_working_transport_parameters(tmp_path: Path):
    profile = Profile(vless_uuid="11111111-2222-3333-4444-555555555555", xray_path="xray")
    config = build_xray_config(
        profile, DEFAULT_TRANSPORTS[0], "104.16.1.2", 18081, tmp_path / "err.log"
    )
    outbound = config["outbounds"][0]
    assert outbound["protocol"] == "vless"
    assert outbound["settings"]["vnext"][0]["address"] == "104.16.1.2"
    assert outbound["settings"]["vnext"][0]["port"] == 443
    assert outbound["settings"]["vnext"][0]["users"][0]["id"] == profile.vless_uuid
    stream = outbound["streamSettings"]
    assert stream["network"] == "xhttp"
    assert stream["tlsSettings"]["serverName"] == "vpn.example.com"
    assert stream["tlsSettings"]["alpn"] == ["h2", "http/1.1"]
    assert stream["xhttpSettings"]["path"] == "/stream-data/media"
    assert stream["xhttpSettings"]["mode"] == "auto"
    assert config["inbounds"][0]["port"] == 18081
    assert config["inbounds"][0]["listen"] == "127.0.0.1"


def test_ws_config_uses_port_2053_and_http11_only(tmp_path: Path):
    profile = Profile(vless_uuid="11111111-2222-3333-4444-555555555555")
    config = build_xray_config(
        profile, DEFAULT_TRANSPORTS[1], "104.16.1.2", 18082, tmp_path / "err.log"
    )
    stream = config["outbounds"][0]["streamSettings"]
    assert stream["network"] == "ws"
    assert stream["tlsSettings"]["alpn"] == ["http/1.1"]
    assert stream["wsSettings"] == {"path": "/stream/media", "host": "vpn.example.com"}
    assert config["outbounds"][0]["settings"]["vnext"][0]["port"] == 2053


def test_missing_xray_binary_is_a_clean_error(tmp_path: Path):
    profile = Profile(vless_uuid="11111111-2222-3333-4444-555555555555", xray_path=str(tmp_path / "nope"))
    result = verify_candidate(
        profile, {"ip": "104.16.1.2", "transport": "xhttp", "prefix": "104.16.1.0/24"}
    )
    assert result.e2e_ok is False
    assert result.error == "xray_not_found"
    assert result.error_stage == "xray"


def test_socks_negotiation_reports_refused_reply():
    port = free_port()
    ready = threading.Event()

    def server():
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))
            sock.listen(1)
            ready.set()
            conn, _ = sock.accept()
            with conn:
                conn.recv(16)
                conn.sendall(b"\x05\x00")  # method: no auth
                conn.recv(64)
                conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")

    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    ready.wait(2)

    with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
        with pytest.raises(SocksError) as exc:
            negotiate(client, "www.cloudflare.com", 443)
    assert exc.value.stage == "connect"


def test_socks_access_denied_method():
    port = free_port()
    ready = threading.Event()

    def server():
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))
            sock.listen(1)
            ready.set()
            conn, _ = sock.accept()
            with conn:
                conn.recv(16)
                conn.sendall(b"\x05\xff")

    threading.Thread(target=server, daemon=True).start()
    ready.wait(2)
    with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
        with pytest.raises(SocksError) as exc:
            negotiate(client, "example.com", 443)
    assert exc.value.stage == "auth"


def test_parse_trace():
    body = b"fl=abc\nh=www.cloudflare.com\nip=203.0.113.9\nts=1\nvisit_scheme=https\ncolo=FRA\nhttp=http/2\n"
    trace = parse_trace(body)
    assert trace["ip"] == "203.0.113.9"
    assert trace["colo"] == "FRA"
    assert trace["http"] == "http/2"


def test_trace_completeness_treats_http_as_a_version_not_a_status():
    """Regression: a real trace reports `http=http/1.1`, which the old check
    compared against the string "200" and therefore failed every PASS."""
    trace = {
        "ip": "93.184.216.34",
        "colo": "ARN",
        "http": "http/1.1",
        "visit_scheme": "https",
        "tls": "TLSv1.3",
    }
    assert trace_is_complete(200, trace) is True
    assert trace_is_complete(500, trace) is False
    assert trace_is_complete(200, {**trace, "ip": "10.0.0.1"}) is False
    partial = {k: v for k, v in trace.items() if k != "colo"}
    assert trace_is_complete(200, partial) is False


def test_secure_remove_wipes_and_deletes(tmp_path: Path):
    path = tmp_path / "config.json"
    path.write_text('{"id":"secret-uuid"}')
    _secure_remove(path)
    assert not path.exists()


def test_verify_candidate_with_fake_xray_times_out_cleanly(tmp_path: Path):
    """A process that opens the SOCKS port but speaks nothing must not hang."""
    import sys

    script = tmp_path / "fake_xray.py"
    script.write_text(
        "import json, socket, sys, time\n"
        "cfg = json.load(open(sys.argv[3]))\n"
        "port = cfg['inbounds'][0]['port']\n"
        "s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('127.0.0.1', port)); s.listen(1)\n"
        "time.sleep(6)\n",
        encoding="utf-8",
    )
    if sys.platform.startswith("win"):
        launcher = tmp_path / "xray.cmd"
        launcher.write_text(f'@"{sys.executable}" "{script}" %*\n', encoding="utf-8")
    else:
        launcher = tmp_path / "xray.sh"
        launcher.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
        launcher.chmod(0o755)

    profile = Profile(
        vless_uuid="11111111-2222-3333-4444-555555555555",
        xray_path=str(launcher),
    )
    cfg = E2eConfig(workers=1, socks_timeout=2.0, request_timeout=1.0, strict=True)
    result = verify_candidate(
        profile,
        {"ip": "104.16.1.2", "transport": "xhttp"},
        cfg,
    )
    assert result.e2e_ok is False
    assert result.error in {"timeout", "proxy", "closed", "connect"}
    assert result.error_stage in {"socks", "timeout"}
