"""Stage 2 trace target: ``cfg.test_url`` drives both request and fingerprint.

No Xray and no network: the one integration test uses a fake launcher that only
opens a local port, plus a mocked HTTP exchange.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from cfpicker import stage2 as stage2_module
from cfpicker.config import E2eConfig, Profile
from cfpicker.socks import HttpResponse, SocksError
from cfpicker.stage2 import DEFAULT_TRACE_HOST, DEFAULT_TRACE_PATH, trace_target, verify_candidate
from cfpicker.stage2_checkpoint import (
    fingerprint_material,
    pair_fingerprint,
    trace_target as checkpoint_trace_target,
)

UUID = "11111111-2222-3333-4444-555555555555"


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://www.cloudflare.com/cdn-cgi/trace", ("www.cloudflare.com", "/cdn-cgi/trace")),
        ("https://trace.example.net/check", ("trace.example.net", "/check")),
        ("https://trace.example.net/a/b/c", ("trace.example.net", "/a/b/c")),
        (
            "https://trace.example.net/cdn-cgi/trace?foo=bar&x=1",
            ("trace.example.net", "/cdn-cgi/trace?foo=bar&x=1"),
        ),
        ("https://TRACE.Example.NET/trace", ("trace.example.net", "/trace")),
        ("https://trace.example.net", ("trace.example.net", "/")),
        ("https://trace.example.net/", ("trace.example.net", "/")),
    ],
)
def test_standard_and_custom_urls_are_parsed(url, expected):
    assert trace_target(url) == expected


@pytest.mark.parametrize("value", [None, "", "   "])
def test_missing_test_url_falls_back_to_the_default(value):
    assert trace_target(value) == (DEFAULT_TRACE_HOST, DEFAULT_TRACE_PATH)


@pytest.mark.parametrize(
    "value",
    [
        "not a url",
        "https://",
        "https:///trace",
        "ftp://example.net/trace",
        "http://example.net/trace",
        "www.cloudflare.com/cdn-cgi/trace",
        "//example.net/trace",
    ],
)
def test_invalid_url_falls_back_to_the_default(value):
    assert trace_target(value) == (DEFAULT_TRACE_HOST, DEFAULT_TRACE_PATH)


def test_default_matches_the_project_config():
    assert trace_target(E2eConfig().test_url) == (DEFAULT_TRACE_HOST, DEFAULT_TRACE_PATH)


def test_request_target_keeps_path_and_query():
    host, path = trace_target("https://trace.example.net/custom/path?x=1&y=2")
    assert host == "trace.example.net"
    assert path.startswith("/custom/path?")
    assert path == "/custom/path?x=1&y=2"


def test_host_and_path_come_from_the_same_helper_as_the_fingerprint():
    profile = Profile(vless_uuid=UUID)
    transport = profile.transport("xhttp")
    for url in (
        "https://www.cloudflare.com/cdn-cgi/trace",
        "https://trace.example.net/custom/path?x=1",
        "",
    ):
        cfg = E2eConfig(test_url=url)
        host, path = trace_target(cfg.test_url)
        material = fingerprint_material(profile, transport, cfg)
        assert material["test_host"] == host
        assert material["test_path"] == path
        # The fingerprint must react to the same URL the verifier uses.
        other = E2eConfig(test_url="https://other.example.net/trace")
        assert pair_fingerprint(profile, transport, cfg) != pair_fingerprint(
            profile, transport, other
        )


def test_checkpoint_reexports_the_shared_helper():
    assert checkpoint_trace_target is trace_target


# --------------------------------------------------------------------- request
def make_fake_launcher(tmp_path: Path, hold: float = 20.0) -> str:
    """A launcher that only opens the SOCKS port (never Xray)."""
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


def test_the_actual_request_uses_the_configured_test_url(tmp_path, monkeypatch):
    captured: dict[str, object] = {}

    def fake_get(proxy_host, proxy_port, host, path="/cdn-cgi/trace", **kwargs):
        captured.update(host=host, path=path, proxy_port=proxy_port)
        raise SocksError("connect", "captured for the test")

    monkeypatch.setattr(stage2_module, "https_get_via_socks", fake_get)

    url = "https://trace.example.net/custom/path?x=1&y=2"
    profile = Profile(vless_uuid=UUID, xray_path=make_fake_launcher(tmp_path))
    cfg = E2eConfig(test_url=url, socks_timeout=5.0, request_timeout=2.0, strict=True)
    result = verify_candidate(profile, {"ip": "104.16.1.2", "transport": "xhttp"}, cfg)

    assert captured["host"] == "trace.example.net"
    assert captured["path"] == "/custom/path?x=1&y=2"
    assert result.error == "connect"
    assert result.e2e_ok is False


def test_default_test_url_still_targets_cloudflare_trace(tmp_path, monkeypatch):
    captured: dict[str, object] = {}

    def fake_get(proxy_host, proxy_port, host, path="/cdn-cgi/trace", **kwargs):
        captured.update(host=host, path=path)
        raise SocksError("connect", "stop")

    monkeypatch.setattr(stage2_module, "https_get_via_socks", fake_get)
    profile = Profile(vless_uuid=UUID, xray_path=make_fake_launcher(tmp_path))
    verify_candidate(profile, {"ip": "104.16.1.3", "transport": "xhttp"}, E2eConfig(socks_timeout=5.0))
    assert (captured["host"], captured["path"]) == ("www.cloudflare.com", "/cdn-cgi/trace")


def test_strict_pass_logic_is_unchanged(tmp_path, monkeypatch):
    body = (
        b"fl=abc\nip=1.2.3.4\ncolo=ARN\nhttp=http/2\n"
        b"visit_scheme=https\ntls=TLSv1.3\n"
    )

    def fake_get(*args, **kwargs):
        return HttpResponse(200, {}, body, 5.0, 12.5)

    monkeypatch.setattr(stage2_module, "https_get_via_socks", fake_get)
    profile = Profile(vless_uuid=UUID, xray_path=make_fake_launcher(tmp_path))
    cfg = E2eConfig(
        test_url="https://trace.example.net/trace",
        expected_exit_ip="1.2.3.4",
        socks_timeout=5.0,
        strict=True,
    )
    result = verify_candidate(profile, {"ip": "104.16.1.4", "transport": "xhttp"}, cfg)
    assert result.e2e_ok is True
    assert result.mode == "strict"
    assert result.trace_complete is True
    assert result.exit_ip_verified is True
    assert result.error is None

    mismatch = verify_candidate(
        profile,
        {"ip": "104.16.1.4", "transport": "xhttp"},
        E2eConfig(
            test_url="https://trace.example.net/trace",
            expected_exit_ip="1.2.3.5",
            socks_timeout=5.0,
            strict=True,
        ),
    )
    assert mismatch.e2e_ok is False
    assert mismatch.error == "exit_ip_mismatch"


def test_http_error_is_still_rejected(tmp_path, monkeypatch):
    body = b"error\n"

    def fake_get(*args, **kwargs):
        return HttpResponse(503, {}, body, 1.0, 2.0)

    monkeypatch.setattr(stage2_module, "https_get_via_socks", fake_get)
    profile = Profile(vless_uuid=UUID, xray_path=make_fake_launcher(tmp_path))
    result = verify_candidate(
        profile,
        {"ip": "104.16.1.5", "transport": "xhttp"},
        E2eConfig(socks_timeout=5.0, strict=True),
    )
    assert result.e2e_ok is False
    assert result.error == "http_status"
    assert result.http_code == 503
