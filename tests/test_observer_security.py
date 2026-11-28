"""Observation-only session tracker and shared security helpers."""

from __future__ import annotations

from pathlib import Path

from app.observer import SessionObserver, is_cloudflare_address, load_cloudflare_ranges
from app.security import (
    constant_time_equal,
    generate_invite_code,
    generate_token,
    hash_invite,
    hash_token,
    normalise_invite,
    sign_session,
    verify_session,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_observer_ttl_and_limit():
    clock = FakeClock()
    observer = SessionObserver(ttl_seconds=120, limit=2, clock=clock)
    observer.observe("cfp-a", "203.0.113.1")
    observer.observe("cfp-a", "203.0.113.2")
    assert len(observer.snapshot("cfp-a").ips) == 2
    assert observer.snapshot("cfp-a").over_limit is False

    observer.observe("cfp-a", "203.0.113.3")
    assert observer.snapshot("cfp-a").over_limit is True

    clock.now += 121
    assert observer.snapshot("cfp-a").ips == []
    assert observer.snapshot("cfp-a").over_limit is False
    assert observer.snapshot("cfp-a").ttl_seconds == 120


def test_observer_parses_realistic_xray_lines_and_never_enforces():
    lines = [
        "2026/11/28 12:00:00 203.0.113.7:51234 accepted tcp:example.com:443 [inbound-443 >> vless] email: cfp-abc",
        "2026/11/28 12:00:01 172.67.1.1:5000 accepted tcp:x:443 [inbound-2053 >> vless] email: cfp-def",
        "garbage line",
    ]
    observer = SessionObserver(limit=1)
    report = observer.ingest_lines(lines)
    assert report.lines == 3
    assert report.parsed == 2
    assert report.ignored == 1
    assert report.never_enforced is True
    assert "never_enforced" in report.to_dict()
    assert report.to_dict()["never_enforced"] is True


def test_cloudflare_range_detection(tmp_path: Path):
    path = tmp_path / "cf.txt"
    path.write_text("172.64.0.0/13\n104.16.0.0/13\n", encoding="utf-8")
    ranges = load_cloudflare_ranges(path)
    assert is_cloudflare_address("104.16.1.2", ranges) is True
    assert is_cloudflare_address("203.0.113.1", ranges) is False


def test_token_generation_and_hashing():
    api = generate_token("api")
    sub = generate_token("subscription")
    assert api.startswith("cfc_") and sub.startswith("cfs_")
    assert api != sub
    assert hash_token("pepper", api) != hash_token("other", api)
    assert len(hash_token("pepper", api)) == 64
    assert api not in hash_token("pepper", api)


def test_invite_normalisation_and_hashing():
    code = generate_invite_code()
    assert code.startswith("CFP-")
    assert normalise_invite(code.lower().replace("-", " ")) == normalise_invite(code)
    assert hash_invite("p", code) == hash_invite("p", code.lower())
    assert len(hash_invite("p", code)) == 64


def test_session_signing_roundtrip_and_tampering():
    secret = "session-secret"
    token = sign_session(secret, 60)
    assert verify_session(secret, token) is True
    assert verify_session(secret + "x", token) is False
    assert verify_session(secret, token[:-2] + "00") is False
    assert verify_session(secret, "garbage") is False


def test_constant_time_equal():
    assert constant_time_equal("abc", "abc") is True
    assert constant_time_equal("abc", "abd") is False
