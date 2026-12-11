"""Stage 2 checkpoint: JSONL durability, fingerprint and reuse policy.

Everything is local: no Xray, no sockets, no network.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from cfpicker.config import E2eConfig, Profile
from cfpicker.models import E2eResult
from cfpicker.stage2_checkpoint import (
    CheckpointStore,
    checkpoint_key,
    is_confirmed_pass,
    pair_fingerprint,
)

UUID = "11111111-2222-3333-4444-555555555555"


def make_profile(uuid: str = UUID) -> Profile:
    return Profile(vless_uuid=uuid)


def make_cfg(**overrides) -> E2eConfig:
    return E2eConfig(**overrides)


def xhttp(profile: Profile, name: str = "xhttp"):
    return profile.transport(name)


def result(
    ip: str = "104.16.1.2",
    transport: str = "xhttp",
    *,
    ok: bool = True,
    error: str | None = None,
    error_stage: str | None = None,
    mode: str = "strict",
    http_code: int = 200,
    trace_complete: bool = True,
    exit_ip: str | None = "1.2.3.4",
    exit_ip_verified: bool = True,
) -> E2eResult:
    return E2eResult(
        ip=ip,
        prefix="104.16.1.0/24",
        prefix16="104.16",
        transport=transport,
        port=443,
        e2e_ok=ok,
        mode=mode,
        error=error,
        error_stage=error_stage,
        http_code=http_code,
        trace_complete=trace_complete,
        exit_ip=exit_ip,
        exit_ip_verified=exit_ip_verified,
        colo="ARN",
        e2e_latency_ms=512.7,
    )


def fp(profile: Profile | None = None, name: str = "xhttp", cfg: E2eConfig | None = None) -> str:
    profile = profile or make_profile()
    return pair_fingerprint(profile, xhttp(profile, name), cfg or make_cfg())


def test_save_creates_the_checkpoint_file(tmp_path: Path):
    path = tmp_path / "nested" / "stage2.jsonl"
    store = CheckpointStore(path)
    key = store.save(result(), fp())
    assert key == "xhttp|104.16.1.2"
    assert path.exists()
    assert path.read_text(encoding="utf-8").strip().startswith("{")
    stats = store.get_stats()
    assert stats["records"] == 1
    assert stats["appended"] == 1


def test_several_records_are_stored_and_loaded(tmp_path: Path):
    store = CheckpointStore(tmp_path / "stage2.jsonl")
    store.save(result(ip="104.16.1.2", transport="xhttp"), fp())
    store.save(result(ip="104.16.1.2", transport="ws"), fp(name="ws"))
    store.save(result(ip="104.16.1.3", transport="xhttp"), fp())

    reloaded = CheckpointStore(tmp_path / "stage2.jsonl")
    records = reloaded.load()
    assert len(records) == 3
    assert set(records) == {"xhttp|104.16.1.2", "ws|104.16.1.2", "xhttp|104.16.1.3"}


def test_pass_is_reused_when_the_fingerprint_matches(tmp_path: Path):
    store = CheckpointStore(tmp_path / "stage2.jsonl")
    fingerprint = fp()
    key = store.save(result(), fingerprint)
    reused = store.get_reusable(key, fingerprint)
    assert reused is not None
    assert reused["ip"] == "104.16.1.2"
    assert reused["e2e_ok"] is True


def test_changed_fingerprint_forces_reverification(tmp_path: Path):
    store = CheckpointStore(tmp_path / "stage2.jsonl")
    key = store.save(result(), fp())
    assert store.get_reusable(key, fp(profile=make_profile("22222222-2222-3333-4444-555555555555"))) is None


def test_transient_failure_is_not_reused(tmp_path: Path):
    store = CheckpointStore(tmp_path / "stage2.jsonl")
    failure = result(ok=False, error="timeout", error_stage="socks")
    fingerprint = fp()
    key = store.save(failure, fingerprint)
    assert store.get_reusable(key, fingerprint, reuse_permanent=True) is None


def test_permanent_failure_is_reused_when_enabled(tmp_path: Path):
    store = CheckpointStore(tmp_path / "stage2.jsonl")
    failure = result(ok=False, error="incomplete_trace", error_stage="trace")
    fingerprint = fp()
    key = store.save(failure, fingerprint)
    reused = store.get_reusable(key, fingerprint, reuse_permanent=True)
    assert reused is not None
    assert reused["error"] == "incomplete_trace"


def test_permanent_failure_is_reverified_when_disabled(tmp_path: Path):
    store = CheckpointStore(tmp_path / "stage2.jsonl")
    failure = result(ok=False, error="exit_ip_mismatch", error_stage="egress")
    fingerprint = fp()
    key = store.save(failure, fingerprint)
    assert store.get_reusable(key, fingerprint, reuse_permanent=False) is None


def test_uuid_change_changes_the_fingerprint():
    first = fp(profile=make_profile("11111111-1111-1111-1111-111111111111"))
    second = fp(profile=make_profile("22222222-2222-2222-2222-222222222222"))
    assert first != second
    assert len(first) == 64
    int(first, 16)  # full SHA-256 hex


def test_sni_change_changes_the_fingerprint():
    profile = make_profile()
    base = xhttp(profile)
    assert fp(profile) != pair_fingerprint(profile, replace(base, sni="other.example.net"), make_cfg())


def test_egress_ip_change_changes_the_fingerprint():
    assert fp(cfg=make_cfg(expected_exit_ip="1.2.3.4")) != fp(
        cfg=make_cfg(expected_exit_ip="1.2.3.5")
    )
    assert fp(cfg=make_cfg()) != fp(cfg=make_cfg(expected_exit_ip="1.2.3.4"))


def test_transport_change_changes_the_fingerprint():
    profile = make_profile()
    assert fp(profile, "xhttp") != fp(profile, "ws")


def test_test_url_change_changes_the_fingerprint():
    assert fp(cfg=make_cfg()) != fp(
        cfg=make_cfg(test_url="https://trace.example.net/custom/trace")
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("port", 2443),
        ("path", "/another/path"),
        ("host", "other.example.net"),
        ("mode", "packet-up"),
        ("xpadding_bytes", "10-20"),
        ("alpn", ("http/1.1",)),
    ],
)
def test_each_significant_transport_parameter_changes_the_fingerprint(field, value):
    profile = make_profile()
    base = xhttp(profile)
    assert fp(profile) != pair_fingerprint(profile, replace(base, **{field: value}), make_cfg())


def test_fingerprint_is_stable_and_contains_no_uuid():
    profile = make_profile()
    first = fp(profile)
    assert first == fp(profile) == fp(profile)
    assert UUID not in first


def test_broken_last_line_does_not_break_loading(tmp_path: Path):
    path = tmp_path / "stage2.jsonl"
    store = CheckpointStore(path)
    store.save(result(), fp())
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"key":"xhttp|104.16.9.9","fingerprint":"abc","resu')

    reloaded = CheckpointStore(path)
    records = reloaded.load()
    assert len(records) == 1
    assert reloaded.get_stats()["skipped_corrupt"] == 1


def test_corrupt_records_are_skipped_and_counted(tmp_path: Path):
    path = tmp_path / "stage2.jsonl"
    bad_lines = [
        "not json at all",
        "[]",
        json.dumps({}),  # no fields
        json.dumps({"key": "xhttp|1.2.3.4", "fingerprint": "", "result": {"ip": "1.2.3.4", "transport": "xhttp"}}),
        json.dumps({"key": "ws|1.2.3.4", "fingerprint": "ff", "result": {"ip": "1.2.3.4", "transport": "xhttp"}}),
        json.dumps({"key": "xhttp|1.2.3.4", "fingerprint": "ff", "result": {"transport": "xhttp"}}),
        "",
    ]
    good = {
        "key": "xhttp|104.16.1.2",
        "fingerprint": "abc123",
        "result": result().to_dict(),
        "ts": "2026-11-30T00:00:00+00:00",
    }
    path.write_text("\n".join(bad_lines + [json.dumps(good)]) + "\n", encoding="utf-8")

    store = CheckpointStore(path)
    records = store.load()
    assert len(records) == 1
    assert "xhttp|104.16.1.2" in records
    assert store.get_stats()["skipped_corrupt"] == 6


def test_duplicates_are_handled_deterministically(tmp_path: Path):
    path = tmp_path / "stage2.jsonl"
    first = result()
    first.e2e_latency_ms = 100.0
    second = result()
    second.e2e_latency_ms = 200.0
    fingerprint = fp()
    records = [
        {"key": checkpoint_key("104.16.1.2", "xhttp"), "fingerprint": fingerprint,
         "result": first.to_dict(), "ts": "2026-11-30T00:00:00+00:00"},
        {"key": checkpoint_key("104.16.1.2", "xhttp"), "fingerprint": fingerprint,
         "result": second.to_dict(), "ts": "2026-11-30T01:00:00+00:00"},
    ]
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    store = CheckpointStore(path)
    loaded = store.load()
    assert len(loaded) == 1
    assert store.get("xhttp|104.16.1.2")["result"]["e2e_latency_ms"] == 200.0  # last wins
    assert store.get_stats()["duplicates"] == 1


def test_compat_result_is_never_a_confirmed_pass(tmp_path: Path):
    compat = result(mode="compat")
    assert is_confirmed_pass(compat.to_dict()) is False
    store = CheckpointStore(tmp_path / "stage2.jsonl")
    fingerprint = fp()
    key = store.save(compat, fingerprint)
    assert store.get_reusable(key, fingerprint) is None
    assert store.get_reusable(key, fingerprint, reuse_permanent=True) is None


def test_e2e_ok_flag_alone_is_not_enough(tmp_path: Path):
    """A record claiming success with HTTP 500 must not be reused."""
    lying = result(ok=True, http_code=500)
    assert is_confirmed_pass(lying.to_dict()) is False
    store = CheckpointStore(tmp_path / "stage2.jsonl")
    fingerprint = fp()
    key = store.save(lying, fingerprint)
    assert store.get_reusable(key, fingerprint) is None
    assert store.get_reusable(key, fingerprint, reuse_permanent=True) is None


def test_pass_without_a_pinned_egress_is_still_strict(tmp_path: Path):
    unpinned = result(exit_ip_verified=False)
    assert is_confirmed_pass(unpinned.to_dict()) is True
    assert is_confirmed_pass(unpinned.to_dict(), expected_exit_ip="1.2.3.4") is False
    store = CheckpointStore(tmp_path / "stage2.jsonl", expected_exit_ip="1.2.3.4")
    fingerprint = fp(cfg=make_cfg(expected_exit_ip="1.2.3.4"))
    key = store.save(unpinned, fingerprint)
    assert store.get_reusable(key, fingerprint) is None


def test_uuid_is_absent_from_the_checkpoint_file(tmp_path: Path):
    store = CheckpointStore(tmp_path / "stage2.jsonl")
    fingerprint = fp()
    store.save(result(), fingerprint)
    text = (tmp_path / "stage2.jsonl").read_text(encoding="utf-8")
    assert UUID not in text
    assert fingerprint in text
    assert UUID not in fingerprint


def test_file_is_appended_after_reopening(tmp_path: Path):
    path = tmp_path / "stage2.jsonl"
    first = CheckpointStore(path)
    first.save(result(ip="104.16.1.2"), fp())

    second = CheckpointStore(path)
    second.save(result(ip="104.16.1.3"), fp())

    third = CheckpointStore(path)
    assert len(third.load()) == 2
    assert third.get("xhttp|104.16.1.2") is not None
    assert third.get("xhttp|104.16.1.3") is not None


def test_empty_file_is_handled(tmp_path: Path):
    path = tmp_path / "stage2.jsonl"
    path.write_text("", encoding="utf-8")
    store = CheckpointStore(path)
    assert store.load() == {}
    assert len(store) == 0
    assert store.get_reusable("xhttp|1.2.3.4", "abc") is None
    stats = store.get_stats()
    assert stats["records"] == 0
    assert stats["skipped_corrupt"] == 0


def test_missing_file_is_handled(tmp_path: Path):
    store = CheckpointStore(tmp_path / "absent.jsonl")
    assert store.load() == {}
    assert store.get_stats()["exists"] is False
