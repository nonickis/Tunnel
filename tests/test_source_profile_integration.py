"""Source Manager + profiles + Runner: isolation, offline, policies."""

from __future__ import annotations

from pathlib import Path

import pytest

from cfpicker import runner as runner_module
from cfpicker.config import Profile
from cfpicker.runner import Scanner
from cfpicker.source_history import SourceHistory
from cfpicker.source_manager import (
    ProfileSourceRepository,
    SourceManager,
    source_root_for_profile,
)
from cfpicker.source_update import HttpFetchError, HttpResponse
from cfpicker.sources.registry import SourcesConfig, save_specs
from cfpicker.sources.spec import SourceSpec
from cfpicker.sources.store import provider_paths
from cfpicker.stage1 import Stage1Outcome, inspect_source, parse_networks


def body(lines: list[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode("utf-8")


def file_spec(source_id: str, path: Path) -> SourceSpec:
    return SourceSpec(
        id=source_id, type="file", title=source_id, path=str(path), min_prefixes=1
    )


def url_spec(source_id: str, **overrides) -> SourceSpec:
    data = {
        "id": source_id,
        "type": "url",
        "title": source_id,
        "url": f"https://example.test/{source_id}.txt",
        "min_prefixes": 1,
        "ttl_hours": 24,
    }
    data.update(overrides)
    return SourceSpec(**data)


def config(*specs: SourceSpec, mode: str = "merge") -> SourcesConfig:
    return SourcesConfig(
        mode=mode,
        active_ids=tuple(item.id for item in specs),
        sources=tuple(specs),
    )


def install_stage1(monkeypatch, captured: list[dict]):
    async def fake_run_stage1(cfg, source, on_progress=None, cancelled=None, probe=None):
        path = Path(source)
        captured.append({"path": path, "data": path.read_bytes()})
        return Stage1Outcome(
            candidates=[],
            tested=0,
            skipped=0,
            pool_size=len(parse_networks(path)),
            elapsed_s=0.0,
            source=inspect_source(path),
        )

    monkeypatch.setattr(runner_module, "run_stage1", fake_run_stage1)


def make_scanner(tmp_path: Path, profile: Profile, name: str = "run") -> Scanner:
    return Scanner(
        profile,
        workdir=tmp_path / name / "artifacts",
        log_path=tmp_path / name / "scanner.log",
    )


def test_an_old_profile_keeps_using_the_global_configuration(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    data = tmp_path / "legacy.txt"
    data.write_text("10.1.0.0/24\n", encoding="utf-8")
    save_specs(
        tmp_path / "appdata" / "sources" / "sources.json",
        config(file_spec("legacy", data), mode="single"),
    )
    profile = Profile()
    assert profile.sources.is_configured() is False
    scanner = Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scan.log",
        sources_root=tmp_path / "appdata",
    )
    assert scanner.scan_stage1() == []
    assert captured[0]["data"] == b"10.1.0.0/24\n"
    assert scanner.report["sources"]["config"].endswith("sources.json")


def test_a_profile_provider_configuration_overrides_the_global_one(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    global_data = tmp_path / "global.txt"
    global_data.write_text("10.9.0.0/24\n", encoding="utf-8")
    save_specs(
        tmp_path / "appdata" / "sources" / "sources.json",
        config(file_spec("global", global_data), mode="single"),
    )
    profile_data = tmp_path / "profile.txt"
    profile_data.write_text("10.7.0.0/24\n10.7.1.0/24\n", encoding="utf-8")
    profile = Profile(profile_id="profile-a")
    profile.sources.set_config(config(file_spec("mine", profile_data), mode="single"))

    scanner = Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scan.log",
        sources_root=tmp_path / "appdata",
    )
    scanner.scan_stage1()
    assert captured[0]["data"] == b"10.7.0.0/24\n10.7.1.0/24\n"
    assert scanner.report["sources"]["config"] == "<profile>"


def test_profile_store_root_is_separate(tmp_path, monkeypatch):
    monkeypatch.setattr("cfpicker.source_manager.app_data_dir", lambda: tmp_path / "data")
    first = Profile(profile_id="first")
    second = Profile(profile_id="second")
    assert source_root_for_profile(first) == tmp_path / "data" / "profiles" / "first"
    assert source_root_for_profile(second) != source_root_for_profile(first)
    assert source_root_for_profile(Profile()) is None


def test_offline_preference_skips_http_and_uses_the_stored_copy(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    monkeypatch.setattr("cfpicker.source_manager.app_data_dir", lambda: tmp_path / "data")
    provider = url_spec("alpha", min_prefixes=1)
    paths = provider_paths(provider, root=tmp_path / "data" / "profiles" / "p1")
    paths.directory.mkdir(parents=True)
    paths.active.write_text("10.4.0.0/24\n", encoding="utf-8")

    def forbidden(*_args):
        raise AssertionError("offline profile must not use HTTP")

    profile = Profile(profile_id="p1")
    profile.sources.set_config(config(provider, mode="single"))
    profile.sources.offline = True
    scanner = Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scan.log",
        source_client=forbidden,
    )
    scanner.scan_stage1()
    assert captured[0]["data"] == b"10.4.0.0/24\n"
    assert scanner.report["sources"]["offline"] is True


def test_strict_fallback_policy_refuses_a_backup_copy(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    monkeypatch.setattr("cfpicker.source_manager.app_data_dir", lambda: tmp_path / "data")
    provider = url_spec("alpha")
    paths = provider_paths(provider, root=tmp_path / "data" / "profiles" / "p2")
    paths.directory.mkdir(parents=True)
    paths.backup.write_text("10.3.0.0/24\n", encoding="utf-8")  # no active copy

    def failing(*_args):
        raise HttpFetchError("HTTP 503", status=503)

    events: list[dict] = []
    profile = Profile(profile_id="p2")
    profile.sources.set_config(config(provider, mode="single"))
    profile.sources.fallback_policy = "strict"
    scanner = Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scan.log",
        source_client=failing,
        on_event=events.append,
    )
    with pytest.raises(RuntimeError, match="fallback"):
        scanner.scan_stage1()
    assert captured == []  # Stage 1 never ran
    assert "source_fallback_refused" in [event["event"] for event in events]


def test_require_complete_policy_refuses_a_partial_merge(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    good = tmp_path / "good.txt"
    good.write_text("10.2.0.0/24\n", encoding="utf-8")
    missing = tmp_path / "missing.txt"
    events: list[dict] = []
    profile = Profile()
    profile.sources.set_config(
        config(file_spec("good", good), file_spec("missing", missing), mode="merge")
    )
    profile.sources.partial_policy = "require_complete"
    scanner = Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scan.log",
        sources_root=tmp_path / "store",
        on_event=events.append,
    )
    with pytest.raises(RuntimeError, match="complete"):
        scanner.scan_stage1()
    assert captured == []
    assert "source_partial_refused" in [event["event"] for event in events]


def test_disable_a_provider_and_the_next_merge_uses_only_the_rest(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    first = tmp_path / "first.txt"
    first.write_text("10.10.0.0/24\n", encoding="utf-8")
    second = tmp_path / "second.txt"
    second.write_text("10.11.0.0/24\n", encoding="utf-8")
    profile = Profile()
    profile.sources.set_config(
        config(file_spec("first", first), file_spec("second", second), mode="merge")
    )
    scanner = Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scan.log",
        sources_root=tmp_path / "store",
    )
    scanner.scan_stage1()
    assert set(captured[0]["data"].splitlines()) == {
        b"10.10.0.0/24",
        b"10.11.0.0/24",
    }

    manager = SourceManager(
        ProfileSourceRepository(profile, None, fallback=None), root=tmp_path / "store"
    )
    manager.set_enabled("second", False)
    assert manager.config().active_ids == ("first",)
    scanner.scan_stage1()
    assert captured[1]["data"] == b"10.10.0.0/24\n"


def test_merge_offline_uses_stored_copies_without_http(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    one = url_spec("one")
    two = url_spec("two")
    root = tmp_path / "store"
    for spec, cidr in ((one, "10.12.0.0/24"), (two, "10.13.0.0/24")):
        paths = provider_paths(spec, root=root)
        paths.directory.mkdir(parents=True)
        paths.active.write_text(cidr + "\n", encoding="utf-8")

    def forbidden(*_args):
        raise AssertionError("offline merge must not use HTTP")

    profile = Profile()
    profile.sources.set_config(config(one, two, mode="merge"))
    profile.sources.offline = True
    scanner = Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scan.log",
        sources_root=root,
        source_client=forbidden,
    )
    scanner.scan_stage1()
    assert set(captured[0]["data"].splitlines()) == {
        b"10.12.0.0/24",
        b"10.13.0.0/24",
    }
    assert scanner.report["sources"]["offline"] is True


def test_a_scan_records_merge_completed_in_history(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    data = tmp_path / "list.txt"
    data.write_text("10.14.0.0/24\n", encoding="utf-8")
    history = SourceHistory(tmp_path / "history.jsonl")
    profile = Profile()
    profile.sources.set_config(config(file_spec("local", data), mode="single"))
    scanner = Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scan.log",
        sources_root=tmp_path / "store",
        source_history=history,
    )
    scanner.scan_stage1()
    entries = history.entries()
    assert entries[-1]["action"] == "merge_completed"
    assert entries[-1]["providers"] == 1
    assert len(entries[-1]["sha256"]) == 64
    assert all(char in "0123456789abcdef" for char in entries[-1]["sha256"])


def test_explicit_offline_false_overrides_the_profile_preference(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    provider = url_spec("alpha")
    calls: list[str] = []

    def client(url, headers, timeout):
        calls.append(url)
        return HttpResponse(status=200, body=b"10.8.0.0/24\n", url=url, headers={})

    profile = Profile()
    profile.sources.set_config(config(provider, mode="single"))
    profile.sources.offline = True
    scanner = Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scan.log",
        source_client=client,
        sources_root=tmp_path / "store",
    )
    scanner.scan_stage1(offline=False)
    assert calls == ["https://example.test/alpha.txt"]
    assert scanner.report["sources"]["offline"] is False
