"""Transactional source publication: policy refusal happens before publish."""

from __future__ import annotations

from pathlib import Path

import pytest

from cfpicker import runner as runner_module
from cfpicker.config import Profile
from cfpicker.runner import Scanner
from cfpicker.sources.merge import MergeSaveError, merged_paths, verify_merged
from cfpicker.sources.registry import SourcesConfig
from cfpicker.sources.spec import SourceSpec
from cfpicker.sources.store import provider_paths
from cfpicker.stage1 import Stage1Outcome, inspect_source, parse_networks
from cfpicker.stage1_sources import prepare_stage1_source


def file_spec(source_id: str, path: Path) -> SourceSpec:
    return SourceSpec(
        id=source_id, type="file", title=source_id, path=str(path), min_prefixes=1
    )


def url_spec(source_id: str) -> SourceSpec:
    return SourceSpec(
        id=source_id,
        type="url",
        title=source_id,
        url=f"https://example.test/{source_id}.txt",
        min_prefixes=1,
        ttl_hours=24,
    )


def config(*specs: SourceSpec, mode: str = "single") -> SourcesConfig:
    return SourcesConfig(
        mode=mode,
        active_ids=tuple(item.id for item in specs),
        sources=tuple(specs),
    )


def publish_initial(root: Path, source: Path) -> str:
    source.write_text("10.20.0.0/24\n", encoding="utf-8")
    prepare_stage1_source(
        config(file_spec("initial", source)),
        root=root,
        client=None,
    )
    verification = verify_merged(merged_paths(root))
    assert verification.ok
    return str(verification.active_sha256)


def install_stage1(monkeypatch, captured: list[dict]) -> None:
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


def scanner(tmp_path: Path, profile: Profile, root: Path, client) -> Scanner:
    return Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scan.log",
        source_client=client,
        sources_root=root,
    )


def test_strict_fallback_refusal_leaves_the_active_generation_untouched(
    tmp_path, monkeypatch
):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    root = tmp_path / "store"
    before = publish_initial(root, tmp_path / "initial.txt")

    provider = url_spec("alpha")
    paths = provider_paths(provider, root=root)
    paths.directory.mkdir(parents=True)
    paths.backup.write_text("10.30.0.0/24\n", encoding="utf-8")

    def failing(*_args):
        from cfpicker.source_update import HttpFetchError

        raise HttpFetchError("HTTP 503", status=503)

    profile = Profile()
    profile.sources.set_config(config(provider))
    profile.sources.fallback_policy = "strict"
    with pytest.raises(RuntimeError, match="fallback"):
        scanner(tmp_path, profile, root, failing).scan_stage1()

    after = verify_merged(merged_paths(root))
    assert after.ok
    assert str(after.active_sha256) == before
    assert (after.manifest or {}).get("unique_prefixes") == 1
    assert captured == []
    assert not merged_paths(root).previous_active.exists() or (
        merged_paths(root).previous_active.read_text(encoding="utf-8")
        == "10.20.0.0/24\n"
    )


def test_require_complete_refusal_leaves_the_active_generation_untouched(
    tmp_path, monkeypatch
):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    root = tmp_path / "store"
    before = publish_initial(root, tmp_path / "initial.txt")

    good = tmp_path / "good.txt"
    good.write_text("10.40.0.0/24\n", encoding="utf-8")
    profile = Profile()
    profile.sources.set_config(
        config(file_spec("good", good), file_spec("missing", tmp_path / "nope.txt"), mode="merge")
    )
    profile.sources.partial_policy = "require_complete"
    with pytest.raises(RuntimeError, match="complete"):
        scanner(tmp_path, profile, root, None).scan_stage1()

    after = verify_merged(merged_paths(root))
    assert str(after.active_sha256) == before
    assert (after.manifest or {}).get("unique_prefixes") == 1
    assert captured == []


def test_auto_fallback_publishes_the_backup_and_says_so(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    root = tmp_path / "store"
    provider = url_spec("alpha")
    paths = provider_paths(provider, root=root)
    paths.directory.mkdir(parents=True)
    paths.backup.write_text("10.50.0.0/24\n", encoding="utf-8")

    def failing(*_args):
        from cfpicker.source_update import HttpFetchError

        raise HttpFetchError("HTTP 503", status=503)

    profile = Profile()
    profile.sources.set_config(config(provider))
    profile.sources.fallback_policy = "auto"
    run = scanner(tmp_path, profile, root, failing)
    run.scan_stage1()

    assert captured and captured[0]["data"] == b"10.50.0.0/24\n"
    assert run.report["sources"]["partial"] is False
    assert run.report["sources"]["providers"][0]["fallback"] is True
    verification = verify_merged(merged_paths(root))
    assert verification.ok


def test_a_candidate_that_fails_integrity_validation_is_never_published(
    tmp_path, monkeypatch
):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    root = tmp_path / "store"
    before = publish_initial(root, tmp_path / "initial.txt")

    good = tmp_path / "good.txt"
    good.write_text("10.61.0.0/24\n", encoding="utf-8")
    profile = Profile()
    profile.sources.set_config(config(file_spec("good", good)))

    import cfpicker.stage1_sources as module

    # Simulate a candidate whose bytes no longer parse back to the reported
    # prefix count; it must be rejected before publication.
    monkeypatch.setattr(module, "parse_networks_bytes", lambda _data: [])
    with pytest.raises(RuntimeError, match="could not be published"):
        scanner(tmp_path, profile, root, None).scan_stage1()
    assert str(verify_merged(merged_paths(root)).active_sha256) == before
    assert captured == []


def test_a_candidate_write_failure_does_not_replace_the_active_generation(
    tmp_path, monkeypatch
):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    root = tmp_path / "store"
    before = publish_initial(root, tmp_path / "initial.txt")

    good = tmp_path / "good.txt"
    good.write_text("10.60.0.0/24\n", encoding="utf-8")
    profile = Profile()
    profile.sources.set_config(config(file_spec("good", good)))

    def broken_save(*_args, **_kwargs):
        raise MergeSaveError("disk full while writing candidate")

    monkeypatch.setattr(
        "cfpicker.stage1_sources.save_merged_result", broken_save
    )
    with pytest.raises(RuntimeError, match="could not be published"):
        scanner(tmp_path, profile, root, None).scan_stage1()

    after = verify_merged(merged_paths(root))
    assert after.ok
    assert str(after.active_sha256) == before
    assert (after.manifest or {}).get("unique_prefixes") == 1
    assert captured == []


def test_a_failed_after_publish_snapshot_still_leaves_a_valid_generation(
    tmp_path, monkeypatch
):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    root = tmp_path / "store"
    before = publish_initial(root, tmp_path / "initial.txt")

    good = tmp_path / "good.txt"
    good.write_text("10.70.0.0/24\n", encoding="utf-8")
    profile = Profile()
    profile.sources.set_config(config(file_spec("good", good)))

    def broken_snapshot(*_args, **_kwargs):
        raise OSError("snapshot target is gone")

    monkeypatch.setattr("cfpicker.stage1_sources._publish_snapshot", broken_snapshot)
    run = scanner(tmp_path, profile, root, None)
    with pytest.raises(OSError, match="snapshot"):
        run.scan_stage1()

    # Publication completed before the per-run snapshot failed; the generation
    # must still verify and must not be mistaken for a half-written one.
    after = verify_merged(merged_paths(root))
    assert after.ok
    assert str(after.active_sha256) != before
    assert (after.manifest or {}).get("unique_prefixes") == 1
    assert captured == []
    assert run.report.get("sources") is None
