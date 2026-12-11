"""Generation manager: verify, restore, export and refusal of bad copies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cfpicker.generation_manager import GenerationError, GenerationManager
from cfpicker.source_history import SourceHistory
from cfpicker.sources.merge import (
    MergedPrefix,
    MergedProviderInfo,
    MergedSourceResult,
    merged_paths,
    save_merged_result,
    verify_merged,
)


def result(*cidrs: str, provider: str = "alpha") -> MergedSourceResult:
    return MergedSourceResult(
        prefixes=tuple(MergedPrefix(cidr=cidr, providers=(provider,)) for cidr in cidrs),
        providers=(
            MergedProviderInfo(
                provider_id=provider,
                kind="url",
                sha256="a" * 64,
                prefixes=len(cidrs),
            ),
        ),
        errors=(),
        generated_at="2026-01-01T00:00:00+00:00",
    )


def publish(root: Path, *cidrs: str, provider: str = "alpha") -> str:
    item = result(*cidrs, provider=provider)
    save_merged_result(item, paths=merged_paths(root))
    return item.sha256


def manager(tmp_path: Path, history=None) -> GenerationManager:
    return GenerationManager(root=tmp_path, history=history)


def test_status_and_backup_are_verified(tmp_path):
    first = publish(tmp_path, "10.0.0.0/24")
    second = publish(tmp_path, "10.0.1.0/24")
    status = manager(tmp_path).status()
    assert status["active"].ok and status["active"].sha256 == second
    assert status["backup"].ok and status["backup"].sha256 == first
    assert status["active"].prefixes == 1
    assert status["active"].complete is True


def test_restore_backup_publishes_the_previous_generation(tmp_path):
    first = publish(tmp_path, "10.0.0.0/24")
    publish(tmp_path, "10.0.1.0/24")
    history = SourceHistory(tmp_path / "history.jsonl")
    report = manager(tmp_path, history).restore("backup")
    assert report["ok"] is True
    assert report["sha256"] == first
    assert verify_merged(merged_paths(tmp_path)).active_sha256 == first
    assert history.entries()[-1]["action"] == "generation_restored"


def test_a_damaged_backup_is_refused_and_active_stays_intact(tmp_path):
    publish(tmp_path, "10.0.0.0/24")
    active_sha = publish(tmp_path, "10.0.1.0/24")
    paths = merged_paths(tmp_path)
    paths.previous_manifest.write_text("{not json", encoding="utf-8")
    history = SourceHistory(tmp_path / "history.jsonl")
    with pytest.raises(GenerationError):
        manager(tmp_path, history).restore("backup")
    assert verify_merged(paths).active_sha256 == active_sha
    assert history.entries()[-1]["action"] == "generation_verification_failed"


def test_verify_reports_a_missing_generation(tmp_path):
    report = manager(tmp_path).verify("active")
    assert report["ok"] is False
    assert "missing" in report["reason"]


def test_bundled_generation_can_be_restored(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "drunkleen_ipv4.txt").write_text(
        "10.5.0.0/24\n10.5.1.0/24\n", encoding="utf-8"
    )
    generator = GenerationManager(root=tmp_path, bundled_dir=bundle)
    assert generator.status()["bundled"].ok is True
    report = generator.restore("bundled")
    assert report["ok"] is True
    assert report["unique_prefixes"] == 2
    verification = verify_merged(merged_paths(tmp_path))
    assert verification.ok
    assert verification.active_sha256 == report["sha256"]


def test_export_writes_verified_prefixes_and_manifest(tmp_path):
    publish(tmp_path, "10.6.0.0/24")
    target = tmp_path / "export"
    report = manager(tmp_path).export("active", target)
    assert report["ok"] is True
    assert (target / "active.txt").read_text(encoding="utf-8") == "10.6.0.0/24\n"
    manifest = json.loads((target / "active.manifest.json").read_text(encoding="utf-8"))
    assert manifest["unique_prefixes"] == 1


def test_export_refuses_a_damaged_generation(tmp_path):
    publish(tmp_path, "10.7.0.0/24")
    merged_paths(tmp_path).active.write_text("broken\n", encoding="utf-8")
    with pytest.raises(GenerationError):
        manager(tmp_path).export("active", tmp_path / "export")


def test_manifest_and_provenance_are_exposed(tmp_path):
    publish(tmp_path, "10.8.0.0/24", provider="beta")
    generator = manager(tmp_path)
    manifest = generator.manifest()
    assert manifest and manifest["sources"][0]["provider_id"] == "beta"
    provenance = generator.provenance()
    assert provenance["sources"][0]["provider_id"] == "beta"
    assert provenance["complete"] is True
