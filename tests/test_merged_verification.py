"""Strict validation of the stored merge generation (``verify_merged``).

Every case builds a real generation on a temporary directory, then spoils one
property of ``manifest.json`` or of the pair on disk.  No network, no scanning,
no Xray and no VPS: only ``tmp_path`` and the merge engine itself.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cfpicker.sources import (
    ResolvedProviderSource,
    merge_sources,
    merged_paths,
    save_merged_result,
    verify_merged,
)
from cfpicker.stage1 import parse_networks

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
CHECKED_AT = "2026-01-01T00:00:00+00:00"

REQUIRED_FIELDS = (
    "schema_version",
    "generated_at",
    "result",
    "complete",
    "active_sha256",
    "bytes",
    "unique_prefixes",
    "source_count",
    "error_count",
    "sources",
    "provenance",
    "errors",
)

SOURCE_FIELDS = (
    "provider_id",
    "kind",
    "sha256",
    "sha_verified",
    "prefixes",
    "version",
    "stale",
    "status",
    "fallback",
)


# --------------------------------------------------------------------- helpers
def _write(directory: Path, name: str, lines: list[str]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return path


def _resolved(path: Path, provider_id: str, version: str | None = "v1") -> ResolvedProviderSource:
    data = path.read_bytes()
    return ResolvedProviderSource(
        provider_id=provider_id,
        kind="file",
        path=path,
        sha256=hashlib.sha256(data).hexdigest(),
        prefixes=len(parse_networks(path)),
        bytes=len(data),
        version=version,
        checked_at=CHECKED_AT,
    )


def generation(tmp_path: Path, *, partial: bool = False):
    """A real, correctly stored generation (complete unless ``partial``)."""
    a_path = _write(
        tmp_path / "_inputs", "a.txt", ["192.0.2.0/24", "198.51.100.0/24"]
    )
    b_path = _write(tmp_path / "_inputs", "b.txt", ["192.0.2.0/24"])
    sources = [_resolved(a_path, "src:a"), _resolved(b_path, "src:b")]
    if partial:
        broken = _write(tmp_path / "_inputs", "broken.txt", ["# only comments"])
        sources.append(_resolved(broken, "src:broken"))
    paths = merged_paths(tmp_path / "app")
    save_merged_result(merge_sources(sources, now=NOW), paths=paths)
    return paths


def load(paths) -> dict:
    return json.loads(paths.manifest.read_text(encoding="utf-8"))


def store(paths, manifest: dict) -> None:
    paths.manifest.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def verify_spoiled(paths, spoil) -> object:
    """Apply ``spoil(manifest)`` and verify the rewritten pair."""
    manifest = load(paths)
    spoil(manifest)
    store(paths, manifest)
    return verify_merged(paths)


def joined(problems) -> str:
    return " | ".join(problems)


# 1 ---------------------------------------------------------------------------
def test_valid_complete_generation_is_accepted(tmp_path):
    paths = generation(tmp_path)

    verification = verify_merged(paths)

    assert verification.ok is True
    assert verification.reason == "consistent"
    assert verification.result == "complete"
    assert verification.complete is True
    assert verification.problems == ()
    assert verification.pending is False
    assert verification.active_sha256 == hashlib.sha256(paths.active.read_bytes()).hexdigest()
    assert verification.manifest_sha256 == verification.active_sha256


# 2 ---------------------------------------------------------------------------
def test_valid_partial_generation_is_consistent_but_not_complete(tmp_path):
    paths = generation(tmp_path, partial=True)

    verification = verify_merged(paths)

    # The pair itself is intact: only the generation is incomplete.
    assert verification.ok is True
    assert verification.reason == "consistent"
    assert verification.result == "partial"
    assert verification.complete is False
    assert verification.problems == ()
    manifest = load(paths)
    assert manifest["complete"] is False
    assert manifest["error_count"] == 1
    assert manifest["errors"][0]["provider_id"] == "src:broken"


# 3 ---------------------------------------------------------------------------
def test_manifest_with_only_active_sha256_is_rejected(tmp_path):
    paths = generation(tmp_path)
    store(paths, {"active_sha256": load(paths)["active_sha256"]})

    verification = verify_merged(paths)

    assert verification.ok is False
    text = joined(verification.problems)
    for field in REQUIRED_FIELDS:
        if field == "active_sha256":
            continue
        assert field in text, (field, verification.problems)
    assert verification.complete is None
    assert verification.result is None


# 4 ---------------------------------------------------------------------------
@pytest.mark.parametrize("version", [0, 2, 99, "1", None, True])
def test_unknown_schema_version_is_rejected(tmp_path, version):
    verification = verify_spoiled(
        generation(tmp_path), lambda manifest: manifest.__setitem__("schema_version", version)
    )

    assert verification.ok is False
    assert any("schema_version" in problem for problem in verification.problems)


# 5 ---------------------------------------------------------------------------
@pytest.mark.parametrize("field", REQUIRED_FIELDS)
def test_missing_top_level_field_is_rejected(tmp_path, field):
    verification = verify_spoiled(generation(tmp_path), lambda manifest: manifest.pop(field))

    assert verification.ok is False
    assert any(field in problem for problem in verification.problems), verification.problems


@pytest.mark.parametrize("field", SOURCE_FIELDS)
def test_missing_source_field_is_rejected(tmp_path, field):
    verification = verify_spoiled(
        generation(tmp_path), lambda manifest: manifest["sources"][0].pop(field)
    )

    assert verification.ok is False
    assert any(field in problem for problem in verification.problems), verification.problems


# 6 ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "field,value",
    [
        ("schema_version", "1"),
        ("generated_at", 20260101),
        ("generated_at", "not-a-timestamp"),
        ("result", 1),
        ("result", "done"),
        ("complete", "yes"),
        ("complete", 0),
        ("active_sha256", "abc"),
        ("active_sha256", "A" * 64),
        ("bytes", "123"),
        ("bytes", -1),
        ("unique_prefixes", True),
        ("unique_prefixes", -2),
        ("source_count", 1.0),
        ("error_count", -1),
        ("sources", {}),
        ("provenance", []),
        ("errors", {}),
    ],
)
def test_wrong_field_types_are_rejected(tmp_path, field, value):
    verification = verify_spoiled(
        generation(tmp_path), lambda manifest: manifest.__setitem__(field, value)
    )

    assert verification.ok is False
    assert any(field in problem for problem in verification.problems), (
        field,
        verification.problems,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("kind", "api"),
        ("sha256", "not-a-digest"),
        ("sha_verified", "yes"),
        ("prefixes", -1),
        ("prefixes", True),
        ("version", 7),
        ("stale", "no"),
        ("status", ""),
        ("fallback", 1),
        ("provider_id", "Bad Id"),
    ],
)
def test_wrong_source_entry_values_are_rejected(tmp_path, field, value):
    verification = verify_spoiled(
        generation(tmp_path),
        lambda manifest: manifest["sources"][0].__setitem__(field, value),
    )

    assert verification.ok is False
    assert any(field in problem for problem in verification.problems), (
        field,
        verification.problems,
    )


# 7 ---------------------------------------------------------------------------
def test_wrong_bytes_is_rejected(tmp_path):
    verification = verify_spoiled(
        generation(tmp_path), lambda manifest: manifest.__setitem__("bytes", manifest["bytes"] + 1)
    )

    assert verification.ok is False
    assert any(problem.startswith("bytes is ") for problem in verification.problems)


# 8 ---------------------------------------------------------------------------
def test_wrong_unique_prefixes_is_rejected(tmp_path):
    verification = verify_spoiled(
        generation(tmp_path),
        lambda manifest: manifest.__setitem__(
            "unique_prefixes", manifest["unique_prefixes"] + 1
        ),
    )

    assert verification.ok is False
    assert any("unique_prefixes is " in problem for problem in verification.problems)


# 9 ---------------------------------------------------------------------------
def test_false_cidr_in_provenance_is_rejected(tmp_path):
    verification = verify_spoiled(
        generation(tmp_path),
        lambda manifest: manifest["provenance"].__setitem__("203.0.113.0/24", ["src:a"]),
    )

    assert verification.ok is False
    assert any("not in active.txt" in problem for problem in verification.problems)


def test_non_canonical_provenance_key_is_rejected(tmp_path):
    def spoil(manifest):
        manifest["provenance"]["203.0.113.7/24"] = ["src:a"]

    verification = verify_spoiled(generation(tmp_path), spoil)

    assert verification.ok is False
    assert any("is not a canonical" in problem for problem in verification.problems)


# 10 --------------------------------------------------------------------------
def test_missing_provenance_entry_is_rejected(tmp_path):
    verification = verify_spoiled(
        generation(tmp_path),
        lambda manifest: manifest["provenance"].pop("192.0.2.0/24"),
    )

    assert verification.ok is False
    assert any(
        "provenance has no entry for 192.0.2.0/24" in problem
        for problem in verification.problems
    )


# 11 --------------------------------------------------------------------------
def test_provenance_referencing_unknown_provider_is_rejected(tmp_path):
    verification = verify_spoiled(
        generation(tmp_path),
        lambda manifest: manifest["provenance"].__setitem__("192.0.2.0/24", ["src:ghost"]),
    )

    assert verification.ok is False
    assert any("unknown provider" in problem for problem in verification.problems)


# 12 --------------------------------------------------------------------------
def test_duplicate_provider_in_provenance_is_rejected(tmp_path):
    verification = verify_spoiled(
        generation(tmp_path),
        lambda manifest: manifest["provenance"].__setitem__(
            "192.0.2.0/24", ["src:a", "src:a"]
        ),
    )

    assert verification.ok is False
    assert any("lists 'src:a' twice" in problem for problem in verification.problems)


def test_duplicate_source_entry_is_rejected(tmp_path):
    verification = verify_spoiled(
        generation(tmp_path),
        lambda manifest: manifest["sources"].append(dict(manifest["sources"][0])),
    )

    assert verification.ok is False
    assert any("is duplicated" in problem for problem in verification.problems)


# 13 --------------------------------------------------------------------------
def test_source_count_disagreeing_with_sources_is_rejected(tmp_path):
    verification = verify_spoiled(
        generation(tmp_path), lambda manifest: manifest.__setitem__("source_count", 5)
    )

    assert verification.ok is False
    assert any("source_count is 5" in problem for problem in verification.problems)


# 14 --------------------------------------------------------------------------
def test_error_count_disagreeing_with_errors_is_rejected(tmp_path):
    verification = verify_spoiled(
        generation(tmp_path), lambda manifest: manifest.__setitem__("error_count", 3)
    )

    assert verification.ok is False
    assert any("error_count is 3" in problem for problem in verification.problems)


# 15 --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "result,complete",
    [("partial", True), ("complete", False)],
)
def test_result_contradicting_complete_is_rejected(tmp_path, result, complete):
    def spoil(manifest):
        manifest["result"] = result
        manifest["complete"] = complete

    verification = verify_spoiled(generation(tmp_path), spoil)

    assert verification.ok is False
    assert any("contradicts" in problem for problem in verification.problems)


# 16 --------------------------------------------------------------------------
def test_partial_result_without_errors_is_rejected(tmp_path):
    def spoil(manifest):
        manifest["result"] = "partial"
        manifest["complete"] = False
        manifest["errors"] = []
        manifest["error_count"] = 0

    verification = verify_spoiled(generation(tmp_path), spoil)

    assert verification.ok is False
    assert any(
        "must explain what is missing" in problem for problem in verification.problems
    )


def test_complete_result_with_errors_is_rejected(tmp_path):
    def spoil(manifest):
        manifest["errors"] = [
            {"provider_id": "src:ghost", "reason": "missing", "detail": ""}
        ]
        manifest["error_count"] = 1

    verification = verify_spoiled(generation(tmp_path), spoil)

    assert verification.ok is False
    assert any(
        "must not list source errors" in problem for problem in verification.problems
    )


# 17 --------------------------------------------------------------------------
def test_active_file_not_matching_manifest_sha_is_rejected(tmp_path):
    paths = generation(tmp_path)
    paths.active.write_bytes(paths.active.read_bytes() + b"233.252.0.0/24\n")

    verification = verify_merged(paths)

    assert verification.ok is False
    assert any("does not match manifest.active_sha256" in problem for problem in verification.problems)
    assert verification.active_sha256 == hashlib.sha256(paths.active.read_bytes()).hexdigest()
    assert verification.manifest_sha256 == load(paths)["active_sha256"]


def test_tampered_manifest_sha_is_reported_first(tmp_path):
    verification = verify_spoiled(
        generation(tmp_path),
        lambda manifest: manifest.__setitem__("active_sha256", "0" * 64),
    )

    assert verification.ok is False
    assert verification.reason == "active.txt does not match manifest.active_sha256"


# 18 --------------------------------------------------------------------------
def test_missing_active_file_is_reported(tmp_path):
    paths = generation(tmp_path)
    paths.active.unlink()

    verification = verify_merged(paths)

    assert verification.ok is False
    assert verification.reason == "missing active.txt"
    assert verification.manifest is None


def test_missing_manifest_is_reported(tmp_path):
    paths = generation(tmp_path)
    paths.manifest.unlink()

    verification = verify_merged(paths)

    assert verification.ok is False
    assert verification.reason == "missing manifest.json"
    assert verification.manifest is None


def test_unparsable_manifest_is_reported(tmp_path):
    paths = generation(tmp_path)
    paths.manifest.write_text("{ not json", encoding="utf-8")

    verification = verify_merged(paths)

    assert verification.ok is False
    assert verification.reason == "manifest is missing or not valid JSON"


# 19 --------------------------------------------------------------------------
def test_pending_marker_is_reported_but_not_damage(tmp_path):
    paths = generation(tmp_path)
    paths.journal.write_text("{}\n", encoding="utf-8")

    verification = verify_merged(paths)

    assert verification.ok is True
    assert verification.pending is True
    assert paths.journal.exists()  # verify_merged never removes it


def test_pending_marker_is_exposed_on_failure_too(tmp_path):
    paths = generation(tmp_path)
    paths.journal.write_text("{}\n", encoding="utf-8")
    paths.manifest.write_text("{ not json", encoding="utf-8")

    verification = verify_merged(paths)

    assert verification.ok is False
    assert verification.pending is True
    assert paths.journal.exists()


# 20 --------------------------------------------------------------------------
def test_active_txt_is_read_exactly_once(tmp_path, monkeypatch):
    paths = generation(tmp_path)
    target = paths.active

    original_read_bytes = Path.read_bytes
    reads: list[Path] = []

    def counting_read_bytes(self: Path) -> bytes:
        if Path(self) == Path(target):
            reads.append(Path(self))
        return original_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", counting_read_bytes)

    verification = verify_merged(paths)

    assert verification.ok is True
    assert len(reads) == 1


def test_active_txt_is_read_once_even_when_the_manifest_is_wrong(tmp_path, monkeypatch):
    paths = generation(tmp_path)
    manifest = load(paths)
    manifest["unique_prefixes"] = 99
    store(paths, manifest)
    target = paths.active

    original_read_bytes = Path.read_bytes
    reads: list[Path] = []

    def counting_read_bytes(self: Path) -> bytes:
        if Path(self) == Path(target):
            reads.append(Path(self))
        return original_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", counting_read_bytes)

    verification = verify_merged(paths)

    assert verification.ok is False
    assert len(reads) == 1
