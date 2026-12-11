"""Merge engine: deterministic union of provider prefix files with provenance.

Everything runs on temporary files: no HTTP client, no scanning, no provider
directory is written to.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import socket
from pathlib import Path

import pytest

from cfpicker import source_update as source_update_module
from cfpicker.sources import merge as merge_module
from cfpicker.sources import (
    MergeSaveError,
    MergeUnavailableError,
    MergedPrefix,
    ResolvedProviderSource,
    load_merged_manifest,
    merge_and_save,
    merge_sources,
    merged_paths,
    recover_merged,
    save_merged_result,
    verify_merged,
)
from cfpicker.stage1 import parse_networks, parse_networks_bytes

NOW = "2026-01-01T00:00:00+00:00"


# --------------------------------------------------------------------- helpers
def write_list(directory: Path, name: str, lines: list[str]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return path


def resolved(
    path: Path,
    provider_id: str,
    *,
    kind: str = "file",
    stale: bool = False,
    status: str = "ok",
    version: str | None = "v1",
) -> ResolvedProviderSource:
    """A ResolvedProviderSource pointing at a local file (no network involved)."""
    data = path.read_bytes()
    return ResolvedProviderSource(
        provider_id=provider_id,
        kind=kind,
        path=path,
        sha256=hashlib.sha256(data).hexdigest(),
        prefixes=len(parse_networks(path)),
        bytes=len(data),
        version=version,
        checked_at=NOW,
        stale=stale,
        status=status,
    )


def source_file(tmp_path: Path, provider_id: str, lines: list[str]) -> ResolvedProviderSource:
    safe = provider_id.replace(":", "_")
    return resolved(write_list(tmp_path / "_inputs", f"{safe}.txt", lines), provider_id)


def cidrs(result) -> list[str]:
    return [prefix.cidr for prefix in result.prefixes]


def provenance(result) -> dict[str, list[str]]:
    return {prefix.cidr: list(prefix.providers) for prefix in result.prefixes}


# 1 ---------------------------------------------------------------------------
def test_two_sources_are_merged(tmp_path):
    # The Stage 1 parser accepts /16../24 only, so the example's "narrower mask"
    # is expressed with /23 here instead of /25.
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24", "198.51.100.0/24"])
    b = source_file(tmp_path, "src:b", ["192.0.2.0/24", "192.0.2.0/23"])

    result = merge_sources([a, b])

    assert cidrs(result) == ["192.0.2.0/23", "192.0.2.0/24", "198.51.100.0/24"]
    assert provenance(result) == {
        "192.0.2.0/23": ["src:b"],
        "192.0.2.0/24": ["src:a", "src:b"],
        "198.51.100.0/24": ["src:a"],
    }
    assert result.unique_prefixes == 3
    assert result.source_count == 2
    assert result.complete is True
    assert result.partial is False
    assert result.errors == ()


# 2 ---------------------------------------------------------------------------
def test_three_or_more_sources_are_merged(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24", "198.51.100.0/24"])
    b = source_file(tmp_path, "src:b", ["198.51.100.0/24", "203.0.113.0/24"])
    c = source_file(tmp_path, "src:c", ["203.0.113.0/24", "192.0.2.0/24"])
    d = source_file(tmp_path, "src:d", ["233.252.0.0/24"])

    result = merge_sources([a, b, c, d])

    assert cidrs(result) == [
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "233.252.0.0/24",
    ]
    assert provenance(result) == {
        "192.0.2.0/24": ["src:a", "src:c"],
        "198.51.100.0/24": ["src:a", "src:b"],
        "203.0.113.0/24": ["src:b", "src:c"],
        "233.252.0.0/24": ["src:d"],
    }
    assert result.source_count == 4
    assert result.complete is True


# 3 ---------------------------------------------------------------------------
def test_duplicates_inside_one_source_are_removed(tmp_path):
    a = source_file(
        tmp_path,
        "src:a",
        ["192.0.2.0/24", "192.0.2.0/24", "192.0.2.7/24", "198.51.100.0/24"],
    )

    result = merge_sources([a])

    assert cidrs(result) == ["192.0.2.0/24", "198.51.100.0/24"]
    assert all(prefix.providers == ("src:a",) for prefix in result.prefixes)
    # The manifest reports the de-duplicated count, not the raw line count.
    assert result.providers[0].prefixes == 2


# 4 ---------------------------------------------------------------------------
def test_duplicates_between_sources_are_removed(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    b = source_file(tmp_path, "src:b", ["192.0.2.0/24"])
    c = source_file(tmp_path, "src:c", ["192.0.2.0/24"])

    result = merge_sources([a, b, c])

    assert len(result.prefixes) == 1
    assert result.prefixes[0].providers == ("src:a", "src:b", "src:c")


# 5 ---------------------------------------------------------------------------
def test_provenance_lists_every_provider_sorted(tmp_path):
    a = source_file(tmp_path, "src:zeta", ["192.0.2.0/24"])
    b = source_file(tmp_path, "src:alpha", ["192.0.2.0/24"])
    c = source_file(tmp_path, "src:middle", ["192.0.2.0/24", "198.51.100.0/24"])

    result = merge_sources([a, b, c])

    assert result.providers_for("192.0.2.0/24") == ("src:alpha", "src:middle", "src:zeta")
    assert result.providers_for("198.51.100.0/24") == ("src:middle",)
    assert all(isinstance(prefix, MergedPrefix) for prefix in result.prefixes)
    with pytest.raises(KeyError):
        result.providers_for("203.0.113.0/24")


# 6 ---------------------------------------------------------------------------
def test_overlapping_prefixes_with_different_masks_are_kept(tmp_path):
    a = source_file(tmp_path, "src:a", ["10.0.0.0/16"])
    b = source_file(tmp_path, "src:b", ["10.0.0.0/20", "10.0.0.0/24", "10.0.1.0/24"])

    result = merge_sources([a, b])

    assert cidrs(result) == ["10.0.0.0/16", "10.0.0.0/20", "10.0.0.0/24", "10.0.1.0/24"]
    assert provenance(result)["10.0.0.0/16"] == ["src:a"]
    assert provenance(result)["10.0.1.0/24"] == ["src:b"]
    assert result.unique_prefixes == 4


# 7 ---------------------------------------------------------------------------
def test_cidrs_are_normalised(tmp_path):
    a = source_file(tmp_path, "src:a", ["203.0.113.130/24", "10.20.30.77/20"])

    result = merge_sources([a])

    assert cidrs(result) == ["10.20.16.0/20", "203.0.113.0/24"]


# 8 ---------------------------------------------------------------------------
def test_output_order_is_numeric_address_then_prefix_length(tmp_path):
    a = source_file(
        tmp_path,
        "src:a",
        ["198.51.100.0/24", "9.0.0.0/24", "9.0.0.0/16", "9.0.0.0/23", "100.0.0.0/24"],
    )

    result = merge_sources([a])

    assert cidrs(result) == [
        "9.0.0.0/16",
        "9.0.0.0/23",
        "9.0.0.0/24",
        "100.0.0.0/24",
        "198.51.100.0/24",
    ]


# 9 ---------------------------------------------------------------------------
def test_result_does_not_depend_on_input_order(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24", "198.51.100.0/24"])
    b = source_file(tmp_path, "src:b", ["192.0.2.0/24", "192.0.2.0/25"])
    c = source_file(tmp_path, "src:c", ["203.0.113.0/24", "198.51.100.0/24"])

    results = [merge_sources(list(order)) for order in itertools.permutations([a, b, c])]

    first = results[0]
    for other in results[1:]:
        assert cidrs(other) == cidrs(first)
        assert provenance(other) == provenance(first)
        assert other.sha256 == first.sha256
        assert [info.to_dict() for info in other.providers] == [
            info.to_dict() for info in first.providers
        ]


# 10 --------------------------------------------------------------------------
def test_one_unreadable_source_does_not_stop_the_others(tmp_path):
    good = source_file(tmp_path, "src:good", ["192.0.2.0/24"])
    missing_path = tmp_path / "_inputs" / "gone.txt"
    missing = ResolvedProviderSource(
        provider_id="src:bad",
        kind="file",
        path=missing_path,
        sha256="0" * 64,
        prefixes=10,
        bytes=100,
        version=None,
        checked_at=NOW,
    )

    result = merge_sources([good, missing])

    assert cidrs(result) == ["192.0.2.0/24"]
    assert [error.provider_id for error in result.errors] == ["src:bad"]
    assert result.errors[0].reason == "missing"
    assert [info.provider_id for info in result.providers] == ["src:good"]


# 11 --------------------------------------------------------------------------
def test_partial_result_is_flagged(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    b = source_file(tmp_path, "src:b", ["198.51.100.0/24"])
    broken = write_list(tmp_path / "_inputs", "broken.txt", ["# only comments"])
    broken_source = resolved(broken, "src:broken")

    result = merge_sources([a, b, broken_source])

    assert result.partial is True
    assert result.complete is False
    assert result.unique_prefixes == 2
    assert [(error.provider_id, error.reason) for error in result.errors] == [
        ("src:broken", "no_prefixes")
    ]
    manifest = result.to_manifest()
    assert manifest["result"] == "partial"
    assert manifest["complete"] is False
    assert manifest["error_count"] == 1
    assert manifest["source_count"] == 2


# 12 --------------------------------------------------------------------------
def test_all_sources_unusable_raises(tmp_path):
    empty = write_list(tmp_path / "_inputs", "empty.txt", [])
    empty.write_text("   \n\n", encoding="utf-8")
    comments = write_list(tmp_path / "_inputs", "comments.txt", ["# nothing", "// nothing"])
    garbage = write_list(tmp_path / "_inputs", "garbage.txt", ["not-a-cidr", "300.1.2.3/24"])

    sources = [
        resolved(empty, "src:empty"),
        resolved(comments, "src:comments"),
        resolved(garbage, "src:garbage"),
    ]

    with pytest.raises(MergeUnavailableError) as exc:
        merge_sources(sources)

    assert exc.value.failures["src:empty"] == "empty"
    assert exc.value.failures["src:comments"] == "no_prefixes"
    assert exc.value.failures["src:garbage"] == "no_prefixes"
    assert "no usable provider source" in str(exc.value)


def test_no_sources_at_all_raises():
    with pytest.raises(MergeUnavailableError):
        merge_sources([])


# 13 --------------------------------------------------------------------------
def test_empty_union_raises_instead_of_returning_empty_success(tmp_path):
    # A file whose only entries fall outside the project's /16../24 range.
    out_of_range = write_list(tmp_path / "_inputs", "range.txt", ["10.0.0.0/8", "8.8.8.8/32"])
    source = resolved(out_of_range, "src:range")

    with pytest.raises(MergeUnavailableError):
        merge_sources([source])


# 14 --------------------------------------------------------------------------
def test_manifest_contents(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24", "198.51.100.0/24"])
    b = source_file(tmp_path, "src:b", ["192.0.2.0/24"])
    missing = ResolvedProviderSource(
        provider_id="src:missing",
        kind="url",
        path=tmp_path / "nope.txt",
        sha256="",
        prefixes=0,
        bytes=0,
        version=None,
        checked_at=NOW,
    )

    result = merge_sources([a, b, missing])
    manifest = result.to_manifest()

    assert manifest["schema_version"] == 1
    assert manifest["generated_at"] == result.generated_at
    assert manifest["result"] == "partial"
    assert manifest["unique_prefixes"] == 2
    assert manifest["source_count"] == 2
    assert manifest["error_count"] == 1
    assert manifest["active_sha256"] == result.sha256
    assert manifest["bytes"] == len(result.active_bytes)

    sources = {entry["provider_id"]: entry for entry in manifest["sources"]}
    assert sources["src:a"]["sha256"] == a.sha256
    assert sources["src:a"]["kind"] == "file"
    assert sources["src:a"]["prefixes"] == 2
    assert sources["src:a"]["version"] == "v1"
    assert sources["src:a"]["stale"] is False
    assert sources["src:b"]["sha256"] == b.sha256

    assert manifest["provenance"] == {
        "192.0.2.0/24": ["src:a", "src:b"],
        "198.51.100.0/24": ["src:a"],
    }
    assert manifest["errors"] == [
        {"provider_id": "src:missing", "reason": "missing", "detail": ""}
    ]
    # No local paths, tokens or UUIDs leak into the manifest.
    serialised = json.dumps(manifest)
    assert str(tmp_path) not in serialised
    assert "token" not in serialised.lower()


# 15 --------------------------------------------------------------------------
def test_active_sha256_matches_written_file(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24", "198.51.100.0/24"])

    result = merge_and_save([a], root=tmp_path / "app")
    paths = merged_paths(tmp_path / "app")

    assert paths.active.read_bytes() == b"192.0.2.0/24\n198.51.100.0/24\n"
    assert hashlib.sha256(paths.active.read_bytes()).hexdigest() == result.sha256
    manifest = json.loads(paths.manifest.read_text(encoding="utf-8"))
    assert manifest["active_sha256"] == result.sha256


# 16 --------------------------------------------------------------------------
def test_provider_files_are_never_modified(tmp_path):
    a_path = write_list(tmp_path / "_inputs", "a.txt", ["192.0.2.0/24", "198.51.100.0/24"])
    b_path = write_list(tmp_path / "_inputs", "b.txt", ["192.0.2.0/24"])
    a, b = resolved(a_path, "src:a"), resolved(b_path, "src:b")
    before = {path: path.read_bytes() for path in (a_path, b_path)}
    listing_before = sorted(p.name for p in a_path.parent.iterdir())

    merge_and_save([a, b], root=tmp_path / "app")

    for path, payload in before.items():
        assert path.read_bytes() == payload
    assert sorted(p.name for p in a_path.parent.iterdir()) == listing_before
    assert not (a_path.parent / "active.txt").exists()


# 17 --------------------------------------------------------------------------
def test_save_writes_a_consistent_pair_atomically(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    paths = merged_paths(tmp_path / "app")

    save_merged_result(merge_sources([a]), paths=paths)

    assert paths.active.is_file()
    assert paths.manifest.is_file()
    assert not paths.journal.exists()
    assert not list(paths.directory.glob("*.tmp"))
    assert not list(paths.directory.glob(".*.tmp"))
    assert verify_merged(paths).ok is True
    assert verify_merged(paths).reason == "consistent"
    assert load_merged_manifest(paths)["source_count"] == 1

    # A second generation keeps the previous one for rollback and stays consistent.
    b = source_file(tmp_path, "src:b", ["198.51.100.0/24"])
    save_merged_result(merge_sources([a, b]), paths=paths)
    assert verify_merged(paths).ok is True
    assert paths.previous_active.read_text(encoding="utf-8") == "192.0.2.0/24\n"
    assert not paths.journal.exists()


# 18 --------------------------------------------------------------------------
def test_failed_manifest_replace_restores_previous_generation(tmp_path, monkeypatch):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    b = source_file(tmp_path, "src:b", ["198.51.100.0/24"])
    paths = merged_paths(tmp_path / "app")

    first = merge_sources([a], now=None)
    save_merged_result(first, paths=paths)
    active_before = paths.active.read_bytes()
    manifest_before = paths.manifest.read_bytes()

    original_replace = merge_module._replace
    state = {"failed": False}

    def failing_replace(source: Path, target: Path) -> None:
        if Path(target).name == "manifest.json" and not state["failed"]:
            state["failed"] = True
            raise OSError("simulated disk failure")
        original_replace(source, target)

    monkeypatch.setattr(merge_module, "_replace", failing_replace)

    second = merge_sources([a, b], now=None)
    with pytest.raises(MergeSaveError) as exc:
        save_merged_result(second, paths=paths)

    assert state["failed"] is True
    assert exc.value.rollback == "previous_generation_restored"
    assert exc.value.active_sha256 == second.sha256

    # The pair is back to the previous consistent generation.
    assert paths.active.read_bytes() == active_before
    assert paths.manifest.read_bytes() == manifest_before
    assert verify_merged(paths).ok is True
    assert not paths.journal.exists()
    assert not list(paths.directory.glob(".*.tmp"))

    monkeypatch.setattr(merge_module, "_replace", original_replace)
    save_merged_result(second, paths=paths)
    assert verify_merged(paths).ok is True
    assert paths.active.read_bytes() == second.active_bytes


def test_staging_failure_leaves_existing_generation_untouched(tmp_path, monkeypatch):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    b = source_file(tmp_path, "src:b", ["198.51.100.0/24"])
    paths = merged_paths(tmp_path / "app")

    save_merged_result(merge_sources([a]), paths=paths)
    active_before = paths.active.read_bytes()

    def broken_write(path: Path, data: bytes) -> None:
        raise OSError("simulated write failure")

    monkeypatch.setattr(merge_module, "_write_synced", broken_write)

    with pytest.raises(MergeSaveError):
        save_merged_result(merge_sources([a, b]), paths=paths)

    assert paths.active.read_bytes() == active_before
    assert verify_merged(paths).ok is True
    assert recover_merged(paths) == "consistent"


def test_recover_merged_restores_previous_generation(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    paths = merged_paths(tmp_path / "app")

    save_merged_result(merge_sources([a]), paths=paths)
    previous = paths.active.read_bytes()

    # Simulate an interrupted publish: active.txt moved, manifest lagging behind
    # and the previous generation still on disk.
    paths.previous_active.write_bytes(previous)
    paths.previous_manifest.write_bytes(paths.manifest.read_bytes())
    paths.active.write_bytes(b"198.51.100.0/24\n")
    paths.journal.write_text("{}\n", encoding="utf-8")

    assert verify_merged(paths).ok is False
    assert recover_merged(paths) == "restored"
    assert paths.active.read_bytes() == previous
    assert verify_merged(paths).ok is True
    assert not paths.journal.exists()


# 19 --------------------------------------------------------------------------
def test_repeated_merge_is_byte_identical(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24", "198.51.100.0/24"])
    b = source_file(tmp_path, "src:b", ["192.0.2.0/24"])

    first = merge_and_save([a, b], root=tmp_path / "app1")
    second = merge_and_save([b, a], root=tmp_path / "app2")

    assert first.sha256 == second.sha256
    assert first.active_bytes == second.active_bytes
    first_manifest = dict(first.to_manifest())
    second_manifest = dict(second.to_manifest())
    first_manifest.pop("generated_at")
    second_manifest.pop("generated_at")
    assert first_manifest == second_manifest


# 20 --------------------------------------------------------------------------
def test_merge_never_touches_the_network(tmp_path, monkeypatch):
    def explode(*args, **kwargs):  # pragma: no cover - only runs on failure
        raise AssertionError("merge engine must not use the network")

    monkeypatch.setattr(socket.socket, "connect", explode)
    monkeypatch.setattr(socket, "create_connection", explode)
    monkeypatch.setattr(source_update_module, "https_get", explode)

    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    b = source_file(tmp_path, "src:b", ["198.51.100.0/24"])

    result = merge_and_save([a, b], root=tmp_path / "app")

    assert result.unique_prefixes == 2
    assert verify_merged(root=tmp_path / "app").ok is True


# 21 --------------------------------------------------------------------------
def test_manifest_sha256_describes_the_parsed_bytes(tmp_path):
    path_a = write_list(tmp_path / "_inputs", "a.txt", ["192.0.2.0/24", "198.51.100.0/24"])
    a = resolved(path_a, "src:a")
    payload = path_a.read_bytes()

    result = merge_and_save([a], root=tmp_path / "app")
    manifest = json.loads(merged_paths(tmp_path / "app").manifest.read_text(encoding="utf-8"))

    entry = manifest["sources"][0]
    assert entry["sha256"] == hashlib.sha256(payload).hexdigest()
    assert entry["sha_verified"] is True
    assert entry["version"] == "v1"
    # The digest, the prefixes and the provenance all come from that snapshot.
    assert entry["prefixes"] == 2
    assert manifest["provenance"] == {
        "192.0.2.0/24": ["src:a"],
        "198.51.100.0/24": ["src:a"],
    }
    assert result.providers[0].sha256 == hashlib.sha256(payload).hexdigest()
    assert result.providers[0].sha_verified is True


# 22 --------------------------------------------------------------------------
def test_changed_source_is_rejected_as_source_changed(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    Path(a.path).write_text("203.0.113.0/24\n", encoding="utf-8")

    with pytest.raises(MergeUnavailableError) as exc:
        merge_sources([a])

    assert exc.value.failures == {"src:a": "source_changed"}


def test_changed_source_reason_is_reported_without_its_prefixes(tmp_path):
    a_path = write_list(tmp_path / "_inputs", "a.txt", ["192.0.2.0/24"])
    a = resolved(a_path, "src:a")
    b = source_file(tmp_path, "src:b", ["198.51.100.0/24"])
    a_path.write_text("203.0.113.0/24\n", encoding="utf-8")

    result = merge_sources([a, b])

    assert result.partial is True
    assert result.complete is False
    assert cidrs(result) == ["198.51.100.0/24"]
    assert "203.0.113.0/24" not in cidrs(result)
    assert [(error.provider_id, error.reason) for error in result.errors] == [
        ("src:a", "source_changed")
    ]
    assert "resolved" in result.errors[0].detail and "read" in result.errors[0].detail
    assert [info.provider_id for info in result.providers] == ["src:b"]
    # The rejected source is not listed with a version next to the new sha.
    assert result.to_manifest()["result"] == "partial"


# 23 --------------------------------------------------------------------------
def test_every_changed_source_raises_instead_of_merging_stale_data(tmp_path):
    a_path = write_list(tmp_path / "_inputs", "a.txt", ["192.0.2.0/24"])
    b_path = write_list(tmp_path / "_inputs", "b.txt", ["198.51.100.0/24"])
    a, b = resolved(a_path, "src:a"), resolved(b_path, "src:b")
    a_path.write_text("203.0.113.0/24\n", encoding="utf-8")
    b_path.write_text("233.252.0.0/24\n", encoding="utf-8")

    with pytest.raises(MergeUnavailableError) as exc:
        merge_sources([a, b])

    assert exc.value.failures == {"src:a": "source_changed", "src:b": "source_changed"}


# 24 --------------------------------------------------------------------------
def test_source_file_is_read_exactly_once(tmp_path, monkeypatch):
    a_path = write_list(tmp_path / "_inputs", "a.txt", ["192.0.2.0/24", "198.51.100.0/24"])
    a = resolved(a_path, "src:a")

    original_read_bytes = Path.read_bytes
    reads: list[Path] = []

    def counting_read_bytes(self: Path) -> bytes:
        if Path(self) == Path(a_path):
            reads.append(Path(self))
        return original_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", counting_read_bytes)

    result = merge_sources([a])

    assert len(reads) == 1
    assert result.providers[0].sha256 == a.sha256
    assert cidrs(result) == ["192.0.2.0/24", "198.51.100.0/24"]


def test_a_race_after_the_read_cannot_change_cidrs_or_sha(tmp_path, monkeypatch):
    a_path = write_list(tmp_path / "_inputs", "a.txt", ["192.0.2.0/24"])
    a = resolved(a_path, "src:a")
    snapshot = a_path.read_bytes()

    real_parse = merge_module.parse_networks_bytes

    def racing_parse(data: bytes):
        # The file is replaced on disk *between* the read and the parse; the
        # parser must still see the snapshot that was hashed.
        a_path.write_bytes(b"198.51.100.0/24\n")
        return real_parse(data)

    monkeypatch.setattr(merge_module, "parse_networks_bytes", racing_parse)

    result = merge_sources([a])

    assert cidrs(result) == ["192.0.2.0/24"]
    assert result.providers[0].sha256 == hashlib.sha256(snapshot).hexdigest()
    assert result.providers[0].sha_verified is True
    assert result.providers[0].prefixes == 1


# 25 --------------------------------------------------------------------------
def test_empty_resolved_sha_is_accepted_but_not_verified(tmp_path):
    a_path = write_list(tmp_path / "_inputs", "a.txt", ["192.0.2.0/24"])
    unverified = ResolvedProviderSource(
        provider_id="src:a",
        kind="file",
        path=a_path,
        sha256="",
        prefixes=1,
        bytes=len(a_path.read_bytes()),
        version="v1",
        checked_at=NOW,
    )

    result = merge_sources([unverified])

    assert cidrs(result) == ["192.0.2.0/24"]
    assert result.complete is True
    info = result.providers[0]
    assert info.sha_verified is False
    assert info.sha256 == hashlib.sha256(a_path.read_bytes()).hexdigest()
    # The version is kept as metadata, but the flag says it is unconfirmed.
    assert info.version == "v1"
    entry = result.to_manifest()["sources"][0]
    assert entry["sha_verified"] is False
    assert entry["sha256"] == hashlib.sha256(a_path.read_bytes()).hexdigest()


def test_whitespace_only_resolved_sha_is_also_unverified(tmp_path):
    a_path = write_list(tmp_path / "_inputs", "a.txt", ["192.0.2.0/24"])
    unverified = ResolvedProviderSource(
        provider_id="src:a",
        kind="file",
        path=a_path,
        sha256="   ",
        prefixes=1,
        bytes=len(a_path.read_bytes()),
        version=None,
        checked_at=NOW,
    )

    result = merge_sources([unverified])

    assert result.providers[0].sha_verified is False
    assert cidrs(result) == ["192.0.2.0/24"]


# 26 --------------------------------------------------------------------------
def test_parse_networks_bytes_matches_parse_networks(tmp_path):
    payload = (
        b"# full-line comment\n"
        b"// slash comment\n"
        b"; semicolon comment\n"
        b"192.0.2.0/24, 198.51.100.0/24\r\n"
        b"203.0.113.130/24 203.0.113.0/24\n"
        b"10.0.0.0/8\n"
        b"10.1.0.0/15\n"
        b"233.252.12.0/16\n"
        b"100.64.0.0/16 100.64.0.0/16\n"
        b"198.51.100.77/25\n"
        b"8.8.8.8/32\n"
        b"not-a-cidr\n"
        b"300.1.2.3/24\n"
        b"\xff\xfe broken bytes\n"
        b"\n"
    )
    path = tmp_path / "mixed.txt"
    path.write_bytes(payload)

    from_bytes = parse_networks_bytes(payload)
    from_path = parse_networks(path)

    assert from_bytes == from_path
    assert [str(network) for network in from_bytes] == [
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "233.252.0.0/16",
        "100.64.0.0/16",
    ]

    # Same snapshot through the merge engine: digest and CIDRs agree with the
    # parser's own view of those bytes.
    source = resolved(path, "src:mixed")
    result = merge_sources([source])
    # The merge only re-sorts; it must not add or lose a prefix.
    assert set(cidrs(result)) == {str(network) for network in from_bytes}
    assert cidrs(result) == [
        "100.64.0.0/16",
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "233.252.0.0/16",
    ]
    assert result.providers[0].sha256 == hashlib.sha256(payload).hexdigest()
