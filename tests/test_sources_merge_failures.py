"""``merge_sources(failures=...)``: providers that never reached the merge.

A provider that cannot be resolved at all must still be visible in ``errors``
and in ``manifest.json``, and the generation that lost it must be ``partial`` -
never silently ``complete``.  Everything runs on temporary files.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from cfpicker.sources import (
    MergeError,
    MergeUnavailableError,
    MergedSourceResult,
    ResolvedProviderSource,
    load_merged_manifest,
    merge_and_save,
    merge_sources,
    merged_paths,
    save_merged_result,
    verify_merged,
)
from cfpicker.stage1 import parse_networks

NOW = "2026-01-01T00:00:00+00:00"


# --------------------------------------------------------------------- helpers
def write_list(directory: Path, name: str, lines: list[str]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return path


def resolved(path: Path, provider_id: str) -> ResolvedProviderSource:
    data = path.read_bytes()
    return ResolvedProviderSource(
        provider_id=provider_id,
        kind="url",
        path=path,
        sha256=hashlib.sha256(data).hexdigest(),
        prefixes=len(parse_networks(path)),
        bytes=len(data),
        version="sha256:x",
        checked_at=NOW,
        status="offline",
    )


def source_file(tmp_path: Path, provider_id: str, lines: list[str]) -> ResolvedProviderSource:
    safe = provider_id.replace(":", "_")
    return resolved(write_list(tmp_path / "_inputs", f"{safe}.txt", lines), provider_id)


def cidrs(result) -> list[str]:
    return [prefix.cidr for prefix in result.prefixes]


# 1 ---------------------------------------------------------------------------
def test_a_resolution_failure_becomes_a_source_error(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    b = source_file(tmp_path, "src:b", ["198.51.100.0/24"])

    result = merge_sources([a, b], failures={"src:c": "no usable local copy"})

    assert cidrs(result) == ["192.0.2.0/24", "198.51.100.0/24"]
    assert [info.provider_id for info in result.providers] == ["src:a", "src:b"]
    assert [(error.provider_id, error.reason) for error in result.errors] == [
        ("src:c", "no usable local copy")
    ]
    assert result.complete is False
    assert result.partial is True


def test_the_manifest_of_a_partial_merge_is_verifiable(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    paths = merged_paths(tmp_path)

    result = merge_sources([a], failures={"src:gone": "active: missing"})
    save_merged_result(result, paths=paths)

    verification = verify_merged(paths)
    assert verification.ok is True
    assert verification.complete is False
    assert verification.result == "partial"
    manifest = load_merged_manifest(paths)
    assert manifest["error_count"] == 1
    assert manifest["errors"] == [
        {
            "provider_id": "src:gone",
            "reason": "active: missing",
            "detail": "the provider could not be resolved",
        }
    ]
    assert manifest["source_count"] == 1


# 2 ---------------------------------------------------------------------------
def test_old_calls_without_failures_are_unchanged(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24", "198.51.100.0/24"])
    b = source_file(tmp_path, "src:b", ["192.0.2.0/24"])

    old = merge_sources([a, b])
    explicit_none = merge_sources([a, b], failures=None)
    empty = merge_sources([a, b], failures={})

    for variant in (explicit_none, empty):
        assert variant.prefixes == old.prefixes
        assert variant.providers == old.providers
        assert variant.errors == ()
        assert variant.complete is True
        assert variant.source_count == 2
    assert old.errors == ()


def test_failures_are_merged_with_read_failures(tmp_path):
    good = source_file(tmp_path, "src:good", ["192.0.2.0/24"])
    broken = resolved(
        write_list(tmp_path / "_inputs", "broken.txt", ["# only comments"]), "src:broken"
    )

    result = merge_sources([good, broken], failures={"src:ghost": "http_error"})

    assert [(error.provider_id, error.reason) for error in result.errors] == [
        ("src:broken", "no_prefixes"),
        ("src:ghost", "http_error"),
    ]
    assert [info.provider_id for info in result.providers] == ["src:good"]
    assert result.partial is True


# 3 ---------------------------------------------------------------------------
def test_a_provider_is_never_reported_twice(tmp_path):
    broken = resolved(
        write_list(tmp_path / "_inputs", "broken.txt", ["# only comments"]), "src:broken"
    )
    good = source_file(tmp_path, "src:good", ["192.0.2.0/24"])

    result = merge_sources(
        [good, broken],
        failures={
            "src:broken": "download failed",
            "src:good": "must not replace a merged provider",
        },
    )

    assert [(error.provider_id, error.reason) for error in result.errors] == [
        ("src:broken", "no_prefixes")
    ]
    assert [info.provider_id for info in result.providers] == ["src:good"]
    assert result.complete is False


# 4 ---------------------------------------------------------------------------
def test_every_unresolved_provider_is_named_when_nothing_is_left():
    with pytest.raises(MergeUnavailableError) as exc:
        merge_sources([], failures={"src:a": "missing", "src:b": "http_error"})

    assert exc.value.failures == {"src:a": "missing", "src:b": "http_error"}
    assert "src:a: missing" in str(exc.value)


def test_read_failures_and_resolution_failures_share_the_error_map(tmp_path):
    broken = resolved(
        write_list(tmp_path / "_inputs", "broken.txt", ["# only comments"]), "src:broken"
    )

    with pytest.raises(MergeUnavailableError) as exc:
        merge_sources([broken], failures={"src:ghost": "http_error"})

    assert exc.value.failures == {
        "src:broken": "no_prefixes",
        "src:ghost": "http_error",
    }


def test_an_empty_source_sequence_still_reports_the_reason():
    with pytest.raises(MergeUnavailableError) as exc:
        merge_sources([])

    assert exc.value.failures == {}
    assert "no provider sources to merge" in str(exc.value)


# 5 ---------------------------------------------------------------------------
def test_an_invalid_provider_id_in_failures_is_rejected(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])

    with pytest.raises(MergeError) as exc:
        merge_sources([a], failures={"Not A Provider!": "missing"})
    assert "invalid provider id" in str(exc.value)


def test_failures_must_be_a_mapping(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])

    with pytest.raises(MergeError) as exc:
        merge_sources([a], failures=["src:b"])
    assert "must be a mapping" in str(exc.value)


def test_an_empty_reason_is_replaced_with_a_code(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])

    result = merge_sources([a], failures={"src:b": "   "})
    assert result.errors[0].reason == "provider_unavailable"


# 6 ---------------------------------------------------------------------------
def test_urls_paths_and_identifiers_are_scrubbed_from_errors(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    reason = (
        "cannot fetch https://user:pw@example.test/list.txt?token=SUPERSECRET "
        "from C:\\Users\\Alice\\secret.txt or /home/alice/secret.txt "
        "device 3f2a5c9e-1111-4222-8333-444455556666"
    )

    result = merge_sources([a], failures={"src:b": reason})
    stored = json.dumps(result.to_manifest(), ensure_ascii=False)

    assert "SUPERSECRET" not in stored
    assert "user:pw" not in stored
    assert "Alice" not in stored
    assert "secret.txt" not in stored
    assert "3f2a5c9e" not in stored
    assert "[url]" in result.errors[0].reason
    assert len(result.errors[0].reason) <= 200


# 7 ---------------------------------------------------------------------------
def test_merge_and_save_accepts_failures(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    paths = merged_paths(tmp_path)

    result = merge_and_save(
        [a], paths=paths, now=None, failures={"src:b": "active: missing"}
    )

    assert result.partial is True
    manifest = load_merged_manifest(paths)
    assert manifest["result"] == "partial"
    assert [entry["provider_id"] for entry in manifest["errors"]] == ["src:b"]
    assert verify_merged(paths).ok is True


# 8 ---------------------------------------------------------------------------
def test_provenance_of_the_surviving_providers_is_kept(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24", "198.51.100.0/24"])
    b = source_file(tmp_path, "src:b", ["192.0.2.0/24"])

    result = merge_sources([a, b], failures={"src:c": "missing"})
    manifest = result.to_manifest()

    assert manifest["provenance"] == {
        "192.0.2.0/24": ["src:a", "src:b"],
        "198.51.100.0/24": ["src:a"],
    }
    assert set(manifest["provenance"]) == set(cidrs(result))


def test_a_partial_generation_is_stable_across_recovery(tmp_path):
    from cfpicker.sources import recover_merged_report

    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    paths = merged_paths(tmp_path)
    save_merged_result(merge_sources([a], failures={"src:b": "missing"}), paths=paths)
    before = (paths.active.read_bytes(), paths.manifest.read_bytes())

    report = recover_merged_report(paths=paths)

    assert report.status == "consistent"
    assert (paths.active.read_bytes(), paths.manifest.read_bytes()) == before


def test_the_result_object_keeps_every_provider_accounted_for(tmp_path):
    a = source_file(tmp_path, "src:a", ["192.0.2.0/24"])
    result = merge_sources([a], failures={"src:b": "missing", "src:c": "empty"})

    assert isinstance(result, MergedSourceResult)
    accounted = {info.provider_id for info in result.providers} | {
        error.provider_id for error in result.errors
    }
    assert accounted == {"src:a", "src:b", "src:c"}
