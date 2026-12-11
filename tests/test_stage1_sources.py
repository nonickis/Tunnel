"""Stage 1 source preparation: single, merge and offline through one pipeline.

Every test runs on temporary directories.  Network access is always replaced by
an injected client or by forbidding the updater outright; nothing downloads,
scans or starts Xray.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cfpicker import stage1_sources as stage1_sources_module
from cfpicker.source_update import HttpClient, HttpResponse
from cfpicker.sources import (
    ProviderUnavailableError,
    SourceSpec,
    SourcesConfig,
    load_merged_manifest,
    merged_paths,
    provider_paths,
    verify_merged,
)
from cfpicker.sources import merge as merge_module
from cfpicker.sources import store as store_module
from cfpicker.sources.merge import LOCK_NAME, MergeBusyError, acquire_merged_lock
from cfpicker.stage1_sources import (
    Stage1SourcesPublishError,
    Stage1SourcesRecoveryError,
    Stage1SourcesUnavailableError,
    prepare_stage1_source,
)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


# --------------------------------------------------------------------- helpers
def body(lines: list[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode("utf-8")


def list_body(count: int = 10, second_octet: int = 1) -> bytes:
    return body([f"10.{second_octet}.{index}.0/24" for index in range(count)])


def url_spec(source_id: str = "url:a", **overrides) -> SourceSpec:
    values = dict(
        id=source_id,
        type="url",
        title=f"Provider {source_id}",
        url=f"https://example.test/{source_id}.txt",
        ttl_hours=24,
        min_prefixes=1,
        priority=100,
    )
    values.update(overrides)
    return SourceSpec(**values)


def config(*specs: SourceSpec, mode: str = "merge") -> SourcesConfig:
    return SourcesConfig(
        mode=mode, active_ids=tuple(spec.id for spec in specs), sources=tuple(specs)
    )


def response(payload: bytes) -> HttpResponse:
    return HttpResponse(status=200, body=payload, url="https://example.test/x", headers={})


class FakeClient:
    """Per-URL canned responses (an exception instance is raised)."""

    def __init__(self, responses: dict[str, object]) -> None:
        self.responses = dict(responses)
        self.calls: list[str] = []

    def __call__(self, url, headers, timeout):  # noqa: ANN001 - matches HttpClient
        self.calls.append(url)
        item = self.responses[url]
        if isinstance(item, BaseException):
            raise item
        return item


class ForbiddenClient:
    """Any HTTP attempt fails the test immediately."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, url, headers, timeout):  # pragma: no cover - must not run
        self.calls.append(url)
        raise AssertionError("no HTTP request expected")


def forbid_updater(monkeypatch) -> None:  # noqa: ANN001 - pytest fixture
    """Make entering the updater (or the raw HTTPS helper) fail the test."""

    def explode(*args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("the updater must not run in offline mode")

    monkeypatch.setattr(store_module, "update_source", explode)
    monkeypatch.setattr(store_module, "https_get", explode)


def install_provider(
    root: Path,
    spec: SourceSpec,
    *,
    active: bytes | None = None,
    backup: bytes | None = None,
    fetched_at: str | None = None,
) -> None:
    paths = provider_paths(spec, root=root)
    paths.directory.mkdir(parents=True, exist_ok=True)
    if active is not None:
        paths.active.write_bytes(active)
    if backup is not None:
        paths.backup.write_bytes(backup)
    if fetched_at is not None:
        paths.metadata.write_text(
            json.dumps({"fetched_at": fetched_at, "status": "ok"}), encoding="utf-8"
        )


def prepare(configuration, root, *, client=None, offline=False, **kwargs):
    kwargs.setdefault("attempts", 1)
    kwargs.setdefault("sleep", lambda _seconds: None)
    kwargs.setdefault("now", NOW)
    return prepare_stage1_source(
        configuration, root=root, client=client, offline=offline, **kwargs
    )


def assert_lock_free(root: Path) -> None:
    """The lock file is constant: it stays, but its OS lock is free again."""
    merged = merged_paths(root)
    assert (merged.directory / LOCK_NAME).is_file()
    probe = acquire_merged_lock(merged)
    probe.release()


def temp_files(paths) -> list[str]:  # noqa: ANN001 - MergedPaths
    return sorted(
        path.name
        for path in paths.directory.iterdir()
        if path.name.endswith(".tmp") or path.name.startswith(".")
    )


def fail_replace_once(monkeypatch, destination_name: str) -> dict:  # noqa: ANN001
    original = merge_module._replace
    state = {"failed": False, "calls": 0}

    def exploding(source, target):  # noqa: ANN001
        if Path(target).name == destination_name and not state["failed"]:
            state["failed"] = True
            raise OSError("simulated publish failure")
        state["calls"] += 1
        return original(source, target)

    monkeypatch.setattr(merge_module, "_replace", exploding)
    return state


def write_lock(paths, document, *, raw: bytes | None = None) -> None:  # noqa: ANN001
    paths.directory.mkdir(parents=True, exist_ok=True)
    payload = raw if raw is not None else json.dumps(document).encode("utf-8")
    (paths.directory / LOCK_NAME).write_bytes(payload)


# -------------------------------------------------------------- single and merge
def test_single_mode_publishes_one_url_provider(tmp_path):
    spec = url_spec("url:one")
    payload = list_body(10)
    client = FakeClient({spec.url: response(payload)})

    prepared = prepare(config(spec, mode="single"), tmp_path, client=client)

    merged = merged_paths(tmp_path)
    assert prepared.mode == "single"
    assert prepared.offline is False
    assert prepared.complete is True and prepared.partial is False
    assert prepared.path == merged.active
    assert prepared.path.read_bytes() == payload
    assert prepared.sha256 == hashlib.sha256(payload).hexdigest()
    assert prepared.unique_prefixes == 10
    assert prepared.bytes == len(payload)
    assert prepared.verification.ok is True
    assert prepared.verification.complete is True
    assert prepared.manifest["source_count"] == 1
    assert prepared.manifest["result"] == "complete"
    assert prepared.recovery.status == "inconsistent"  # first run, empty directory
    assert client.calls == [spec.url]
    assert [outcome.provider_id for outcome in prepared.providers] == ["url:one"]
    assert prepared.providers[0].ok is True
    assert prepared.providers[0].status == "updated"


def test_merge_mode_unions_several_url_providers(tmp_path):
    a = url_spec("url:a")
    b = url_spec("url:b")
    client = FakeClient(
        {
            a.url: response(body(["10.1.0.0/24", "10.1.1.0/24"])),
            b.url: response(body(["10.1.0.0/24", "10.2.0.0/24"])),
        }
    )

    prepared = prepare(config(a, b), tmp_path, client=client)

    assert prepared.mode == "merge"
    assert prepared.unique_prefixes == 3
    assert prepared.path.read_text(encoding="utf-8").split() == [
        "10.1.0.0/24",
        "10.1.1.0/24",
        "10.2.0.0/24",
    ]
    assert prepared.manifest["source_count"] == 2
    assert prepared.manifest["provenance"] == {
        "10.1.0.0/24": ["url:a", "url:b"],
        "10.1.1.0/24": ["url:a"],
        "10.2.0.0/24": ["url:b"],
    }
    assert prepared.complete is True
    assert [outcome.provider_id for outcome in prepared.providers] == ["url:a", "url:b"]
    assert verify_merged(merged_paths(tmp_path)).ok is True


def test_overlapping_networks_are_not_collapsed(tmp_path):
    a = url_spec("url:a")
    client = FakeClient({a.url: response(body(["10.0.0.0/16", "10.0.0.0/24"]))})

    prepared = prepare(config(a, mode="single"), tmp_path, client=client)

    assert prepared.unique_prefixes == 2
    assert prepared.manifest["provenance"]["10.0.0.0/24"] == ["url:a"]
    assert prepared.manifest["provenance"]["10.0.0.0/16"] == ["url:a"]


# ------------------------------------------------------------------- offline
def test_offline_uses_stored_copies_and_never_calls_http(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    a = url_spec("url:a")
    b = url_spec("url:b")
    install_provider(tmp_path, a, active=body(["10.1.0.0/24"]))
    install_provider(tmp_path, b, active=body(["10.2.0.0/24"]))
    client = ForbiddenClient()

    prepared = prepare(config(a, b), tmp_path, client=client, offline=True)

    assert prepared.offline is True
    assert client.calls == []
    assert [outcome.status for outcome in prepared.providers] == ["offline", "offline"]
    assert prepared.unique_prefixes == 2
    assert prepared.complete is True
    assert prepared.path.read_bytes() == body(["10.1.0.0/24", "10.2.0.0/24"])


def test_offline_reports_missing_copies_without_publishing(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec("url:missing")
    client = ForbiddenClient()

    with pytest.raises(Stage1SourcesUnavailableError) as exc:
        prepare(config(spec, mode="single"), tmp_path, client=client, offline=True)

    assert list(exc.value.failures) == ["url:missing"]
    assert "active: missing" in exc.value.failures["url:missing"]
    assert not merged_paths(tmp_path).active.exists()
    assert client.calls == []


# ---------------------------------------------------------- partial and failures
def test_one_unavailable_provider_keeps_the_others(tmp_path):
    a = url_spec("url:a")
    bad = url_spec("url:bad")
    c = url_spec("url:c")
    client = FakeClient(
        {
            a.url: response(body(["10.1.0.0/24"])),
            bad.url: ConnectionError("connection refused"),
            c.url: response(body(["10.3.0.0/24"])),
        }
    )

    prepared = prepare(config(a, bad, c), tmp_path, client=client)

    assert prepared.partial is True
    assert prepared.complete is False
    assert list(prepared.failures) == ["url:bad"]
    assert {outcome.provider_id for outcome in prepared.available_providers} == {
        "url:a",
        "url:c",
    }
    assert prepared.unique_prefixes == 2
    manifest = prepared.manifest
    assert manifest["result"] == "partial"
    assert manifest["complete"] is False
    assert manifest["error_count"] == 1
    assert manifest["errors"][0]["provider_id"] == "url:bad"
    assert manifest["source_count"] == 2
    assert verify_merged(merged_paths(tmp_path)).ok is True


def test_all_providers_unavailable_is_a_controlled_error(tmp_path):
    a = url_spec("url:a")
    b = url_spec("url:b")
    client = FakeClient({a.url: OSError("down"), b.url: OSError("down")})

    with pytest.raises(Stage1SourcesUnavailableError) as exc:
        prepare(config(a, b), tmp_path, client=client)

    assert sorted(exc.value.failures) == ["url:a", "url:b"]
    assert "no usable provider source" in str(exc.value)
    merged = merged_paths(tmp_path)
    assert not merged.active.exists()
    assert not merged.manifest.exists()
    assert_lock_free(tmp_path)


def test_an_empty_union_is_never_published(tmp_path, monkeypatch):
    spec = url_spec("url:a")
    client = FakeClient({spec.url: response(list_body(3))})
    empty = stage1_sources_module.MergedSourceResult(
        prefixes=(),
        providers=(),
        errors=(),
        generated_at=NOW.isoformat(timespec="seconds"),
    )
    monkeypatch.setattr(stage1_sources_module, "merge_sources", lambda *a, **k: empty)

    with pytest.raises(Stage1SourcesPublishError) as exc:
        prepare(config(spec, mode="single"), tmp_path, client=client)

    assert "empty" in str(exc.value)
    assert not merged_paths(tmp_path).active.exists()


# ------------------------------------------------------------- recovery paths
def test_corrupt_active_is_restored_from_the_previous_generation(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec("url:a")
    install_provider(tmp_path, spec, active=body(["10.1.0.0/24"]))
    merged = merged_paths(tmp_path)

    first = prepare(config(spec, mode="single"), tmp_path, offline=True)
    first_bytes = first.path.read_bytes()

    install_provider(tmp_path, spec, active=body(["10.1.0.0/24", "10.1.1.0/24"]))
    second = prepare(config(spec, mode="single"), tmp_path, offline=True)
    second_bytes = second.path.read_bytes()
    assert second_bytes != first_bytes
    assert merged.previous_active.read_bytes() == first_bytes

    merged.active.write_text("junk\n", encoding="utf-8")
    third = prepare(config(spec, mode="single"), tmp_path, offline=True)

    assert third.recovery.status == "restored"
    assert third.verification.ok is True
    assert third.path.read_bytes() == second_bytes


def test_a_newer_manifest_schema_stops_the_run(tmp_path):
    merged = merged_paths(tmp_path)
    merged.directory.mkdir(parents=True)
    manifest = {"schema_version": 2, "generated_at": NOW.isoformat(), "result": "complete"}
    merged.manifest.write_text(json.dumps(manifest), encoding="utf-8")
    before = merged.manifest.read_bytes()
    client = ForbiddenClient()

    with pytest.raises(Stage1SourcesRecoveryError) as exc:
        prepare(config(url_spec("url:a"), mode="single"), tmp_path, client=client)

    assert exc.value.status == "unsupported_schema_version"
    assert "schema_version 2" in str(exc.value)
    assert merged.manifest.read_bytes() == before
    assert not merged.active.exists()
    assert client.calls == []
    assert_lock_free(tmp_path)


def test_a_damaged_publication_never_returns_a_path(tmp_path, monkeypatch):
    spec = url_spec("url:a")
    client = FakeClient({spec.url: response(list_body(3))})
    fail_replace_once(monkeypatch, "manifest.json")

    with pytest.raises(Stage1SourcesPublishError) as exc:
        prepare(config(spec, mode="single"), tmp_path, client=client)

    assert "cannot publish" in str(exc.value)
    assert exc.value.rollback == "partial_generation_removed"
    merged = merged_paths(tmp_path)
    assert not merged.active.exists()
    assert not merged.manifest.exists()
    assert_lock_free(tmp_path)
    assert temp_files(merged) == []


def test_a_rerun_after_a_failed_publication_succeeds(tmp_path, monkeypatch):
    spec = url_spec("url:a")
    client = FakeClient({spec.url: response(list_body(3))})
    with monkeypatch.context() as patch:
        fail_replace_once(patch, "manifest.json")
        with pytest.raises(Stage1SourcesPublishError):
            prepare(config(spec, mode="single"), tmp_path, client=client)

    prepared = prepare(config(spec, mode="single"), tmp_path, client=client)

    assert prepared.verification.ok is True
    assert prepared.unique_prefixes == 3
    assert merged_paths(tmp_path).active.exists()
    assert temp_files(merged_paths(tmp_path)) == []


def test_the_second_run_keeps_the_first_generation_as_previous(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec("url:a")
    install_provider(tmp_path, spec, active=body(["10.1.0.0/24"]))
    merged = merged_paths(tmp_path)

    prepare(config(spec, mode="single"), tmp_path, offline=True)
    first = (merged.active.read_bytes(), merged.manifest.read_bytes())
    prepare(config(spec, mode="single"), tmp_path, offline=True)

    assert (merged.previous_active.read_bytes(), merged.previous_manifest.read_bytes()) == first


# ---------------------------------------------------------------- the manifest
def test_every_cidr_keeps_its_provenance(tmp_path):
    a = url_spec("url:a")
    b = url_spec("url:b")
    client = FakeClient(
        {
            a.url: response(body(["10.1.0.0/24", "10.2.0.0/24"])),
            b.url: response(body(["10.1.0.0/24", "10.3.0.0/24"])),
        }
    )

    prepared = prepare(config(a, b), tmp_path, client=client)
    on_disk = load_merged_manifest(merged_paths(tmp_path))

    assert on_disk == prepared.manifest
    assert on_disk["provenance"]["10.1.0.0/24"] == ["url:a", "url:b"]
    assert set(on_disk["provenance"]) == {
        "10.1.0.0/24",
        "10.2.0.0/24",
        "10.3.0.0/24",
    }
    assert on_disk["schema_version"] == 1


def test_the_manifest_never_contains_secrets_or_private_paths(tmp_path, monkeypatch):
    good = url_spec("url:good")
    bad = url_spec("url:bad")
    secret_url = "https://user:pw@example.test/list.txt?token=SUPERSECRET"
    original = stage1_sources_module.resolve_provider_source

    def resolver(spec, **kwargs):  # noqa: ANN001 - mirrors the real signature
        if spec.id == "url:bad":
            raise ProviderUnavailableError(
                spec.id,
                f"cannot fetch {secret_url} from C:\\Users\\Alice\\private.txt or "
                "/home/alice/private.txt device "
                "3f2a5c9e-1111-4222-8333-444455556666",
            )
        return original(spec, **kwargs)

    monkeypatch.setattr(stage1_sources_module, "resolve_provider_source", resolver)
    client = FakeClient({good.url: response(body(["10.1.0.0/24"]))})

    prepared = prepare(config(good, bad), tmp_path, client=client)
    # The manifest is what gets copied and shown; provider outcomes are the
    # other half of the report.  (``to_dict()["path"]`` is the caller's own
    # directory and is deliberately not part of this check.)
    stored = json.dumps(prepared.manifest, ensure_ascii=False) + json.dumps(
        [outcome.to_dict() for outcome in prepared.providers], ensure_ascii=False
    )
    assert prepared.path.exists()

    for leaked in (
        "SUPERSECRET",
        "user:pw",
        "Alice",
        "private.txt",
        "3f2a5c9e",
        secret_url,
    ):
        assert leaked not in stored
    assert prepared.failures["url:bad"].startswith("cannot fetch [url] from [path]")


def test_the_result_is_reportable(tmp_path):
    spec = url_spec("url:a")
    client = FakeClient({spec.url: response(list_body(3))})

    prepared = prepare(config(spec, mode="single"), tmp_path, client=client)
    document = prepared.to_dict()

    assert json.loads(json.dumps(document))["mode"] == "single"
    assert document["verification"]["ok"] is True
    assert document["recovery"]["status"] == "inconsistent"
    assert document["path"] == str(merged_paths(tmp_path).active)
    assert document["providers"][0]["provider_id"] == "url:a"


# ------------------------------------------------------------- single writer
def test_two_threads_cannot_prepare_at_the_same_time(tmp_path, monkeypatch):
    spec = url_spec("url:a")
    configuration = config(spec, mode="single")
    client = FakeClient({spec.url: response(list_body(3))})
    entered = threading.Event()
    release = threading.Event()
    original = stage1_sources_module.resolve_provider_source
    failures: dict[str, BaseException] = {}

    def slow(spec_arg, **kwargs):  # noqa: ANN001 - mirrors the real signature
        entered.set()
        assert release.wait(10)
        return original(spec_arg, **kwargs)

    def worker() -> None:
        try:
            prepare(configuration, tmp_path, client=client)
        except BaseException as exc:  # pragma: no cover - reported below
            failures["thread"] = exc

    monkeypatch.setattr(stage1_sources_module, "resolve_provider_source", slow)
    thread = threading.Thread(target=worker, name="stage1-worker")
    thread.start()
    try:
        assert entered.wait(10)
        with pytest.raises(MergeBusyError) as exc:
            prepare(configuration, tmp_path)
        assert "merge is busy" in str(exc.value)
        assert "this process" in str(exc.value)
    finally:
        release.set()
        thread.join(20)

    assert failures == {}
    assert thread.is_alive() is False
    assert verify_merged(merged_paths(tmp_path)).ok is True
    assert_lock_free(tmp_path)


def test_a_leftover_lock_file_from_a_dead_process_does_not_block(tmp_path, monkeypatch):
    forbid_updater(monkeypatch)
    spec = url_spec("url:a")
    install_provider(tmp_path, spec, active=body(["10.1.0.0/24"]))
    merged = merged_paths(tmp_path)
    merged.directory.mkdir(parents=True)
    write_lock(
        merged,
        {
            "pid": 2_147_483_000,
            "created_at": NOW.isoformat(),
            "host": socket.gethostname(),
            "token": "gone",
        },
    )

    prepared = prepare(config(spec, mode="single"), tmp_path, offline=True)

    assert prepared.verification.ok is True
    assert (merged.directory / LOCK_NAME).is_file()
    document = json.loads((merged.directory / LOCK_NAME).read_text(encoding="utf-8"))
    assert document["pid"] == os.getpid()
    assert document["token"] != "gone"


def test_prepare_is_refused_while_the_directory_is_locked(tmp_path):
    spec = url_spec("url:a")
    configuration = config(spec, mode="single")
    client = FakeClient({spec.url: response(list_body(3))})
    merged = merged_paths(tmp_path)

    holder = acquire_merged_lock(merged, now=NOW)
    try:
        with pytest.raises(MergeBusyError) as exc:
            prepare(configuration, tmp_path, client=client)
        assert "merge is busy" in str(exc.value)
        assert client.calls == []
        assert not merged.active.exists()
    finally:
        holder.release()

    prepared = prepare(configuration, tmp_path, client=client)
    assert prepared.verification.ok is True


@pytest.mark.parametrize(
    "payload",
    [
        b"\x00 not a lock document",
        json.dumps(
            {
                "pid": "not-a-pid",
                "host": socket.gethostname(),
                "created_at": NOW.isoformat(),
                "token": "broken",
            }
        ).encode("utf-8"),
        json.dumps(
            {
                "pid": 424_242,
                "host": "another-machine.example",
                "created_at": NOW.isoformat(),
                "token": "remote",
            }
        ).encode("utf-8"),
    ],
    ids=["binary", "bad_pid", "foreign_host"],
)
def test_lock_metadata_never_decides_ownership(tmp_path, monkeypatch, payload):
    forbid_updater(monkeypatch)
    spec = url_spec("url:a")
    install_provider(tmp_path, spec, active=body(["10.1.0.0/24"]))
    merged = merged_paths(tmp_path)
    merged.directory.mkdir(parents=True)
    (merged.directory / LOCK_NAME).write_bytes(payload)

    prepared = prepare(config(spec, mode="single"), tmp_path, offline=True)

    assert prepared.verification.ok is True
    document = json.loads((merged.directory / LOCK_NAME).read_text(encoding="utf-8"))
    assert document["pid"] == os.getpid()
    assert document["host"] == socket.gethostname()


def test_an_exception_releases_the_lock(tmp_path, monkeypatch):
    spec = url_spec("url:a")
    configuration = config(spec, mode="single")
    client = FakeClient({spec.url: response(list_body(3))})
    original = stage1_sources_module.resolve_provider_source

    def exploding(spec_arg, **kwargs):  # noqa: ANN001
        raise RuntimeError("updater exploded")

    monkeypatch.setattr(stage1_sources_module, "resolve_provider_source", exploding)
    with pytest.raises(RuntimeError):
        prepare(configuration, tmp_path, client=client)
    merged = merged_paths(tmp_path)
    assert_lock_free(tmp_path)

    monkeypatch.setattr(stage1_sources_module, "resolve_provider_source", original)
    prepared = prepare(configuration, tmp_path, client=client)
    assert prepared.verification.ok is True


# ------------------------------------------------------------------- cleanup
def test_cleanup_runs_under_the_lock_and_spares_every_generation(tmp_path):
    spec = url_spec("url:a")
    client = FakeClient({spec.url: response(list_body(3))})
    merged = merged_paths(tmp_path)
    prepare(config(spec, mode="single"), tmp_path, client=client)

    old_temp = merged.directory / f".active.txt.{'a' * 32}.tmp"
    old_temp.write_bytes(b"leftover")
    stale_at = (datetime.now(timezone.utc) - timedelta(hours=2)).timestamp()
    os.utime(old_temp, (stale_at, stale_at))
    young_temp = merged.directory / f".manifest.json.{'b' * 32}.tmp"
    young_temp.write_bytes(b"in flight")
    unknown = merged.directory / "notes.txt"
    unknown.write_text("leave me alone", encoding="utf-8")

    prepared = prepare(config(spec, mode="single"), tmp_path, client=client)

    assert prepared.verification.ok is True
    assert not old_temp.exists()
    assert young_temp.exists()
    assert unknown.exists()
    assert merged.active.exists() and merged.manifest.exists()
    assert merged.previous_active.exists() and merged.previous_manifest.exists()


def test_a_cleanup_failure_does_not_destroy_the_published_result(tmp_path, monkeypatch):
    spec = url_spec("url:a")
    client = FakeClient({spec.url: response(list_body(3))})

    def exploding_cleanup(*args, **kwargs):  # noqa: ANN001
        raise OSError("cleanup could not run")

    monkeypatch.setattr(stage1_sources_module, "cleanup_merged_temp", exploding_cleanup)
    prepared = prepare(config(spec, mode="single"), tmp_path, client=client)

    assert prepared.verification.ok is True
    assert verify_merged(merged_paths(tmp_path)).ok is True
    assert prepared.path.read_bytes() == list_body(3)
