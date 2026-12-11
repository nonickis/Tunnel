"""Regression suite for the whole Sources Pipeline, driven through the Runner.

Covers the default DrunkLeen database, single/merge, TTL, offline, fallback,
min_prefixes, broken configuration, all providers down, partial success,
concurrent scans, lock contention and the invariants Stage 1 depends on:

* it only ever reads this run's verified snapshot;
* a failed provider never removes another provider's valid prefixes;
* a refused or failed run leaves the previous generation usable.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cfpicker import runner as runner_module
from cfpicker import stage1_sources as stage1_sources_module
from cfpicker.config import Profile
from cfpicker.runner import STAGE1_SNAPSHOT_NAME, Scanner
from cfpicker.source_db import default_source_metadata
from cfpicker.source_update import HttpResponse
from cfpicker.sources import (
    SourceSpec,
    SourcesConfig,
    merged_paths,
    provider_paths,
    save_specs,
    verify_merged,
)
from cfpicker.sources.merge import LOCK_NAME, acquire_merged_lock
from cfpicker.sources.registry import default_config
from cfpicker.stage1 import Stage1Outcome, inspect_source, parse_networks
from cfpicker.stage1_sources import (
    Stage1SourcesUnavailableError,
    prepare_stage1_source,
)

ENGINE = Path(__file__).resolve().parents[1] / "engine"
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
URL = "https://example.test/prefixes.txt"

#: Runs one real ``prepare_stage1_source`` in its own process, retrying a busy
#: lock.  Two of these must publish the same generation independently.
CHILD = r"""
import sys
import time
from pathlib import Path

from cfpicker.sources import SourceSpec, SourcesConfig
from cfpicker.sources.merge import MergeBusyError
from cfpicker.stage1_sources import prepare_stage1_source

provider, workdir, root = sys.argv[1], sys.argv[2], sys.argv[3]
spec = SourceSpec(
    id="file:shared", type="file", title="shared", path=provider,
    min_prefixes=1, priority=100,
)
config = SourcesConfig(mode="single", active_ids=(spec.id,), sources=(spec,))
for _ in range(200):
    try:
        prepared = prepare_stage1_source(
            config, root=root, snapshot=Path(workdir) / "snap.txt"
        )
    except MergeBusyError:
        time.sleep(0.05)
        continue
    print("OK", prepared.sha256, prepared.path, flush=True)
    raise SystemExit(0)
raise SystemExit("never acquired the merge lock")
"""


# --------------------------------------------------------------------- helpers
def body(lines: list[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode("utf-8")


def many_prefixes(count: int, second_octet: int = 1) -> bytes:
    assert count <= 250
    return body([f"10.{second_octet}.{index}.0/24" for index in range(count)])


def response(payload: bytes, status: int = 200) -> HttpResponse:
    return HttpResponse(status=status, body=payload, url=URL, headers={})


class FakeClient:
    def __init__(self, *responses: object) -> None:
        self.responses = list(responses)
        self.calls: list[str] = []

    def __call__(self, url, headers, timeout):  # noqa: ANN001 - mirrors HttpClient
        self.calls.append(url)
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, BaseException):
            raise item
        return item


class ForbiddenClient:
    def __call__(self, url, headers, timeout):  # pragma: no cover - must not run
        raise AssertionError("no HTTP request expected")


def file_spec(source_id: str, path: Path) -> SourceSpec:
    return SourceSpec(
        id=source_id,
        type="file",
        title=source_id,
        path=str(path),
        min_prefixes=1,
        priority=100,
    )


def url_spec(source_id: str, *, min_prefixes: int = 1) -> SourceSpec:
    return SourceSpec(
        id=source_id,
        type="url",
        title=source_id,
        url=f"https://example.test/{source_id}.txt",
        ttl_hours=24,
        min_prefixes=min_prefixes,
        priority=100,
    )


def merge_config(*specs: SourceSpec) -> SourcesConfig:
    return SourcesConfig(
        mode="merge" if len(specs) > 1 else "single",
        active_ids=tuple(spec.id for spec in specs),
        sources=tuple(specs),
    )


def write_config(tmp_path: Path, config: SourcesConfig) -> Path:
    return save_specs(tmp_path / "appdata" / "sources" / "sources.json", config)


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


def make_scanner(tmp_path: Path, client=None, name: str = "run1") -> Scanner:
    return Scanner(
        Profile(vless_uuid="11111111-2222-3333-4444-555555555555", xray_path="xray"),
        workdir=tmp_path / name / "artifacts",
        log_path=tmp_path / name / "scanner.log",
        source_client=client,
        sources_root=tmp_path / "appdata",
        bundled_dir=tmp_path / "bundle",
    )


def snapshots(scanner: Scanner) -> list[Path]:
    return sorted(scanner.workdir.glob(f"{STAGE1_SNAPSHOT_NAME}.*.txt"))


def provider(tmp_path: Path, name: str, payload: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(payload)
    return path


def install_drunkleen_copy(root: Path, payload: bytes, *, fetched_at: datetime) -> SourceSpec:
    spec = default_config().active_sources()[0]
    paths = provider_paths(spec, root=root)
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.active.write_bytes(payload)
    metadata = default_source_metadata(
        sha256=hashlib.sha256(payload).hexdigest(),
        version=f"sha256:{hashlib.sha256(payload).hexdigest()}",
        fetched_at=fetched_at.astimezone(timezone.utc).isoformat(timespec="seconds"),
        checked_at=fetched_at.astimezone(timezone.utc).isoformat(timespec="seconds"),
        bytes=len(payload),
        prefixes=len(parse_networks(paths.active)),
        status="ok",
    )
    paths.metadata.write_text(json.dumps(metadata), encoding="utf-8")
    return spec


def spawn(provider_path: Path, workdir: Path, root: Path) -> subprocess.Popen:
    workdir.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(ENGINE) + (
        os.pathsep + environment["PYTHONPATH"] if environment.get("PYTHONPATH") else ""
    )
    return subprocess.Popen(
        [sys.executable, "-u", "-c", CHILD, str(provider_path), str(workdir), str(root)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
    )


# --------------------------------------------------------------- DrunkLeen TTL
def test_the_default_drunkleen_source_is_used_and_its_ttl_is_honoured(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    first_client = FakeClient(response(many_prefixes(120)))
    first = make_scanner(tmp_path, client=first_client)
    first.scan_stage1()

    expected_url = default_config().active_sources()[0].url
    assert first_client.calls == [expected_url]
    assert first.report["sources"]["providers"][0]["status"] == "updated"
    assert captured[0]["data"] == many_prefixes(120)

    second = make_scanner(tmp_path, client=ForbiddenClient(), name="run2")
    second.scan_stage1()

    assert second.report["sources"]["providers"][0]["status"] == "skipped"
    assert second.report["source"]["sha256"] == first.report["source"]["sha256"]
    assert second.report["merged"]["sha256"] == first.report["merged"]["sha256"]


def test_an_expired_ttl_downloads_a_new_generation(tmp_path, monkeypatch):
    old = many_prefixes(120, second_octet=2)
    install_drunkleen_copy(
        tmp_path / "appdata", old, fetched_at=NOW - timedelta(hours=30)
    )
    new = many_prefixes(130, second_octet=3)
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path, client=FakeClient(response(new)))

    scanner.scan_stage1()

    assert scanner.report["sources"]["providers"][0]["status"] == "updated"
    assert captured[0]["data"] == new


def test_a_response_below_min_prefixes_is_rejected(tmp_path, monkeypatch):
    install_stage1(monkeypatch, [])
    scanner = make_scanner(tmp_path, client=FakeClient(response(many_prefixes(3))))

    with pytest.raises(RuntimeError, match="no usable source for stage 1"):
        scanner.scan_stage1()

    assert scanner.report["sources"]["failure"] == "unavailable"
    assert scanner.report["merged"] is None
    merged = merged_paths(tmp_path / "appdata")
    assert not merged.active.exists()
    assert snapshots(scanner) == []


# -------------------------------------------------------------- configuration
def test_a_corrupt_sources_json_is_reported_and_left_untouched(tmp_path, monkeypatch):
    config_path = tmp_path / "appdata" / "sources" / "sources.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_bytes(b"{not json")
    install_stage1(monkeypatch, [])
    scanner = make_scanner(tmp_path)

    with pytest.raises(RuntimeError, match="sources configuration is invalid"):
        scanner.scan_stage1()

    assert config_path.read_bytes() == b"{not json"
    assert scanner.report["sources"]["failure"] == "config_invalid"
    assert snapshots(scanner) == []


# ------------------------------------------------------- unavailable / partial
def test_all_providers_down_preserves_the_previous_generation(tmp_path, monkeypatch):
    install_stage1(monkeypatch, [])
    good = provider(tmp_path, "good.txt", body(["10.10.0.0/24"]))
    write_config(tmp_path, merge_config(file_spec("file:good", good)))
    make_scanner(tmp_path).scan_stage1()
    merged = merged_paths(tmp_path / "appdata")
    before = (merged.active.read_bytes(), merged.manifest.read_bytes())

    write_config(
        tmp_path, merge_config(url_spec("url:a"), url_spec("url:b"))
    )
    scanner = make_scanner(tmp_path, client=FakeClient(OSError("down")), name="run2")
    with pytest.raises(RuntimeError, match="no usable source"):
        scanner.scan_stage1()

    assert (merged.active.read_bytes(), merged.manifest.read_bytes()) == before
    assert verify_merged(merged).ok is True
    probe = acquire_merged_lock(merged)
    probe.release()


def test_partial_success_keeps_the_good_provider(tmp_path, monkeypatch):
    good = provider(tmp_path, "good.txt", body(["10.11.0.0/24"]))
    write_config(
        tmp_path, merge_config(file_spec("file:good", good), url_spec("url:bad"))
    )
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path, client=FakeClient(ConnectionError("refused")))

    scanner.scan_stage1()

    assert captured[0]["data"] == body(["10.11.0.0/24"])
    assert scanner.report["sources"]["partial"] is True
    assert [item["provider_id"] for item in scanner.report["merge_errors"]] == [
        "url:bad"
    ]


def test_a_provider_that_changed_after_resolution_is_not_merged(tmp_path, monkeypatch):
    first = provider(tmp_path, "first.txt", body(["10.12.0.0/24"]))
    second = provider(tmp_path, "second.txt", body(["10.13.0.0/24"]))
    write_config(
        tmp_path,
        merge_config(file_spec("file:first", first), file_spec("file:second", second)),
    )
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)

    original = stage1_sources_module.resolve_provider_source

    def tampering(spec, **kwargs):  # noqa: ANN001 - mirrors the real signature
        resolved = original(spec, **kwargs)
        if spec.id == "file:second":
            Path(resolved.path).write_bytes(body(["10.99.0.0/24"]))
        return resolved

    monkeypatch.setattr(stage1_sources_module, "resolve_provider_source", tampering)
    scanner = make_scanner(tmp_path)

    scanner.scan_stage1()

    assert captured[0]["data"] == body(["10.12.0.0/24"])
    assert scanner.report["sources"]["partial"] is True
    errors = {item["provider_id"]: item["reason"] for item in scanner.report["merge_errors"]}
    assert errors == {"file:second": "source_changed"}


def test_a_corrupt_bundled_fallback_is_not_used(tmp_path, monkeypatch):
    from cfpicker.sources.store import provider_paths as store_paths

    spec = SourceSpec(
        id="url:offline",
        type="url",
        title="offline",
        url="https://example.test/offline.txt",
        ttl_hours=24,
        min_prefixes=1,
        priority=100,
        bundled="broken.txt",
    )
    bundled = tmp_path / "bundle" / "broken.txt"
    bundled.parent.mkdir(parents=True)
    bundled.write_bytes(b"not a prefix list\n")
    paths = store_paths(spec, root=tmp_path / "appdata", bundled_dir=tmp_path / "bundle")
    paths.directory.mkdir(parents=True)
    paths.active.write_bytes(b"garbage\n")
    paths.backup.write_bytes(b"garbage\n")

    with pytest.raises(Stage1SourcesUnavailableError) as exc:
        prepare_stage1_source(
            merge_config(spec),
            root=tmp_path / "appdata",
            bundled_dir=tmp_path / "bundle",
            offline=True,
        )

    assert "url:offline" in exc.value.failures
    assert not merged_paths(tmp_path / "appdata").active.exists()


# -------------------------------------------------------- locking / concurrency
def test_a_held_lock_refuses_the_scan_and_a_rerun_succeeds(tmp_path, monkeypatch):
    spec = file_spec("file:one", provider(tmp_path, "one.txt", body(["10.14.0.0/24"])))
    write_config(tmp_path, merge_config(spec))
    install_stage1(monkeypatch, [])
    scanner = make_scanner(tmp_path)
    merged = merged_paths(tmp_path / "appdata")

    holder = acquire_merged_lock(merged)
    try:
        with pytest.raises(RuntimeError, match="another scan is preparing"):
            scanner.scan_stage1()
    finally:
        holder.release()

    assert scanner.report["sources"]["failure"] == "busy"
    assert not merged.active.exists()
    assert snapshots(scanner) == []

    scanner.scan_stage1()
    assert verify_merged(merged).ok is True
    assert (merged.directory / LOCK_NAME).is_file()


def test_two_processes_publish_one_verified_generation(tmp_path):
    shared = provider(tmp_path, "shared.txt", body(["10.15.0.0/24", "10.15.1.0/24"]))
    root = tmp_path / "appdata"
    first = spawn(shared, tmp_path / "proc1", root)
    second = spawn(shared, tmp_path / "proc2", root)
    try:
        out_one, err_one = first.communicate(timeout=120)
        out_two, err_two = second.communicate(timeout=120)
    finally:
        for process in (first, second):
            if process.poll() is None:  # pragma: no cover - defensive
                process.kill()
                process.wait(timeout=30)

    assert first.returncode == 0, err_one
    assert second.returncode == 0, err_two
    (word_one, sha_one, path_one), *_ = [line.split() for line in out_one.splitlines()]
    (word_two, sha_two, path_two), *_ = [line.split() for line in out_two.splitlines()]
    assert word_one == word_two == "OK"
    assert sha_one == sha_two == hashlib.sha256(shared.read_bytes()).hexdigest()
    assert Path(path_one) != Path(path_two)
    assert Path(path_one).read_bytes() == Path(path_two).read_bytes() == shared.read_bytes()
    assert verify_merged(merged_paths(root)).ok is True


# ------------------------------------------------------- Stage 1 input contract
def test_stage1_only_ever_reads_this_runs_verified_snapshot(tmp_path, monkeypatch):
    spec = file_spec("file:one", provider(tmp_path, "one.txt", body(["10.16.0.0/24"])))
    write_config(tmp_path, merge_config(spec))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path)

    scanner.scan_stage1()

    read = captured[0]["path"]
    merged = merged_paths(tmp_path / "appdata")
    assert read != merged.active
    assert read.parent == scanner.workdir
    assert read.name.startswith(f"{STAGE1_SNAPSHOT_NAME}.")
    assert hashlib.sha256(captured[0]["data"]).hexdigest() == scanner.report["source"]["sha256"]
    assert merged.active.read_bytes() == captured[0]["data"]
    assert not read.exists()
    assert scanner.report["source"]["generation_path"] == str(merged.active)


def test_legacy_source_report_keys_are_still_present(tmp_path, monkeypatch):
    spec = file_spec("file:one", provider(tmp_path, "one.txt", body(["10.17.0.0/24"])))
    write_config(tmp_path, merge_config(spec))
    install_stage1(monkeypatch, [])
    scanner = make_scanner(tmp_path)
    scanner.scan_stage1()

    document = json.loads(
        (scanner.workdir / "stage1_source.json").read_text(encoding="utf-8")
    )
    for key in (
        "kind",
        "path",
        "source_url",
        "version",
        "sha256",
        "prefixes",
        "bytes",
        "fetched_at",
        "checked_at",
        "loaded_at",
        "update_status",
        "update_error",
        "fallback_reason",
    ):
        assert key in document, key


def test_a_manual_source_bypasses_an_invalid_registry(tmp_path, monkeypatch):
    config_path = tmp_path / "appdata" / "sources" / "sources.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_bytes(b"{not json")
    manual = provider(tmp_path, "manual.txt", many_prefixes(100, second_octet=9))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path)

    scanner.scan_stage1(source=manual)

    assert captured[0]["path"] == manual
    assert scanner.report["sources"]["mode"] == "manual"
    assert scanner.report["merged"] is None
    assert scanner.report["merge_errors"] == []
    assert snapshots(scanner) == []
