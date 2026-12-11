"""Full automatic pipeline through ``Scanner``: registry -> generation -> Stage 1.

Stage 1 itself is replaced (nothing is scanned, downloaded or started here), but
every other step is real: ``sources.json``, provider resolution, the updater,
validation, merge, generation publication, the per-run snapshot, the artifacts
and the cleanup.  HTTP is always an injected client.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cfpicker import runner as runner_module
from cfpicker.config import Profile
from cfpicker.runner import STAGE1_SNAPSHOT_NAME, Scanner
from cfpicker.source_db import default_source_metadata
from cfpicker.source_update import HttpFetchError, HttpResponse
from cfpicker.sources import (
    SourceSpec,
    SourcesConfig,
    merged_paths,
    provider_paths,
    save_specs,
    verify_merged,
)
from cfpicker.sources.registry import default_config
from cfpicker.stage1 import Stage1Outcome, inspect_source, parse_networks

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


# --------------------------------------------------------------------- helpers
def body(lines: list[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode("utf-8")


def many_prefixes(count: int, second_octet: int = 1) -> bytes:
    assert count <= 250
    return body([f"10.{second_octet}.{index}.0/24" for index in range(count)])


def response(payload: bytes) -> HttpResponse:
    return HttpResponse(status=200, body=payload, url="https://example.test/x", headers={})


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


def url_spec(source_id: str, **overrides) -> SourceSpec:
    values = dict(
        id=source_id,
        type="url",
        title=source_id,
        url=f"https://example.test/{source_id}.txt",
        ttl_hours=24,
        min_prefixes=1,
        priority=100,
    )
    values.update(overrides)
    return SourceSpec(**values)


def file_spec(source_id: str, path: Path) -> SourceSpec:
    return SourceSpec(
        id=source_id,
        type="file",
        title=source_id,
        path=str(path),
        min_prefixes=1,
        priority=100,
    )


def bundled_spec(source_id: str, name: str) -> SourceSpec:
    return SourceSpec(
        id=source_id,
        type="bundled",
        title=source_id,
        bundled=name,
        min_prefixes=1,
        priority=100,
    )


def config(*specs: SourceSpec, mode: str | None = None) -> SourcesConfig:
    return SourcesConfig(
        mode=mode or ("merge" if len(specs) > 1 else "single"),
        active_ids=tuple(spec.id for spec in specs),
        sources=tuple(specs),
    )


def write_config(tmp_path: Path, settings: SourcesConfig) -> Path:
    return save_specs(tmp_path / "appdata" / "sources" / "sources.json", settings)


def store_copy(
    spec: SourceSpec,
    root: Path,
    *,
    active: bytes | None = None,
    backup: bytes | None = None,
    fetched_at: datetime | None = None,
) -> None:
    paths = provider_paths(spec, root=root, bundled_dir=root.parent / "bundle")
    paths.directory.mkdir(parents=True, exist_ok=True)
    if active is not None:
        paths.active.write_bytes(active)
    if backup is not None:
        paths.backup.write_bytes(backup)
    if fetched_at is not None:
        sha = hashlib.sha256(active or b"").hexdigest()
        metadata = default_source_metadata(
            sha256=sha,
            version=f"sha256:{sha}",
            fetched_at=fetched_at.astimezone(timezone.utc).isoformat(timespec="seconds"),
            checked_at=fetched_at.astimezone(timezone.utc).isoformat(timespec="seconds"),
            bytes=len(active or b""),
            prefixes=len(parse_networks(paths.active)) if active else 0,
            status="ok",
        )
        paths.metadata.write_text(json.dumps(metadata), encoding="utf-8")


def install_stage1(monkeypatch, captured: list[dict], *, cancel=None):
    """Replace Stage 1; ``cancel`` runs inside it, like a user pressing Stop."""

    async def fake_run_stage1(cfg, source, on_progress=None, cancelled=None, probe=None):
        path = Path(source)
        captured.append({"path": path, "data": path.read_bytes()})
        if cancel is not None:
            cancel()
        candidates = [
            {
                "ip": "104.16.1.2",
                "latency_ms": 10,
                "prefix": "104.16.1.0/24",
                "prefix16": "104.16",
                "source": path.name,
                "stage1_ok": True,
            }
        ]
        if cancelled is not None and cancelled():
            candidates = []
        return Stage1Outcome(
            candidates=candidates,
            tested=1,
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


def artifacts(scanner: Scanner) -> dict[str, dict | list]:
    return {
        name.removesuffix(".json"): json.loads(
            (scanner.workdir / name).read_text(encoding="utf-8")
        )
        for name in ("stage1.json", "stage1_source.json", "report.json")
    }


def assert_stage1_input_is_the_verified_snapshot(scanner: Scanner, captured: list[dict]) -> None:
    read = captured[0]["path"]
    merged = merged_paths(scanner.sources_root)
    assert read.parent == scanner.workdir
    assert read.name.startswith(f"{STAGE1_SNAPSHOT_NAME}.")
    assert read != merged.active
    assert not read.exists()
    assert hashlib.sha256(captured[0]["data"]).hexdigest() == scanner.report["source"]["sha256"]
    assert verify_merged(merged).ok is True
    assert merged.active.read_bytes() == captured[0]["data"]


# ---------------------------------------------------- 1. first run, empty store
def test_first_run_on_an_empty_store_builds_the_whole_chain(tmp_path, monkeypatch):
    spec = url_spec("url:first")
    write_config(tmp_path, config(spec, mode="single"))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    client = FakeClient(response(many_prefixes(120)))
    scanner = make_scanner(tmp_path, client=client)

    scanner.full_scan(do_upload=False)

    assert client.calls == [spec.url]
    assert_stage1_input_is_the_verified_snapshot(scanner, captured)
    docs = artifacts(scanner)
    assert docs["stage1"] and docs["stage1_source"]["snapshot_removed"] is True
    assert docs["stage1_source"]["snapshot_lifetime"] == "stage1"
    report = docs["report"]
    assert report["sources"]["providers"][0]["status"] == "updated"
    assert report["merged"]["result"] == "complete"
    assert report["stats"]["stage1"] == 1
    assert "stage1_error" not in report
    assert snapshots(scanner) == []


# ------------------------------------------------- 2. bundled fallback, no HTTP
def test_first_run_can_fall_back_to_the_bundled_snapshot(tmp_path, monkeypatch):
    bundled = tmp_path / "bundle" / "database.txt"
    bundled.parent.mkdir(parents=True)
    bundled.write_bytes(many_prefixes(120, second_octet=5))
    spec = url_spec("url:bundled", bundled="database.txt")
    write_config(tmp_path, config(spec, mode="single"))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(
        tmp_path, client=FakeClient(HttpFetchError("no network", retryable=False))
    )

    scanner.full_scan(do_upload=False)

    provider = scanner.report["sources"]["providers"][0]
    assert provider["storage"] == "bundled"
    assert provider["fallback"] is True
    assert provider["status"] == "failed"
    assert captured[0]["data"] == many_prefixes(120, second_octet=5)
    assert any(event["provider_id"] == "url:bundled" for event in scanner.report["merge_errors"]) is False
    assert scanner.report["merged"]["complete"] is True


# ------------------------------------------ 3/4. fresh copy and expired TTL
def test_a_second_run_reuses_a_fresh_copy_without_http(tmp_path, monkeypatch):
    spec = url_spec("url:fresh")
    write_config(tmp_path, config(spec, mode="single"))
    payload = many_prefixes(120, second_octet=6)
    store_copy(
        spec,
        tmp_path / "appdata",
        active=payload,
        fetched_at=datetime.now(timezone.utc),
    )
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path, client=ForbiddenClient())

    scanner.full_scan(do_upload=False)

    assert scanner.report["sources"]["providers"][0]["status"] == "skipped"
    assert captured[0]["data"] == payload
    assert snapshots(scanner) == []


def test_an_expired_copy_is_downloaded_again(tmp_path, monkeypatch):
    spec = url_spec("url:old")
    write_config(tmp_path, config(spec, mode="single"))
    store_copy(
        spec,
        tmp_path / "appdata",
        active=many_prefixes(120, second_octet=7),
        fetched_at=datetime.now(timezone.utc) - timedelta(hours=30),
    )
    fresh = many_prefixes(121, second_octet=8)
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path, client=FakeClient(response(fresh)))

    scanner.full_scan(do_upload=False)

    assert scanner.report["sources"]["providers"][0]["status"] == "updated"
    assert captured[0]["data"] == fresh


# ------------------------------------------------ 5. one updated, one reused
def test_a_merge_updates_one_provider_and_reuses_the_other(tmp_path, monkeypatch):
    fresh = url_spec("url:fresh")
    stale = url_spec("url:stale")
    write_config(tmp_path, config(fresh, stale))
    fresh_payload = many_prefixes(120, second_octet=9)
    store_copy(
        fresh,
        tmp_path / "appdata",
        active=fresh_payload,
        fetched_at=datetime.now(timezone.utc),
    )
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(
        tmp_path, client=FakeClient(response(many_prefixes(121, second_octet=10)))
    )

    scanner.full_scan(do_upload=False)

    statuses = {
        item["provider_id"]: item["status"]
        for item in scanner.report["sources"]["providers"]
    }
    assert statuses == {"url:fresh": "skipped", "url:stale": "updated"}
    assert scanner.report["merged"]["source_count"] == 2
    assert scanner.report["merged"]["unique_prefixes"] == 241


# -------------------------------------------------- 6/7. partial and total loss
def test_a_failed_provider_keeps_the_other_providers_data(tmp_path, monkeypatch):
    good = tmp_path / "good.txt"
    good.write_bytes(body(["10.20.0.0/24"]))
    write_config(tmp_path, config(file_spec("file:good", good), url_spec("url:down")))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path, client=FakeClient(OSError("down")))

    good_before = good.read_bytes()
    scanner.full_scan(do_upload=False)

    assert captured[0]["data"] == body(["10.20.0.0/24"])
    assert good.read_bytes() == good_before  # the failing provider touched nothing
    assert scanner.report["sources"]["partial"] is True
    assert [item["provider_id"] for item in scanner.report["merge_errors"]] == [
        "url:down"
    ]
    assert scanner.report["stats"]["stage1"] == 1


def test_all_providers_down_fails_without_touching_the_store(tmp_path, monkeypatch):
    write_config(tmp_path, config(url_spec("url:a"), url_spec("url:b")))
    install_stage1(monkeypatch, [])
    scanner = make_scanner(tmp_path, client=FakeClient(OSError("down")))

    with pytest.raises(RuntimeError, match="no usable source"):
        scanner.full_scan(do_upload=False)

    merged = merged_paths(tmp_path / "appdata")
    assert not merged.active.exists()
    assert snapshots(scanner) == []
    report = json.loads((scanner.workdir / "report.json").read_text(encoding="utf-8"))
    assert report["stage1_error"].startswith("RuntimeError")
    assert report["sources"]["failure"] == "unavailable"
    assert "stats" not in report


# ------------------------------------------------------------- 8. offline run
def test_offline_uses_only_stored_copies(tmp_path, monkeypatch):
    spec = url_spec("url:offline")
    write_config(tmp_path, config(spec, mode="single"))
    payload = many_prefixes(120, second_octet=11)
    store_copy(spec, tmp_path / "appdata", active=payload, fetched_at=NOW)
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path, client=ForbiddenClient())

    scanner.scan_stage1(offline=True)

    assert scanner.report["sources"]["offline"] is True
    assert scanner.report["sources"]["providers"][0]["status"] == "offline"
    assert captured[0]["data"] == payload


# ------------------------------------------- 9/10. backup and bundled recovery
def test_a_corrupt_active_copy_is_replaced_by_the_backup(tmp_path, monkeypatch):
    spec = url_spec("url:backup")
    write_config(tmp_path, config(spec, mode="single"))
    backup = many_prefixes(120, second_octet=12)
    store_copy(
        spec,
        tmp_path / "appdata",
        active=b"garbage\n",
        backup=backup,
    )
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(
        tmp_path, client=FakeClient(HttpFetchError("down", retryable=False))
    )

    scanner.scan_stage1()

    provider = scanner.report["sources"]["providers"][0]
    assert provider["storage"] == "backup"
    assert provider["fallback"] is True
    assert captured[0]["data"] == backup


def test_a_corrupt_active_and_backup_fall_back_to_bundled(tmp_path, monkeypatch):
    bundled = tmp_path / "bundle" / "db.txt"
    bundled.parent.mkdir(parents=True)
    bundled.write_bytes(many_prefixes(120, second_octet=13))
    spec = url_spec("url:bundled", bundled="db.txt")
    write_config(tmp_path, config(spec, mode="single"))
    store_copy(
        spec,
        tmp_path / "appdata",
        active=b"garbage\n",
        backup=b"also garbage\n",
    )
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(
        tmp_path, client=FakeClient(HttpFetchError("down", retryable=False))
    )

    scanner.scan_stage1()

    provider = scanner.report["sources"]["providers"][0]
    assert provider["storage"] == "bundled"
    assert captured[0]["data"] == many_prefixes(120, second_octet=13)


# ------------------------------------------- 11. damaged merged generation
def test_a_damaged_merged_generation_is_rebuilt_from_the_provider(tmp_path, monkeypatch):
    source = tmp_path / "source.txt"
    source.write_bytes(body(["10.21.0.0/24"]))
    write_config(tmp_path, config(file_spec("file:one", source), mode="single"))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    make_scanner(tmp_path).scan_stage1()
    merged = merged_paths(tmp_path / "appdata")
    merged.active.write_bytes(b"junk\n")
    merged.manifest.write_text("{broken", encoding="utf-8")

    second = make_scanner(tmp_path, name="run2")
    second.scan_stage1()

    assert second.report["merged"]["result"] == "complete"
    assert_stage1_input_is_the_verified_snapshot(second, [captured[-1]])


# ------------------------------------------------------------- 12. cancellation
def test_cancel_before_preparation_never_touches_the_sources(tmp_path, monkeypatch):
    spec = file_spec("file:one", tmp_path / "one.txt")
    spec_path = tmp_path / "one.txt"
    spec_path.write_bytes(body(["10.22.0.0/24"]))
    write_config(tmp_path, config(spec, mode="single"))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path)
    scanner.cancel()

    assert scanner.full_scan(do_upload=False)["cancelled"] is True

    assert captured == []
    assert not merged_paths(tmp_path / "appdata").active.exists()
    assert snapshots(scanner) == []
    report = json.loads((scanner.workdir / "report.json").read_text(encoding="utf-8"))
    assert report["cancelled"] is True
    assert report["stats"]["stage1"] == 0


def test_cancel_during_stage1_stops_after_the_artifacts_are_written(tmp_path, monkeypatch):
    source = tmp_path / "source.txt"
    source.write_bytes(body(["10.23.0.0/24"]))
    write_config(tmp_path, config(file_spec("file:one", source), mode="single"))
    captured: list[dict] = []
    scanner = make_scanner(tmp_path)
    install_stage1(monkeypatch, captured, cancel=scanner.cancel)

    scanner.full_scan(do_upload=False)

    report = json.loads((scanner.workdir / "report.json").read_text(encoding="utf-8"))
    assert report["cancelled"] is True
    assert report["stats"]["stage1"] == 0
    assert (scanner.workdir / "stage1.json").is_file()
    assert (scanner.workdir / "stage1_source.json").is_file()
    assert snapshots(scanner) == []


def test_cancel_while_the_source_is_downloaded_skips_stage1(tmp_path, monkeypatch):
    spec = url_spec("url:slow")
    write_config(tmp_path, config(spec, mode="single"))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path)

    def slow_client(url, headers, timeout):  # noqa: ANN001 - mirrors HttpClient
        scanner.cancel()
        return response(many_prefixes(120, second_octet=14))

    scanner.source_client = slow_client
    scanner.scan_stage1()

    assert captured == []
    assert scanner.report["sources"]["snapshot_removed"] is True
    assert snapshots(scanner) == []


def test_a_rerun_after_a_cancelled_scan_succeeds(tmp_path, monkeypatch):
    source = tmp_path / "source.txt"
    source.write_bytes(body(["10.24.0.0/24"]))
    write_config(tmp_path, config(file_spec("file:one", source), mode="single"))
    captured: list[dict] = []
    first = make_scanner(tmp_path)
    install_stage1(monkeypatch, captured, cancel=first.cancel)
    first.full_scan(do_upload=False)

    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path, name="run2")
    scanner.full_scan(do_upload=False)

    report = json.loads((scanner.workdir / "report.json").read_text(encoding="utf-8"))
    assert report["cancelled"] is False
    assert report["stats"]["stage1"] == 1


# --------------------------------------------------- 14. rerun after a crash
def test_a_rerun_after_an_interrupted_publication_repairs_the_store(tmp_path, monkeypatch):
    source = tmp_path / "source.txt"
    source.write_bytes(body(["10.25.0.0/24"]))
    write_config(tmp_path, config(file_spec("file:one", source), mode="single"))
    merged = merged_paths(tmp_path / "appdata")
    merged.directory.mkdir(parents=True)
    # State a killed publication can leave: an old temporary and a lone
    # manifest whose partner never arrived.
    stale_temp = merged.directory / f".active.txt.{'a' * 32}.tmp"
    stale_temp.write_bytes(b"10.99.0.0/24\n")
    old = time.time() - 7200
    import os

    os.utime(stale_temp, (old, old))
    merged.manifest.write_text("{broken", encoding="utf-8")

    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path)
    scanner.scan_stage1()

    assert not stale_temp.exists()
    assert verify_merged(merged).ok is True
    assert_stage1_input_is_the_verified_snapshot(scanner, captured)


# ------------------------------------------------- 15. two parallel scans
def test_two_parallel_scans_with_their_own_workdirs_both_succeed(tmp_path, monkeypatch):
    source = tmp_path / "source.txt"
    source.write_bytes(body(["10.26.0.0/24", "10.26.1.0/24"]))
    write_config(tmp_path, config(file_spec("file:one", source), mode="single"))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    results: dict[str, object] = {}
    errors: dict[str, BaseException] = {}

    def work(name: str) -> None:
        scanner = make_scanner(tmp_path, name=name)
        for _ in range(200):
            try:
                scanner.scan_stage1()
            except RuntimeError as exc:
                if "another scan is preparing" not in str(exc):
                    errors[name] = exc
                    return
                time.sleep(0.01)
                continue
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors[name] = exc
                return
            results[name] = scanner
            return
        errors[name] = RuntimeError("the scan never acquired the merge lock")

    threads = [threading.Thread(target=work, args=(name,)) for name in ("a", "b")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)

    assert errors == {}
    assert set(results) == {"a", "b"}
    paths = {captured[0]["path"], captured[1]["path"]}
    assert len(paths) == 2
    assert captured[0]["data"] == captured[1]["data"] == source.read_bytes()
    assert verify_merged(merged_paths(tmp_path / "appdata")).ok is True
    for scanner in results.values():
        assert snapshots(scanner) == []


# ------------------------------------------------------------- old profiles
def test_an_old_profile_without_the_new_fields_still_scans(tmp_path, monkeypatch):
    from cfpicker.profiles import ProfileStore

    profile_path = tmp_path / "old-profile.json"
    profile_path.write_text(
        json.dumps({"api_base": "https://old.example", "stage1": {"max_ips": 50}}),
        encoding="utf-8",
    )
    profile = ProfileStore(profile_path, tmp_path / "secrets.enc").load()
    assert profile.stage1.source == ""

    spec = file_spec("file:one", tmp_path / "one.txt")
    (tmp_path / "one.txt").write_bytes(body(["10.27.0.0/24"]))
    save_specs(tmp_path / "appdata" / "sources" / "sources.json", config(spec, mode="single"))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = Scanner(
        profile,
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "scanner.log",
        sources_root=tmp_path / "appdata",
        bundled_dir=tmp_path / "bundle",
    )

    scanner.scan_stage1()

    assert captured[0]["data"] == body(["10.27.0.0/24"])
