"""Runner lifecycle: snapshot -> Stage 1 -> artifacts -> snapshot removal.

The snapshot only exists for Stage 1, so the documents written afterwards must
still make sense: they name the snapshot that was used, say it was removed, and
point at the shared generation that remains on disk.  A failed Stage 1, a
cancelled scan or a failed report write must never leave a snapshot behind or
look like a successful run.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import pytest

from cfpicker import paths as paths_module
from cfpicker import runner as runner_module
from cfpicker.config import Profile
from cfpicker.runner import STAGE1_SNAPSHOT_NAME, Scanner
from cfpicker.sources import SourceSpec, merged_paths, save_specs
from cfpicker.sources.store import directory_name
from cfpicker.stage1 import Stage1Outcome, inspect_source, parse_networks
from cfpicker.stage1_sources import prepare_stage1_source  # noqa: F401 - import check
from cfpicker.sources.merge import acquire_merged_lock


# --------------------------------------------------------------------- helpers
def body(lines: list[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode("utf-8")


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


def write_config(tmp_path: Path, *specs: SourceSpec) -> Path:
    from cfpicker.sources import SourcesConfig

    config = SourcesConfig(
        mode="merge" if len(specs) > 1 else "single",
        active_ids=tuple(spec.id for spec in specs),
        sources=tuple(specs),
    )
    return save_specs(tmp_path / "appdata" / "sources" / "sources.json", config)


def install_stage1(monkeypatch, captured: list[dict], *, failure: BaseException | None = None) -> None:
    async def fake_run_stage1(cfg, source, on_progress=None, cancelled=None, probe=None):
        if failure is not None:
            raise failure
        path = Path(source)
        captured.append({"path": path, "data": path.read_bytes()})
        return Stage1Outcome(
            candidates=[
                {
                    "ip": "104.16.1.2",
                    "latency_ms": 10,
                    "prefix": "104.16.1.0/24",
                    "prefix16": "104.16",
                    "source": path.name,
                    "stage1_ok": True,
                }
            ],
            tested=1,
            skipped=0,
            pool_size=len(parse_networks(path)),
            elapsed_s=0.0,
            source=inspect_source(path),
        )

    monkeypatch.setattr(runner_module, "run_stage1", fake_run_stage1)


def make_scanner(tmp_path: Path, *, events: list[dict] | None = None, client=None) -> Scanner:
    return Scanner(
        Profile(vless_uuid="11111111-2222-3333-4444-555555555555", xray_path="xray"),
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "logs" / "scanner.log",
        on_event=events.append if events is not None else None,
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


# ------------------------------------------------------------- after Stage 1
def test_the_report_survives_the_snapshot_being_removed(tmp_path, monkeypatch):
    spec = file_spec("file:one", provider(tmp_path, "one.txt", body(["10.1.0.0/24"])))
    write_config(tmp_path, spec)
    captured: list[dict] = []
    events: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path, events=events)

    scanner.scan_stage1()

    snapshot = captured[0]["path"]
    assert not snapshot.exists()
    assert snapshots(scanner) == []

    document = json.loads(
        (scanner.workdir / "stage1_source.json").read_text(encoding="utf-8")
    )
    assert document["snapshot"] is True
    assert document["snapshot_lifetime"] == "stage1"
    assert document["snapshot_removed"] is True
    assert document["path"] == str(snapshot)
    assert not Path(document["path"]).exists()
    assert Path(document["generation_path"]).is_file()

    assert scanner.report["sources"]["snapshot"] == str(snapshot)
    assert scanner.report["sources"]["snapshot_removed"] is True
    assert scanner.report["stage1_stats"]["source"]["snapshot_removed"] is True

    kinds = [event["event"] for event in events]
    assert "source_ready" in kinds
    assert "source_snapshot_removed" in kinds
    assert kinds.index("source_snapshot_removed") > kinds.index("stage1_done")


def test_a_failed_stage1_removes_the_snapshot_and_writes_nothing(tmp_path, monkeypatch):
    spec = file_spec("file:one", provider(tmp_path, "one.txt", body(["10.2.0.0/24"])))
    write_config(tmp_path, spec)
    events: list[dict] = []
    install_stage1(monkeypatch, [], failure=RuntimeError("stage 1 exploded"))
    scanner = make_scanner(tmp_path, events=events)

    with pytest.raises(RuntimeError, match="stage 1 exploded"):
        scanner.scan_stage1()

    assert snapshots(scanner) == []
    assert not (scanner.workdir / "stage1.json").exists()
    assert not (scanner.workdir / "stage1_source.json").exists()
    assert scanner.report["sources"]["snapshot_removed"] is True
    probe = acquire_merged_lock(merged_paths(tmp_path / "appdata"))
    probe.release()

    # The next run is unaffected by the crash.
    install_stage1(monkeypatch, [])
    scanner.scan_stage1()
    assert snapshots(scanner) == []


def test_a_failed_full_scan_still_writes_a_diagnostics_report(tmp_path, monkeypatch):
    spec = file_spec("file:one", provider(tmp_path, "one.txt", body(["10.2.1.0/24"])))
    write_config(tmp_path, spec)
    install_stage1(monkeypatch, [], failure=RuntimeError("stage 1 exploded"))
    scanner = make_scanner(tmp_path)

    with pytest.raises(RuntimeError, match="stage 1 exploded"):
        scanner.full_scan(do_upload=False)

    document = json.loads((scanner.workdir / "report.json").read_text(encoding="utf-8"))
    assert "stage 1 exploded" in document["stage1_error"]
    assert document["cancelled"] is False
    assert document["sources"]["snapshot_removed"] is True
    assert "stats" not in document  # nothing pretends to have run
    assert snapshots(scanner) == []


def test_cancel_before_stage1_prepares_nothing_at_all(tmp_path, monkeypatch):
    spec = file_spec("file:one", provider(tmp_path, "one.txt", body(["10.3.0.0/24"])))
    write_config(tmp_path, spec)
    events: list[dict] = []
    install_stage1(monkeypatch, [], failure=AssertionError("Stage 1 must not run"))
    scanner = make_scanner(tmp_path, events=events)
    scanner.cancel()

    assert scanner.scan_stage1() == []

    kinds = [event["event"] for event in events]
    assert "stage1_cancelled" in kinds
    # A stopped scan does not download, merge or copy anything.
    assert "source_prepare" not in kinds
    assert snapshots(scanner) == []
    assert not (scanner.workdir / "stage1.json").exists()
    assert not (scanner.workdir / "stage1_source.json").exists()
    assert scanner.report.get("sources") is None


def test_cancel_while_the_source_prepares_never_starts_stage1(tmp_path, monkeypatch):
    payload = body([f"10.4.{index}.0/24" for index in range(120)])
    spec = SourceSpec(
        id="url:slow",
        type="url",
        title="slow",
        url="https://example.test/slow.txt",
        ttl_hours=24,
        min_prefixes=1,
        priority=100,
    )
    from cfpicker.sources import SourcesConfig
    from cfpicker.source_update import HttpResponse

    save_specs(
        tmp_path / "appdata" / "sources" / "sources.json",
        SourcesConfig(mode="single", active_ids=(spec.id,), sources=(spec,)),
    )
    events: list[dict] = []
    scanner = make_scanner(tmp_path, events=events)

    def cancelling_client(url, headers, timeout):  # noqa: ANN001 - mirrors HttpClient
        scanner.cancel()
        return HttpResponse(status=200, body=payload, url=url, headers={})

    scanner.source_client = cancelling_client
    install_stage1(monkeypatch, [], failure=AssertionError("Stage 1 must not run"))

    assert scanner.scan_stage1() == []
    assert snapshots(scanner) == []
    assert "stage1_cancelled" in [event["event"] for event in events]
    assert scanner.report["sources"]["snapshot_removed"] is True


def test_a_failed_report_write_is_surfaced_after_the_snapshot_is_gone(tmp_path, monkeypatch):
    spec = file_spec("file:one", provider(tmp_path, "one.txt", body(["10.5.0.0/24"])))
    write_config(tmp_path, spec)
    install_stage1(monkeypatch, [])
    scanner = make_scanner(tmp_path, events=[])
    scanner.screen_tls = lambda candidates, limit=None: []  # type: ignore[assignment]

    original = runner_module.write_json_atomic

    def failing(path, payload):  # noqa: ANN001 - mirrors the real signature
        if Path(path).name == "report.json":
            raise OSError(28, "no space left on device")
        return original(path, payload)

    monkeypatch.setattr(runner_module, "write_json_atomic", failing)
    with pytest.raises(OSError, match="no space left"):
        scanner.full_scan(do_upload=False)

    assert snapshots(scanner) == []
    assert (scanner.workdir / "stage1.json").is_file()
    assert (scanner.workdir / "stage1_source.json").is_file()


def test_a_report_from_an_older_build_keeps_its_shape(tmp_path, monkeypatch):
    spec = file_spec("file:one", provider(tmp_path, "one.txt", body(["10.6.0.0/24"])))
    write_config(tmp_path, spec)
    install_stage1(monkeypatch, [])
    scanner = make_scanner(tmp_path)
    scanner.screen_tls = lambda candidates, limit=None: []  # type: ignore[assignment]
    legacy = {
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:01:00+00:00",
        "elapsed_s": 60.0,
        "cancelled": False,
        "engine_version": "0",
        "source": {"kind": "active", "path": "old.txt", "sha256": "a" * 64},
        "stage1": [],
        "stage1_stats": {},
        "stats": {"stage1": 0},
    }
    (scanner.workdir / "report.json").write_text(json.dumps(legacy), encoding="utf-8")

    scanner.full_scan(do_upload=False)

    current = json.loads((scanner.workdir / "report.json").read_text(encoding="utf-8"))
    assert set(legacy) <= set(current)
    assert current["sources"]["mode"] == "single"
    assert "merged" in current and "merge_errors" in current


def test_a_partial_merge_is_reported_and_never_looks_complete(tmp_path, monkeypatch):
    present = provider(tmp_path, "present.txt", body(["10.7.0.0/24"]))
    missing = tmp_path / "missing.txt"
    write_config(
        tmp_path, file_spec("file:present", present), file_spec("file:missing", missing)
    )
    install_stage1(monkeypatch, [])
    scanner = make_scanner(tmp_path)
    scanner.screen_tls = lambda candidates, limit=None: []  # type: ignore[assignment]

    scanner.full_scan(do_upload=False)

    assert scanner.report["sources"]["partial"] is True
    assert scanner.report["sources"]["complete"] is False
    assert scanner.report["merged"]["result"] == "partial"
    assert scanner.report["merged"]["complete"] is False
    assert [item["provider_id"] for item in scanner.report["merge_errors"]] == [
        "file:missing"
    ]
    assert scanner.report["source"]["update_status"] == "partial"
    assert scanner.report["stats"]["stage1"] >= 1


# --------------------------------------------------------------- workdir hygiene
def test_abandoned_snapshot_temporaries_are_removed_and_others_are_spared(tmp_path):
    scanner = make_scanner(tmp_path)
    stale = scanner.workdir / f".{STAGE1_SNAPSHOT_NAME}.abcd.txt.{'a' * 32}.tmp"
    stale.write_bytes(b"partial")
    old = time.time() - runner_module.STAGE1_SNAPSHOT_TEMP_MAX_AGE - 60
    os.utime(stale, (old, old))
    young = scanner.workdir / f".{STAGE1_SNAPSHOT_NAME}.ef01.txt.{'b' * 32}.tmp"
    young.write_bytes(b"in flight")
    unrelated = scanner.workdir / "notes.txt"
    unrelated.write_text("keep", encoding="utf-8")
    snapshot_like = scanner.workdir / f"{STAGE1_SNAPSHOT_NAME}.1234.txt"
    snapshot_like.write_bytes(b"10.1.0.0/24\n")

    removed = scanner._cleanup_snapshot_temp()

    assert removed == [stale]
    assert not stale.exists()
    assert young.exists()
    assert unrelated.exists()
    assert snapshot_like.exists()


def test_two_scanners_sharing_one_workdir_never_share_a_snapshot(tmp_path, monkeypatch):
    payload = body([f"10.8.{index}.0/24" for index in range(120)])
    spec = SourceSpec(
        id="url:slow",
        type="url",
        title="slow",
        url="https://example.test/slow.txt",
        ttl_hours=24,
        min_prefixes=1,
        priority=100,
    )
    from cfpicker.sources import SourcesConfig

    save_specs(
        tmp_path / "appdata" / "sources" / "sources.json",
        SourcesConfig(mode="single", active_ids=(spec.id,), sources=(spec,)),
    )
    started = threading.Event()
    release = threading.Event()

    def slow_client(url, headers, timeout):  # noqa: ANN001 - mirrors HttpClient
        started.set()
        assert release.wait(10), "the first scan never finished preparing"
        from cfpicker.source_update import HttpResponse

        return HttpResponse(status=200, body=payload, url=url, headers={})

    first = make_scanner(tmp_path)
    first.source_client = slow_client
    install_stage1(monkeypatch, [])
    failures: list[BaseException] = []

    def work() -> None:
        try:
            first.scan_stage1()
        except BaseException as exc:  # noqa: BLE001 - checked below
            failures.append(exc)

    thread = threading.Thread(target=work)
    thread.start()
    try:
        assert started.wait(10)
        second_events: list[dict] = []
        second = Scanner(
            first.profile,
            workdir=first.workdir,
            log_path=tmp_path / "second.log",
            on_event=second_events.append,
            sources_root=tmp_path / "appdata",
            bundled_dir=tmp_path / "bundle",
        )
        with pytest.raises(RuntimeError, match="another scan is preparing"):
            second.scan_stage1()
        assert snapshots(second) == []
        assert "source_busy" in [event["event"] for event in second_events]
    finally:
        release.set()
        thread.join(20)

    assert failures == []
    assert thread.is_alive() is False
    assert snapshots(first) == []

    # A later run in the same workdir succeeds and gets its own name.
    third = Scanner(
        first.profile,
        workdir=first.workdir,
        log_path=tmp_path / "third.log",
        sources_root=tmp_path / "appdata",
        bundled_dir=tmp_path / "bundle",
    )
    third.source_client = ForbiddenClient()
    third.scan_stage1()
    assert snapshots(third) == []


# ---------------------------------------------------- single-pipeline and paths
def test_gui_and_android_have_no_source_bypass():
    root = Path(__file__).resolve().parents[1]
    for relative in ("desktop/gui.py", "android/main.py"):
        text = (root / relative).read_text(encoding="utf-8")
        assert "Scanner(" in text, relative
        for forbidden in (
            "prepare_stage1_source",
            "resolve_provider_source",
            "update_source",
            "sources.merge",
            "sources.registry",
        ):
            assert forbidden not in text, f"{relative} bypasses the pipeline via {forbidden}"


def test_app_data_dir_and_provider_names_are_portable(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setattr(paths_module.sys, "platform", "win32")
    assert paths_module.app_data_dir() == tmp_path / "local" / "CloudflarePicker"

    monkeypatch.setattr(paths_module.sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert paths_module.app_data_dir() == tmp_path / "xdg" / "CloudflarePicker"

    # ":" is legal in an id but illegal in a Windows file name.
    assert directory_name("url:example") == "url%3Aexample"
    merged = merged_paths(tmp_path / "appdata")
    assert merged.active.parent.parent == tmp_path / "appdata" / "sources"
