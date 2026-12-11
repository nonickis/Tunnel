"""Runner integration: registry -> orchestrator -> per-run Stage 1 snapshot.

Every test uses temporary directories, a deterministic Stage 1 and canned HTTP
responses; nothing scans, downloads or starts Xray.
"""

from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path

import pytest

from cfpicker import runner as runner_module
from cfpicker.config import Profile
from cfpicker.runner import STAGE1_SNAPSHOT_NAME, Scanner
from cfpicker.source_update import HttpResponse
from cfpicker.sources import (
    SourceSpec,
    SourcesConfig,
    merged_paths,
    provider_paths as source_provider_paths,
    save_specs,
)
from cfpicker.stage1 import Stage1Outcome, inspect_source, parse_networks

WELL_KNOWN = "https://example.test/prefixes.txt"


# --------------------------------------------------------------------- helpers
def body(lines: list[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode("utf-8")


def many_prefixes(count: int, second_octet: int = 1) -> bytes:
    assert count <= 250
    return body([f"10.{second_octet}.{index}.0/24" for index in range(count)])


def response(payload: bytes, status: int = 200) -> HttpResponse:
    return HttpResponse(status=status, body=payload, url=WELL_KNOWN, headers={})


class FakeClient:
    def __init__(self, *responses: object) -> None:
        self.responses = list(responses)
        self.calls: list[str] = []

    def __call__(self, url, headers, timeout):  # noqa: ANN001 - matches HttpClient
        self.calls.append(url)
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, BaseException):
            raise item
        return item


class ForbiddenClient:
    def __call__(self, url, headers, timeout):  # pragma: no cover - must not run
        raise AssertionError("no HTTP request expected")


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


def file_spec(source_id: str, path: Path) -> SourceSpec:
    return SourceSpec(
        id=source_id,
        type="file",
        title=source_id,
        path=str(path),
        min_prefixes=1,
        priority=100,
    )


def merge_config(*specs: SourceSpec) -> SourcesConfig:
    return SourcesConfig(
        mode="merge", active_ids=tuple(spec.id for spec in specs), sources=tuple(specs)
    )


def write_config(tmp_path: Path, config: SourcesConfig) -> Path:
    return save_specs(tmp_path / "appdata" / "sources" / "sources.json", config)


def install_stage1(monkeypatch, captured: list[dict]) -> None:
    """Read the file Stage 1 was given and remember exactly those bytes."""

    async def fake_run_stage1(cfg, source, on_progress=None, cancelled=None, probe=None):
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


def make_scanner(tmp_path: Path, name: str = "run1", client=None) -> Scanner:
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


# ----------------------------------------------------------- default registry
def test_missing_sources_json_uses_the_drunkleen_default(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    client = FakeClient(response(many_prefixes(120)))
    scanner = make_scanner(tmp_path, client=client)

    scanner.scan_stage1()

    assert captured
    snapshot = captured[0]["path"]
    assert snapshot.parent == scanner.workdir
    assert snapshot.name.startswith(f"{STAGE1_SNAPSHOT_NAME}.")
    assert not (tmp_path / "appdata" / "sources" / "sources.json").exists()

    sources = scanner.report["sources"]
    assert sources["mode"] == "single"
    assert sources["offline"] is False
    assert [item["provider_id"] for item in sources["providers"]] == ["drunkleen"]
    assert sources["providers"][0]["status"] == "updated"
    assert sources["complete"] is True and sources["partial"] is False

    merged = scanner.report["merged"]
    assert merged["result"] == "complete"
    assert merged["source_count"] == 1
    assert merged["sha256"] == scanner.report["source"]["sha256"]
    assert merged["unique_prefixes"] == 120
    assert scanner.report["merge_errors"] == []

    legacy = scanner.report["source"]
    assert legacy["kind"] == "active"
    assert legacy["update_status"] == "updated"
    assert legacy["snapshot"] is True
    assert legacy["mode"] == "single"
    assert legacy["path"] == str(snapshot)
    assert Path(legacy["generation_path"]) == merged_paths(tmp_path / "appdata").active
    assert Path(legacy["generation_path"]).is_file()
    # The snapshot belonged to this run only.
    assert snapshots(scanner) == []


def test_report_json_and_stage1_source_carry_the_new_sections(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path, client=FakeClient(response(many_prefixes(120))))
    scanner.screen_tls = lambda candidates, limit=None: []  # type: ignore[assignment]

    scanner.full_scan(do_upload=False)

    on_disk = json.loads((scanner.workdir / "report.json").read_text(encoding="utf-8"))
    assert on_disk["sources"]["mode"] == "single"
    assert on_disk["merged"]["result"] == "complete"
    assert on_disk["merge_errors"] == []
    assert on_disk["source"]["snapshot"] is True

    source_doc = json.loads(
        (scanner.workdir / "stage1_source.json").read_text(encoding="utf-8")
    )
    assert source_doc["generation_path"] == on_disk["source"]["generation_path"]
    # Old keys are still there for the GUI/CLI/Android.
    for key in ("kind", "path", "source_url", "version", "sha256", "prefixes", "bytes"):
        assert key in source_doc


# ------------------------------------------------------------------ merge mode
def test_merge_config_unions_file_providers_and_verifies_the_snapshot(tmp_path, monkeypatch):
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_bytes(body(["10.1.0.0/24", "10.1.1.0/24"]))
    second.write_bytes(body(["10.1.0.0/24", "10.2.0.0/24"]))
    config = merge_config(file_spec("file:first", first), file_spec("file:second", second))
    write_config(tmp_path, config)
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path)

    scanner.scan_stage1()

    assert captured[0]["path"].parent == scanner.workdir
    assert captured[0]["data"] == body(["10.1.0.0/24", "10.1.1.0/24", "10.2.0.0/24"])
    assert hashlib.sha256(captured[0]["data"]).hexdigest() == scanner.report["source"]["sha256"]

    sources = scanner.report["sources"]
    assert sources["mode"] == "merge"
    assert [item["provider_id"] for item in sources["providers"]] == [
        "file:first",
        "file:second",
    ]
    assert sources["config"].endswith("sources.json")
    assert scanner.report["merged"]["unique_prefixes"] == 3
    assert scanner.report["merged"]["source_count"] == 2
    assert scanner.report["merge_errors"] == []
    assert scanner.report["source"]["kind"] == "merged"
    assert snapshots(scanner) == []


def test_one_missing_provider_yields_partial_but_still_scans(tmp_path, monkeypatch):
    present = tmp_path / "present.txt"
    present.write_bytes(body(["10.3.0.0/24"]))
    missing = tmp_path / "not-there.txt"
    config = merge_config(
        file_spec("file:present", present), file_spec("file:missing", missing)
    )
    write_config(tmp_path, config)
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path)

    candidates = scanner.scan_stage1()

    assert candidates and captured[0]["data"] == body(["10.3.0.0/24"])
    assert scanner.report["merged"]["result"] == "partial"
    assert scanner.report["sources"]["partial"] is True
    assert [item["provider_id"] for item in scanner.report["merge_errors"]] == ["file:missing"]
    assert scanner.report["source"]["kind"] == "merged"
    assert scanner.report["source"]["update_error"]


def test_offline_merge_uses_stored_copies_without_http(tmp_path, monkeypatch):
    stored_a = url_spec("url:a")
    stored_b = url_spec("url:b")
    for spec, payload in (
        (stored_a, body(["10.4.0.0/24"])),
        (stored_b, body(["10.5.0.0/24"])),
    ):
        paths = source_provider_paths(spec, root=tmp_path / "appdata")
        paths.directory.mkdir(parents=True, exist_ok=True)
        paths.active.write_bytes(payload)
    write_config(tmp_path, merge_config(stored_a, stored_b))
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    scanner = make_scanner(tmp_path, client=ForbiddenClient())

    scanner.scan_stage1(offline=True)

    assert captured[0]["data"] == body(["10.4.0.0/24", "10.5.0.0/24"])
    assert scanner.report["sources"]["offline"] is True
    assert [item["status"] for item in scanner.report["sources"]["providers"]] == [
        "offline",
        "offline",
    ]
    assert scanner.report["source"]["update_status"] == "offline"


def test_invalid_sources_json_fails_with_a_clear_error(tmp_path, monkeypatch):
    config_path = tmp_path / "appdata" / "sources" / "sources.json"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text("{not json", encoding="utf-8")
    install_stage1(monkeypatch, [])
    scanner = make_scanner(tmp_path)

    with pytest.raises(RuntimeError) as exc:
        scanner.scan_stage1()

    assert "sources configuration is invalid" in str(exc.value)
    assert snapshots(scanner) == []


# ------------------------------------------------------- one snapshot per run
def test_two_runs_get_their_own_snapshot(tmp_path, monkeypatch):
    config = merge_config(
        file_spec("file:first", tmp_path / "first.txt"),
    )
    (tmp_path / "first.txt").write_bytes(body(["10.6.0.0/24"]))
    write_config(tmp_path, config)
    seen: list[tuple[Path, bytes]] = []

    async def fake_run_stage1(cfg, source, on_progress=None, cancelled=None, probe=None):
        path = Path(source)
        seen.append((path, path.read_bytes()))
        return Stage1Outcome(
            candidates=[], tested=0, skipped=0, pool_size=0, elapsed_s=0.0,
            source=inspect_source(path),
        )

    monkeypatch.setattr(runner_module, "run_stage1", fake_run_stage1)

    first = make_scanner(tmp_path, "run1")
    first.scan_stage1()
    second = make_scanner(tmp_path, "run2")
    second.scan_stage1()

    assert seen[0][0].parent == first.workdir
    assert seen[1][0].parent == second.workdir
    assert seen[0][0].name.startswith(f"{STAGE1_SNAPSHOT_NAME}.")
    assert seen[1][0].name.startswith(f"{STAGE1_SNAPSHOT_NAME}.")
    assert seen[0][0] != seen[1][0]
    assert seen[0][1] == seen[1][1]
    assert first.report["source"]["path"] != second.report["source"]["path"]
    assert snapshots(first) == [] and snapshots(second) == []


# ------------------------------------------------------------ busy and manual
def test_a_second_scan_is_refused_while_the_first_prepares(tmp_path, monkeypatch):
    spec = url_spec("url:slow")
    write_config(tmp_path, SourcesConfig(mode="single", active_ids=(spec.id,), sources=(spec,)))
    install_stage1(monkeypatch, [])
    started = threading.Event()
    release = threading.Event()

    def slow_client(url, headers, timeout):  # noqa: ANN001 - mirrors HttpClient
        started.set()
        assert release.wait(10), "the first scan never finished"
        return response(body(["10.7.0.0/24"]))

    first = make_scanner(tmp_path, "run1", client=slow_client)
    failures: list[BaseException] = []

    def work() -> None:
        try:
            first.scan_stage1()
        except BaseException as exc:  # noqa: BLE001 - recorded for the assertion
            failures.append(exc)

    thread = threading.Thread(target=work)
    thread.start()
    try:
        assert started.wait(10), "the first scan did not reach the updater"
        second = make_scanner(tmp_path, "run2", client=ForbiddenClient())
        with pytest.raises(RuntimeError) as exc:
            second.scan_stage1()
        assert "another scan is preparing" in str(exc.value)
        assert snapshots(second) == []
    finally:
        release.set()
        thread.join(10)

    assert not thread.is_alive()
    assert failures == []
    assert first.report["source"]["sha256"] == hashlib.sha256(
        body(["10.7.0.0/24"])
    ).hexdigest()


def test_manual_source_bypasses_the_registry_and_snapshot(tmp_path, monkeypatch):
    captured: list[dict] = []
    install_stage1(monkeypatch, captured)
    user_file = tmp_path / "manual.txt"
    user_file.write_bytes(many_prefixes(100, second_octet=8))
    scanner = make_scanner(tmp_path, client=ForbiddenClient())

    scanner.scan_stage1(source=user_file)

    assert captured[0]["path"] == user_file
    assert scanner.report["sources"]["mode"] == "manual"
    assert scanner.report["merged"] is None
    assert scanner.report["merge_errors"] == []
    assert scanner.report["source"]["kind"] == "manual"
    assert scanner.report["source"]["snapshot"] is False
    assert snapshots(scanner) == []
