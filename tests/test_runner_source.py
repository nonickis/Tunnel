"""Stage 1 integration: DrunkLeen database update, fallback and reporting.

`run_stage1` is replaced by a deterministic outcome and the HTTP client is a
fake; nothing scans, downloads or touches the network.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cfpicker import runner as runner_module
from cfpicker.config import Profile
from cfpicker.runner import Scanner
from cfpicker.source_db import (
    MIN_PREFIXES,
    default_source_metadata,
    get_source_paths,
)
from cfpicker.source_update import HttpFetchError, HttpResponse
from cfpicker.stage1 import Stage1Outcome, inspect_source
from cfpicker.stage2_checkpoint import pair_fingerprint

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
URL = "https://raw.githubusercontent.com/drunkleen/ip-scanner/master/assets/ipv4.txt"


def prefixes(count: int) -> str:
    return "\n".join(f"1.{i // 250}.{i % 250}.0/24" for i in range(count)) + "\n"


NEW_BODY = prefixes(140).encode("utf-8")
OLD_BODY = prefixes(120).encode("utf-8")


class FakeClient:
    def __init__(self, *responses) -> None:
        self.responses = list(responses)
        self.calls: list[dict] = []

    def __call__(self, url, headers, timeout):
        self.calls.append({"url": url, "headers": dict(headers), "timeout": timeout})
        item = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        if isinstance(item, BaseException):
            raise item
        return item


class ForbiddenClient:
    def __call__(self, url, headers, timeout):  # pragma: no cover - must not run
        raise AssertionError("no HTTP request expected")


def response(body: bytes = NEW_BODY, status: int = 200, headers=None) -> HttpResponse:
    return HttpResponse(status=status, body=body, url=URL, headers=dict(headers or {}))


def make_paths(tmp_path: Path, bundled: bytes | None = None):
    bundled_path = tmp_path / "bundle" / "drunkleen_ipv4.txt"
    if bundled is not None:
        bundled_path.parent.mkdir(parents=True, exist_ok=True)
        bundled_path.write_bytes(bundled)
    return get_source_paths(root=tmp_path / "appdata", bundled=bundled_path)


def write_metadata(paths, **values) -> dict:
    document = default_source_metadata(
        sha256="a" * 64,
        version=f"sha256:{'a' * 64}",
        fetched_at=(NOW - timedelta(hours=30)).isoformat(),
        checked_at=(NOW - timedelta(hours=30)).isoformat(),
        bytes=len(OLD_BODY),
        prefixes=120,
        status="ok",
    )
    document.update(values)
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.metadata.write_text(json.dumps(document), encoding="utf-8")
    return document


def install_stage1(monkeypatch, paths, source_paths=None) -> None:
    """Replace Stage 1 itself; the source pipeline stays real."""

    def fake_outcome(src: Path) -> Stage1Outcome:
        info = inspect_source(src)
        return Stage1Outcome(
            candidates=[
                {
                    "ip": "104.16.1.2",
                    "latency_ms": 120,
                    "prefix": "104.16.1.0/24",
                    "prefix16": "104.16",
                    "source": Path(src).name,
                    "stage1_ok": True,
                }
            ],
            tested=1,
            skipped=0,
            pool_size=1,
            elapsed_s=0.1,
            source=info,
        )

    async def fake_run_stage1(cfg, source, on_progress=None, cancelled=None, probe=None):
        return fake_outcome(Path(source))

    monkeypatch.setattr(runner_module, "run_stage1", fake_run_stage1)


def make_scanner(tmp_path, client=None) -> Scanner:
    return Scanner(
        Profile(vless_uuid="11111111-2222-3333-4444-555555555555", xray_path="xray"),
        workdir=tmp_path / "artifacts",
        log_path=tmp_path / "logs" / "scanner.log",
        source_client=client,
        sources_root=tmp_path / "appdata",
        bundled_dir=tmp_path / "bundle",
    )


# --------------------------------------------------------------- automatic DB
def test_first_run_downloads_then_stage1_uses_active(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    install_stage1(monkeypatch, paths)
    client = FakeClient(response())
    scanner = make_scanner(tmp_path, client)

    candidates = scanner.scan_stage1()

    assert candidates
    assert len(client.calls) == 1 and client.calls[0]["url"] == URL
    assert paths.active.read_bytes() == NEW_BODY
    source = scanner.report["source"]
    assert source["kind"] == "active"
    assert source["update_status"] == "updated"
    assert source["source_url"] == URL
    assert source["version"].startswith("sha256:")
    assert source["sha256"] == source["version"].split(":")[1]
    assert source["prefixes"] == 140
    assert source["update_error"] is None
    assert source["fallback_reason"] is None
    # Stage 1 read this run's snapshot, never the shared provider file.
    snapshot = Path(source["path"])
    assert snapshot.parent == scanner.workdir
    assert snapshot.name.startswith(f"{runner_module.STAGE1_SNAPSHOT_NAME}.")
    assert candidates[0]["source"] == snapshot.name
    assert source["generation_path"] == str(paths.directory.parent / "_merged" / "active.txt")


def test_fresh_database_makes_no_request(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.active.write_bytes(OLD_BODY)
    write_metadata(paths, fetched_at=datetime.now(timezone.utc).isoformat())
    install_stage1(monkeypatch, paths)
    scanner = make_scanner(tmp_path, ForbiddenClient())

    scanner.scan_stage1()

    assert scanner.report["source"]["kind"] == "active"
    assert scanner.report["source"]["update_status"] == "skipped"


def test_304_uses_the_existing_active_database(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.active.write_bytes(OLD_BODY)
    write_metadata(paths, etag='"v1"')
    install_stage1(monkeypatch, paths)
    client = FakeClient(response(b"", status=304, headers={"ETag": '"v2"'}))
    scanner = make_scanner(tmp_path, client)

    scanner.scan_stage1()

    assert paths.active.read_bytes() == OLD_BODY
    source = scanner.report["source"]
    assert source["kind"] == "active"
    assert source["update_status"] == "not_modified"
    assert source["sha256"] == __import__("hashlib").sha256(OLD_BODY).hexdigest()


def test_download_failure_keeps_working_active(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.active.write_bytes(OLD_BODY)
    install_stage1(monkeypatch, paths)
    client = FakeClient(HttpFetchError("HTTP 404", 404, retryable=False))
    scanner = make_scanner(tmp_path, client)

    candidates = scanner.scan_stage1()

    assert candidates
    source = scanner.report["source"]
    assert source["kind"] == "active"
    assert source["update_status"] == "failed"
    assert "HTTP 404" in source["update_error"]
    assert (scanner.workdir / "stage1.json").exists()


def test_download_failure_without_active_uses_backup(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.backup.write_bytes(OLD_BODY)
    install_stage1(monkeypatch, paths)
    scanner = make_scanner(
        tmp_path, FakeClient(HttpFetchError("network error", retryable=False))
    )

    scanner.scan_stage1()

    source = scanner.report["source"]
    assert source["kind"] == "backup"
    assert source["update_status"] == "failed"
    assert source["fallback_reason"] == "active_missing"
    assert source["prefixes"] == 120


def test_download_failure_without_local_copies_uses_bundled(tmp_path, monkeypatch):
    paths = make_paths(tmp_path, bundled=NEW_BODY)
    install_stage1(monkeypatch, paths)
    scanner = make_scanner(
        tmp_path, FakeClient(HttpFetchError("network error", retryable=False))
    )

    scanner.scan_stage1()

    source = scanner.report["source"]
    assert source["kind"] == "bundled"
    assert source["update_status"] == "failed"
    assert source["fallback_reason"] == "active_missing; backup_missing"
    assert paths.active.exists() is False  # nothing was written on failure


def test_all_sources_invalid_raises_a_clear_error(tmp_path, monkeypatch):
    paths = make_paths(tmp_path, bundled=b"garbage\n")
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.active.write_text("junk\n", encoding="utf-8")
    paths.backup.write_text("", encoding="utf-8")
    install_stage1(monkeypatch, paths)
    scanner = make_scanner(
        tmp_path, FakeClient(HttpFetchError("network error", retryable=False))
    )

    with pytest.raises(RuntimeError) as exc:
        scanner.scan_stage1()

    message = str(exc.value)
    assert "no usable source for stage 1" in message
    assert "drunkleen" in message
    assert "active: no_prefixes" in message
    assert "backup: empty" in message
    assert "bundled: no_prefixes" in message
    assert not (scanner.workdir / "stage1.json").exists()


# ------------------------------------------------------------------- manual
def test_manual_source_is_never_downloaded_or_copied(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    install_stage1(monkeypatch, paths)
    user_file = tmp_path / "my_list.txt"
    user_file.write_bytes(OLD_BODY)
    scanner = make_scanner(tmp_path, ForbiddenClient())

    scanner.scan_stage1(source=user_file)

    assert user_file.read_bytes() == OLD_BODY
    assert not paths.active.exists()
    source = scanner.report["source"]
    assert source["kind"] == "manual"
    assert source["update_status"] == "manual"
    assert source["path"] == str(user_file)
    assert source["prefixes"] == 120
    assert source["fetched_at"] is None


def test_profile_source_is_manual_too(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    install_stage1(monkeypatch, paths)
    user_file = tmp_path / "profile_list.txt"
    user_file.write_bytes(OLD_BODY)
    scanner = make_scanner(tmp_path, ForbiddenClient())
    scanner.profile.stage1.source = str(user_file)

    scanner.scan_stage1()

    assert scanner.report["source"]["kind"] == "manual"
    assert not paths.active.exists()


def test_invalid_manual_source_fails_clearly(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    install_stage1(monkeypatch, paths)
    user_file = tmp_path / "bad_list.txt"
    user_file.write_text("nope\n", encoding="utf-8")
    scanner = make_scanner(tmp_path, ForbiddenClient())

    with pytest.raises(RuntimeError) as exc:
        scanner.scan_stage1(source=user_file)

    assert "manual source is not usable" in str(exc.value)


# ------------------------------------------------------------------ offline
def test_offline_skips_http_and_uses_local_database(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    paths.directory.mkdir(parents=True, exist_ok=True)
    paths.active.write_bytes(OLD_BODY)
    install_stage1(monkeypatch, paths)
    scanner = make_scanner(tmp_path, ForbiddenClient())

    scanner.scan_stage1(offline=True)

    source = scanner.report["source"]
    assert source["kind"] == "active"
    assert source["update_status"] == "offline"
    assert source["update_error"] is None
    assert source["prefixes"] == 120


# ------------------------------------------------------------------ reporting
def test_stage1_artifacts_keep_old_format_and_add_source(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    install_stage1(monkeypatch, paths)
    scanner = make_scanner(tmp_path, FakeClient(response()))

    scanner.scan_stage1()

    stage1 = json.loads((scanner.workdir / "stage1.json").read_text(encoding="utf-8"))
    assert isinstance(stage1, list) and stage1[0]["ip"] == "104.16.1.2"
    source_doc = json.loads(
        (scanner.workdir / "stage1_source.json").read_text(encoding="utf-8")
    )
    required = {
        "kind", "path", "source_url", "version", "sha256", "prefixes", "bytes",
        "fetched_at", "checked_at", "update_status", "update_error", "fallback_reason",
    }
    assert required <= set(source_doc)
    assert source_doc["kind"] == "active"


def test_report_json_contains_the_source_object(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    install_stage1(monkeypatch, paths)
    scanner = make_scanner(tmp_path, FakeClient(response()))
    scanner.screen_tls = lambda candidates, limit=None: []  # type: ignore[assignment]

    report = scanner.full_scan(do_upload=False)

    on_disk = json.loads((scanner.workdir / "report.json").read_text(encoding="utf-8"))
    assert on_disk["source"]["kind"] == "active"
    assert on_disk["source"]["update_status"] == "updated"
    assert report["source"]["sha256"] == on_disk["source"]["sha256"]
    # Old report fields are untouched.
    for key in ("started_at", "finished_at", "elapsed_s", "engine_version", "stats"):
        assert key in on_disk
    assert on_disk["stats"]["stage1"] == 1
    assert on_disk["stage1_stats"]["source"]["sha256"] == on_disk["source"]["sha256"]


def test_source_does_not_change_stage2_fingerprints(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    install_stage1(monkeypatch, paths)
    scanner = make_scanner(tmp_path, FakeClient(response()))
    profile = scanner.profile
    before = {
        transport.name: pair_fingerprint(profile, transport, profile.e2e)
        for transport in profile.transports
    }

    scanner.scan_stage1()

    after = {
        transport.name: pair_fingerprint(profile, transport, profile.e2e)
        for transport in profile.transports
    }
    assert after == before


def _assert_legacy_source_fields(source: dict, expected_path: Path) -> None:
    """The five SourceInfo fields from before the Source DB integration."""
    assert set(source) >= {"path", "sha256", "prefixes", "bytes", "loaded_at"}
    assert isinstance(source["path"], str) and Path(source["path"]) == expected_path
    assert isinstance(source["sha256"], str)
    assert len(source["sha256"]) == 64
    int(source["sha256"], 16)  # hexadecimal
    assert isinstance(source["prefixes"], int) and source["prefixes"] >= MIN_PREFIXES
    assert isinstance(source["bytes"], int) and source["bytes"] > 0
    assert isinstance(source["loaded_at"], str)
    datetime.fromisoformat(source["loaded_at"])


def test_report_source_keeps_legacy_fields_automatic(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    install_stage1(monkeypatch, paths)
    scanner = make_scanner(tmp_path, FakeClient(response()))
    scanner.screen_tls = lambda candidates, limit=None: []  # type: ignore[assignment]

    scanner.full_scan(do_upload=False)

    on_disk = json.loads((scanner.workdir / "report.json").read_text(encoding="utf-8"))
    snapshot = Path(on_disk["source"]["path"])
    assert snapshot.parent == scanner.workdir
    assert snapshot.name.startswith(f"{runner_module.STAGE1_SNAPSHOT_NAME}.")
    _assert_legacy_source_fields(on_disk["source"], snapshot)
    assert on_disk["source"]["sha256"] == on_disk["stage1_stats"]["source"]["sha256"]
    # loaded_at is the Stage 1 read time (SourceInfo), not an update timestamp.
    assert on_disk["source"]["loaded_at"] == on_disk["stage1_stats"]["source"]["loaded_at"]


def test_report_source_keeps_legacy_fields_manual(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    install_stage1(monkeypatch, paths)
    user_file = tmp_path / "manual_list.txt"
    user_file.write_bytes(OLD_BODY)
    scanner = make_scanner(tmp_path, ForbiddenClient())
    scanner.screen_tls = lambda candidates, limit=None: []  # type: ignore[assignment]

    scanner.full_scan(source=user_file, do_upload=False)

    on_disk = json.loads((scanner.workdir / "report.json").read_text(encoding="utf-8"))
    _assert_legacy_source_fields(on_disk["source"], user_file)
    assert on_disk["source"]["kind"] == "manual"
    assert on_disk["source"]["sha256"] == on_disk["stage1_stats"]["source"]["sha256"]
    assert on_disk["source"]["loaded_at"] == on_disk["stage1_stats"]["source"]["loaded_at"]


def test_diagnostics_show_the_source(tmp_path, monkeypatch):
    paths = make_paths(tmp_path)
    install_stage1(monkeypatch, paths)
    scanner = make_scanner(tmp_path, FakeClient(response()))

    scanner.scan_stage1()
    diagnostics = scanner.diagnostics()

    assert diagnostics["source_kind"] == "active"
    assert diagnostics["source_version"].startswith("sha256:")
    assert diagnostics["source_update_status"] == "updated"
    assert diagnostics["stage1"]["source_sha256"] == scanner.report["source"]["sha256"]
