"""The archive comparison must refuse anything that is not a real audit export.

It reads a file pulled from the production server, so the properties tested here
are: an untrusted archive is validated before use, it is unpacked only into a
temporary directory, the archive and the project are not modified, and the
report never contains source text.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1]
SCRIPT = PACKAGE / "tools" / "compare_source.py"
SNAPSHOT = PACKAGE / "source-snapshot" / "app.py"

import importlib.util  # noqa: E402
import sys  # noqa: E402

spec = importlib.util.spec_from_file_location("compare_source_under_test", SCRIPT)
compare_source = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = compare_source
spec.loader.exec_module(compare_source)

STAMP = "20261204T000000Z"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_export(
    tmp_path: Path,
    *,
    app_py: bytes | None = None,
    extra: dict[str, bytes] | None = None,
    omit_manifest: bool = False,
    manifest_override: str | None = None,
    sums_override: str | None = None,
) -> Path:
    """A structurally valid audit export, with optional deliberate damage."""
    app_py = SNAPSHOT.read_bytes() if app_py is None else app_py
    files: dict[str, bytes] = {
        "app-dir/app.py": app_py,
        "app-dir/requirements.txt": b"fastapi>=0.110\n",
    }
    files.update(extra or {})
    stage = tmp_path / "stage" / STAMP
    for name, data in files.items():
        target = stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    sums = sums_override
    if sums is None:
        sums = "".join(f"{_sha(data)}  {name}\n" for name, data in sorted(files.items()))
    (stage / "SHA256SUMS").write_text(sums, encoding="utf-8")
    if not omit_manifest:
        manifest = manifest_override or (
            "product: cf-auto-picker-server audit export\n"
            f"created: {STAMP}\n"
            "source: /opt/cf-auto-picker\n"
            f"source_fingerprint_sha256: {'a' * 64}\n"
            "audit_user: cfagent\n"
            f"files: {len(files)}\n"
        )
        (stage / "MANIFEST.txt").write_text(manifest, encoding="utf-8")

    archive = tmp_path / "export.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for path in sorted(stage.rglob("*")):
            tar.add(path, arcname=f"{STAMP}/{path.relative_to(stage).as_posix()}")
    return archive


def run(archive: Path, *extra: str):
    argv = ["--production", str(archive), *extra]
    import contextlib

    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        code = compare_source.main(argv)
    return code, err.getvalue()


def test_valid_export_compares_and_writes_reports(tmp_path, capsys) -> None:
    archive = make_export(tmp_path)
    before = _sha(archive.read_bytes())
    report_json = tmp_path / "report.json"
    report_md = tmp_path / "report.md"

    code = compare_source.main(
        [
            "--production", str(archive),
            "--json", str(report_json),
            "--markdown", str(report_md),
        ]
    )
    assert code == 0, capsys.readouterr().err
    report = json.loads(report_json.read_text(encoding="utf-8"))
    assert report["integrity"] == {
        "structure": "ok", "sha256sums": "ok", "manifest": "ok", "files": 2
    }
    assert report["routes"]["missing"] == []
    assert report["production"][0]["path"] == "app-dir/app.py"
    assert report["production"][0]["sha256"] == _sha(SNAPSHOT.read_bytes())
    assert report["input"]["stamp"] == STAMP
    assert "Integrity" in report_md.read_text(encoding="utf-8")
    assert _sha(archive.read_bytes()) == before, "the archive was modified"


def test_report_contains_no_source_text(tmp_path) -> None:
    marker = "SECRET_MARKER_IN_SOURCE"
    app = SNAPSHOT.read_bytes() + f"\n# {marker}\n".encode()
    archive = make_export(tmp_path, app_py=app)
    report_json = tmp_path / "r.json"
    code = compare_source.main(["--production", str(archive), "--json", str(report_json)])
    assert code == 0
    text = report_json.read_text(encoding="utf-8")
    assert marker not in text
    assert "def " not in text


def test_checksum_mismatch_is_refused(tmp_path) -> None:
    archive = make_export(tmp_path)
    tampered = tmp_path / "tampered.tar.gz"
    with tarfile.open(archive, "r:gz") as src, tarfile.open(tampered, "w:gz") as out:
        for member in src.getmembers():
            data = src.extractfile(member).read() if member.isfile() else None
            if member.name.endswith("app.py"):
                data = data + b"\nX = 1\n"
                member.size = len(data)
            out.addfile(member, io.BytesIO(data) if data is not None else None)
    code, err = run(tampered)
    assert code == 3
    assert "checksum mismatch" in err


def test_symlink_member_is_refused(tmp_path) -> None:
    archive = make_export(tmp_path)
    bad = tmp_path / "link.tar.gz"
    with tarfile.open(archive, "r:gz") as src, tarfile.open(bad, "w:gz") as out:
        for member in src.getmembers():
            out.addfile(member, src.extractfile(member) if member.isfile() else None)
        link = tarfile.TarInfo(f"{STAMP}/app-dir/evil.py")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        out.addfile(link)
    code, err = run(bad)
    assert code == 3
    assert "symlink" in err


def test_unexpected_path_is_refused(tmp_path) -> None:
    archive = make_export(tmp_path, extra={"app-dir/evil.sh": b"#!/bin/sh\n"})
    code, err = run(archive)
    assert code == 3
    assert "unexpected path" in err


def test_missing_manifest_is_refused(tmp_path) -> None:
    archive = make_export(tmp_path, omit_manifest=True)
    code, err = run(archive)
    assert code == 3
    assert "MANIFEST.txt is missing" in err


def test_manifest_file_count_must_match_sums(tmp_path) -> None:
    archive = make_export(
        tmp_path,
        manifest_override=(
            "created: x\nsource: /opt/cf-auto-picker\n"
            f"source_fingerprint_sha256: {'b' * 64}\nfiles: 9\n"
        ),
    )
    code, err = run(archive)
    assert code == 3
    assert "MANIFEST.txt lists 9 files" in err


def test_unlisted_file_is_refused(tmp_path) -> None:
    archive = make_export(tmp_path)
    bad = tmp_path / "extra.tar.gz"
    with tarfile.open(archive, "r:gz") as src, tarfile.open(bad, "w:gz") as out:
        for member in src.getmembers():
            out.addfile(member, src.extractfile(member) if member.isfile() else None)
        payload = b"not listed\n"
        info = tarfile.TarInfo(f"{STAMP}/app-dir/unlisted.yml")
        info.size = len(payload)
        out.addfile(info, io.BytesIO(payload))
    code, err = run(bad)
    assert code == 3
    assert "does not match the archive contents" in err


def test_two_top_level_directories_are_refused(tmp_path) -> None:
    archive = make_export(tmp_path)
    bad = tmp_path / "two.tar.gz"
    with tarfile.open(archive, "r:gz") as src, tarfile.open(bad, "w:gz") as out:
        for member in src.getmembers():
            out.addfile(member, src.extractfile(member) if member.isfile() else None)
        payload = b"x\n"
        info = tarfile.TarInfo("other/app-dir/app.py")
        info.size = len(payload)
        out.addfile(info, io.BytesIO(payload))
    code, err = run(bad)
    assert code == 3
    assert "unexpected path" in err or "exactly one top-level directory" in err


def test_missing_production_route_fails(tmp_path) -> None:
    app = b"from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/new/route')\ndef new():\n    return {}\n"
    archive = make_export(tmp_path, app_py=app)
    report_json = tmp_path / "r.json"
    code = compare_source.main(["--production", str(archive), "--json", str(report_json)])
    assert code == 1
    report = json.loads(report_json.read_text(encoding="utf-8"))
    assert report["routes"]["missing"] == ["GET /new/route"]
    assert report["verdict"].startswith("1 production route(s) are not served")


def test_missing_archive_is_an_error(tmp_path) -> None:
    code, err = run(tmp_path / "absent.tar.gz")
    assert code == 3
    assert "does not exist" in err


def test_self_check_still_checks_the_bundled_snapshot() -> None:
    import contextlib

    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = compare_source.main(["--self-check"])
    assert code == 0
    assert "problem(s)" in out.getvalue()
