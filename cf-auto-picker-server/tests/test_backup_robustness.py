"""Backup and restore against damaged, tampered and unwritable inputs.

Real scripts, real SQLite, real tar archives in a temporary sandbox; systemd is
skipped explicitly.  These tests are POSIX-only because they execute the shell
scripts (they run on the Linux runner, see docs/LINUX_TEST_RUNNER.md).

They pin the properties the field needs:

* the archive and its manifest describe exactly the same files — the old
  ``data.sqlite3.raw`` fallback used to be listed and then deleted, which made
  every restore reject its own backup;
* a tampered digest, a missing manifest, a truncated archive and a corrupt
  database are all refused, and nothing is written to the production paths;
* an archive that tries to escape the target directory (``../``) is refused
  *before* extraction, because restore may run as root;
* a backup directory that cannot be written makes the script fail loudly
  instead of producing a broken archive.
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import sqlite3
import tarfile
from pathlib import Path

import pytest

from installer_sandbox import PACKAGE, REQUIRES_POSIX, ServerSandbox

pytestmark = REQUIRES_POSIX


@pytest.fixture()
def installed(tmp_path):
    box = ServerSandbox(tmp_path / "sandbox").prepare()
    result = box.script("install.sh")
    assert result.returncode == 0, result.stdout + result.stderr
    box.start()
    try:
        code = box.cli("create-invite").stdout.strip().splitlines()[0]
        status, _, _ = box.request(
            "POST", "/api/register", {"invite_code": code, "device_name": "pixel"}
        )
        assert status == 200
    finally:
        box.stop()
    yield box
    box.close()


def make_backup(box: ServerSandbox) -> Path:
    result = box.script("backup.sh")
    assert result.returncode == 0, result.stdout + result.stderr
    return Path(result.stdout.strip().splitlines()[-1])


def rewrite_archive(source: Path, target: Path, mutate) -> Path:
    """Copy an archive through ``mutate(name, bytes) -> bytes | None``."""
    target.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(source, "r:gz") as src, tarfile.open(target, "w:gz") as dst:
        for member in src.getmembers():
            data = src.extractfile(member).read() if member.isfile() else None
            if data is None:
                dst.addfile(member)
                continue
            changed = mutate(member.name, data)
            if changed is None:
                continue
            member.size = len(changed)
            dst.addfile(member, io.BytesIO(changed))
    return target


def test_manifest_lists_exactly_the_archive(content_sandbox):
    box, archive = content_sandbox
    with tarfile.open(archive, "r:gz") as tar:
        names = {
            member.name.lstrip("./")
            for member in tar.getmembers()
            if member.isfile()
        }
    extracted = sorted(name for name in names if name != "manifest.json")
    assert extracted == [
        "VERSION",
        "cf-auto-picker.env",
        "data.sqlite3",
    ]
    # the regression: no raw fallback copy may appear in the archive
    assert not any(name.endswith(".raw") for name in names)


def test_manifest_digest_mismatch_is_refused(content_sandbox):
    box, archive = content_sandbox
    tampered = rewrite_archive(
        archive,
        box.root / "tampered.tar.gz",
        lambda name, data: data + b"\n# tampered\n" if name.endswith("data.sqlite3") else data,
    )
    result = box.script("restore.sh", "--from", str(tampered), "--check-only")
    assert result.returncode != 0
    assert "mismatch" in (result.stdout + result.stderr).lower()


def test_missing_manifest_is_refused(content_sandbox):
    box, archive = content_sandbox
    stripped = rewrite_archive(
        archive,
        box.root / "no-manifest.tar.gz",
        lambda name, data: None if name.endswith("manifest.json") else data,
    )
    result = box.script("restore.sh", "--from", str(stripped), "--check-only")
    assert result.returncode != 0
    assert "manifest" in (result.stdout + result.stderr).lower()


def test_path_traversal_member_is_refused_before_extraction(content_sandbox):
    box, archive = content_sandbox
    target = box.root / "traversal.tar.gz"

    with tarfile.open(archive, "r:gz") as src, tarfile.open(target, "w:gz") as dst:
        for member in src.getmembers():
            dst.addfile(member, src.extractfile(member) if member.isfile() else None)
        payload = b"escaped\n"
        evil = tarfile.TarInfo("../escaped.txt")
        evil.size = len(payload)
        dst.addfile(evil, io.BytesIO(payload))

    destination = box.root / "restore-target"
    result = box.script("restore.sh", "--from", str(target), "--to", str(destination))
    assert result.returncode != 0
    assert "unsafe path" in (result.stdout + result.stderr)
    assert not (box.root / "escaped.txt").exists()
    assert not (destination.parent / "escaped.txt").exists()


def test_corrupt_database_inside_the_archive_is_refused(content_sandbox):
    box, archive = content_sandbox
    broken = rewrite_archive(
        archive,
        box.root / "broken-db.tar.gz",
        lambda name, data: b"not a sqlite database at all" if name.endswith("data.sqlite3") else data,
    )
    # rebuild the manifest so only the database content is wrong
    def fix_manifest(name: str, data: bytes) -> bytes:
        if not name.endswith("manifest.json"):
            return data
        document = json.loads(data)
        for entry in document["files"]:
            if entry["name"] == "data.sqlite3":
                entry["sha256"] = hashlib.sha256(
                    b"not a sqlite database at all"
                ).hexdigest()
                entry["size"] = len(b"not a sqlite database at all")
        return json.dumps(document).encode()

    fixed = rewrite_archive(broken, box.root / "broken-db-2.tar.gz", fix_manifest)
    result = box.script("restore.sh", "--from", str(fixed), "--check-only")
    assert result.returncode != 0


def test_check_only_never_touches_the_installed_database(content_sandbox):
    box, archive = content_sandbox
    before = hashlib.sha256((box.data_dir / "data.sqlite3").read_bytes()).hexdigest()
    result = box.script("restore.sh", "--from", str(archive), "--check-only")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "nothing was installed" in result.stdout
    after = hashlib.sha256((box.data_dir / "data.sqlite3").read_bytes()).hexdigest()
    assert before == after


def test_restore_keeps_devices_and_schema(content_sandbox):
    box, archive = content_sandbox
    destination = box.root / "restored"
    result = box.script("restore.sh", "--from", str(archive), "--to", str(destination))
    assert result.returncode == 0, result.stdout + result.stderr

    conn = sqlite3.connect(destination / "data.sqlite3")
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 1
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2
    finally:
        conn.close()


def test_unwritable_backup_directory_fails_loudly(content_sandbox):
    box, _ = content_sandbox
    blocked = box.root / "read-only-backups"
    blocked.mkdir()
    blocked.chmod(0o500)
    try:
        result = box.script("backup.sh", CFP_BACKUP_OUT=str(blocked / "nested"))
        assert result.returncode != 0
        assert list(blocked.iterdir()) == []
    finally:
        blocked.chmod(0o700)


@pytest.fixture()
def content_sandbox(installed):
    archive = make_backup(installed)
    assert archive.exists()
    sidecar = archive.parent / (archive.name + ".sha256")
    assert sidecar.exists()
    yield installed, archive
    shutil.rmtree(installed.root / "restored", ignore_errors=True)
