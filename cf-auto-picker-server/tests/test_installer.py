"""Full lifecycle of the installer, update, backup, restore and uninstall.

Real scripts, real virtualenv interpreter, real SQLite, real HTTP.  systemd and
the system account are skipped explicitly (``CFP_SKIP_SYSTEMD=1``,
``CFP_NO_ROOT=1``); a real systemd run is a separate, manual step documented in
README.md.
"""

from __future__ import annotations

import base64
import json
import shutil
import tempfile
from pathlib import Path

import pytest

from installer_sandbox import PACKAGE, REQUIRES_POSIX, ServerSandbox

pytestmark = REQUIRES_POSIX

#: the version under test, read from the package so a release bump cannot make
#: the lifecycle tests stale
VERSION = (PACKAGE / "VERSION").read_text(encoding="utf-8").strip()


def next_version() -> str:
    """A version above the package version, so an update is really an update."""
    major, minor, patch = (int(part) for part in VERSION.split("."))
    return f"{major}.{minor}.{patch + 1}"


@pytest.fixture()
def sandbox(tmp_path):
    box = ServerSandbox(tmp_path / "sandbox").prepare()
    yield box
    box.close()


def test_install_creates_service_layout(sandbox):
    result = sandbox.script("install.sh")
    assert result.returncode == 0, result.stdout + result.stderr

    assert (sandbox.app_dir / "app" / "main.py").exists()
    assert (sandbox.app_dir / "app" / "api_public.py").exists()
    assert (sandbox.app_dir / "migrations" / "0001_init.sql").exists()
    assert (sandbox.app_dir / "VERSION").read_text().strip() == VERSION
    assert (sandbox.data_dir / "data.sqlite3").exists()
    assert sandbox.env_file.exists()
    assert oct(sandbox.env_file.stat().st_mode)[-3:] == "600"

    env_text = sandbox.env_file.read_text()
    assert "CFP_TOKEN_PEPPER=" in env_text
    pepper = [l for l in env_text.splitlines() if l.startswith("CFP_TOKEN_PEPPER=")][0]
    assert len(pepper.split("=", 1)[1]) == 64
    assert "127.0.0.1" in env_text
    assert "skipped (CFP_SKIP_SYSTEMD=1)" in result.stdout

    doctor = sandbox.cli("doctor")
    assert doctor.returncode == 0, doctor.stderr
    assert json.loads(doctor.stdout)["ok"] is True


def test_rerun_keeps_configuration_and_data(sandbox):
    assert sandbox.script("install.sh").returncode == 0
    first_env = sandbox.env_file.read_text()

    invite = sandbox.script("install.sh")
    assert invite.returncode == 0
    assert "keeping existing configuration" in invite.stdout
    assert sandbox.env_file.read_text() == first_env

    created = sandbox.cli("create-invite")
    assert created.returncode == 0, created.stderr
    device_count = sandbox.cli("list-devices")
    assert "total: 0" in device_count.stdout

    # a second install must not drop the database
    assert sandbox.script("install.sh").returncode == 0
    assert (sandbox.data_dir / "data.sqlite3").exists()


def test_port_in_use_stops_with_an_explanation(sandbox):
    assert sandbox.script("install.sh").returncode == 0
    sandbox.start()
    try:
        result = sandbox.script("install.sh")
    finally:
        sandbox.stop()
    assert result.returncode != 0
    assert "already in use" in result.stderr


def test_installed_server_serves_the_client_contract(sandbox):
    assert sandbox.script("install.sh").returncode == 0
    invite = sandbox.cli("create-invite")
    code = invite.stdout.strip().splitlines()[0]

    sandbox.start()
    try:
        status, body, _ = sandbox.request("POST", "/api/register", {"invite_code": code, "device_name": "pixel"})
        assert status == 200, body
        creds = json.loads(body)
        headers = {"Authorization": f"Bearer {creds['api_token']}"}

        nodes = [
            {"transport": "xhttp", "ip": f"104.16.7.{i}", "latency_ms": 50 + i, "e2e_ok": True}
            for i in range(1, 6)
        ] + [
            {"transport": "ws", "ip": f"104.16.8.{i}", "latency_ms": 60 + i, "e2e_ok": True}
            for i in range(1, 6)
        ]
        status, body, _ = sandbox.request("POST", "/api/scan", {"results": nodes}, headers)
        assert status == 200, body
        assert json.loads(body)["updated"] == {"xhttp": 5, "ws": 5}

        status, sub, headers_out = sandbox.request("GET", f"/sub/{creds['subscription_token']}")
        assert status == 200
        assert "no-store" in headers_out.get("cache-control", "")
        lines = base64.b64decode(sub).decode().splitlines()
        assert len(lines) == 10 and lines[0].startswith("vless://")

        status, _, _ = sandbox.request("POST", "/api/scan", {"results": []})
        assert status == 401
    finally:
        sandbox.stop()


def test_backup_and_restore_roundtrip(sandbox):
    assert sandbox.script("install.sh").returncode == 0
    sandbox.start()
    try:
        code = sandbox.cli("create-invite").stdout.strip().splitlines()[0]
        sandbox.request("POST", "/api/register", {"invite_code": code})
    finally:
        sandbox.stop()

    backup = sandbox.script("backup.sh")
    assert backup.returncode == 0, backup.stderr
    archive = Path(backup.stdout.strip().splitlines()[-1])
    assert archive.exists()
    assert oct(archive.stat().st_mode)[-3:] == "600"
    digest = (archive.parent / (archive.name + ".sha256")).read_text().split()[0]
    assert len(digest) == 64

    check = sandbox.script("restore.sh", "--from", str(archive), "--check-only")
    assert check.returncode == 0, check.stdout + check.stderr
    assert "manifest ok" in check.stdout

    target = sandbox.root / "restored"
    restore = sandbox.script("restore.sh", "--from", str(archive), "--to", str(target))
    assert restore.returncode == 0, restore.stdout + restore.stderr
    assert (target / "data.sqlite3").exists()
    assert "devices 1" in restore.stdout
    manifest = json.loads((target / "manifest.json").read_text())
    assert manifest["schema_version"] == 2
    assert manifest["app_version"] == VERSION
    assert {entry["name"] for entry in manifest["files"]} >= {"data.sqlite3", "cf-auto-picker.env"}

    # a corrupted archive must be refused
    broken = sandbox.root / "broken.tar.gz"
    broken.write_bytes(archive.read_bytes()[:-64])
    shutil.copyfile(archive.parent / (archive.name + ".sha256"),
                    sandbox.root / "broken.tar.gz.sha256")
    rejected = sandbox.script("restore.sh", "--from", str(broken), "--check-only")
    assert rejected.returncode != 0


def test_update_keeps_data_and_reports_version(sandbox):
    assert sandbox.script("install.sh").returncode == 0
    code = sandbox.cli("create-invite").stdout.strip().splitlines()[0]
    sandbox.start()
    try:
        sandbox.request("POST", "/api/register", {"invite_code": code})
    finally:
        sandbox.stop()

    release = Path(tempfile.mkdtemp(dir=sandbox.root)) / "release"
    shutil.copytree(PACKAGE, release, ignore=shutil.ignore_patterns("__pycache__", "source-snapshot"))
    (release / "VERSION").write_text(next_version() + "\n")

    updated = subprocess_update(sandbox, release)
    assert updated.returncode == 0, updated.stdout + updated.stderr
    assert (sandbox.app_dir / "VERSION").read_text().strip() == next_version()
    assert (sandbox.data_dir / "data.sqlite3").exists()
    assert "total: 1" in sandbox.cli("list-devices").stdout


def subprocess_update(sandbox: ServerSandbox, release: Path):
    import subprocess

    return subprocess.run(
        ["sh", str(release / "update.sh")],
        cwd=str(release),
        env=sandbox.env(),
        capture_output=True,
        text=True,
        timeout=300,
    )


def test_update_refuses_newer_schema(sandbox):
    assert sandbox.script("install.sh").returncode == 0
    import sqlite3

    conn = sqlite3.connect(sandbox.data_dir / "data.sqlite3")
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()

    release = Path(tempfile.mkdtemp(dir=sandbox.root)) / "release"
    shutil.copytree(PACKAGE, release, ignore=shutil.ignore_patterns("__pycache__", "source-snapshot"))
    (release / "VERSION").write_text(next_version() + "\n")
    result = subprocess_update(sandbox, release)
    assert result.returncode != 0
    assert "refusing to downgrade" in result.stderr


def test_uninstall_keeps_data_without_purge(sandbox):
    assert sandbox.script("install.sh").returncode == 0
    result = sandbox.script("uninstall.sh")
    assert result.returncode == 0, result.stderr
    assert not sandbox.app_dir.exists()
    assert (sandbox.data_dir / "data.sqlite3").exists()
    assert sandbox.env_file.exists()

    purge = sandbox.script("uninstall.sh", "--purge", "--yes")
    assert purge.returncode == 0, purge.stderr
    assert not sandbox.data_dir.exists()
    assert not sandbox.config_dir.exists()


def test_scripts_are_posix_shell_valid():
    import subprocess

    for name in ("install.sh", "update.sh", "backup.sh", "restore.sh", "uninstall.sh"):
        result = subprocess.run(
            ["sh", "-n", str(PACKAGE / name)], capture_output=True, text=True
        )
        assert result.returncode == 0, f"{name}: {result.stderr}"
    assert subprocess.run(
        ["sh", "-n", str(PACKAGE / "installer" / "lib.sh")], capture_output=True
    ).returncode == 0
