"""Operator CLI tests (migrations, invites, doctor)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]


def run_cli(tmp_path: Path, *args: str) -> subprocess.CompletedProcess:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(PACKAGE),
        "CFP_DATA_DIR": str(tmp_path),
        "CFP_DB_PATH": str(tmp_path / "data.sqlite3"),
        "CFP_TOKEN_PEPPER": "cli-test-pepper-0123456789",
        "CFP_SNI": "example.test",
        "CFP_PUBLIC_BASE_URL": "https://picker.example.test",
    }
    return subprocess.run(
        [sys.executable, "-m", "app.cli", *args],
        cwd=str(PACKAGE),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_migrate_creates_database(tmp_path):
    result = run_cli(tmp_path, "migrate")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["schema_version"] == 2
    assert (tmp_path / "data.sqlite3").exists()


def test_migrate_is_idempotent(tmp_path):
    assert run_cli(tmp_path, "migrate").returncode == 0
    second = run_cli(tmp_path, "migrate")
    assert second.returncode == 0
    assert json.loads(second.stdout)["schema_version"] == 2


def test_create_invite_then_register(tmp_path):
    created = run_cli(tmp_path, "create-invite", "--ttl-hours", "1")
    assert created.returncode == 0, created.stderr
    code = created.stdout.strip().splitlines()[0]
    assert code.startswith("cfi_")

    from fastapi.testclient import TestClient

    from app.config import Settings
    from app.main import create_app

    settings = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "data.sqlite3",
        token_pepper="cli-test-pepper-0123456789",
        sni="example.test",
    )
    with TestClient(create_app(settings)) as client:
        response = client.post("/api/register", json={"invite_code": code})
        assert response.status_code == 200


def test_doctor_reports_state(tmp_path):
    assert run_cli(tmp_path, "migrate").returncode == 0
    result = run_cli(tmp_path, "doctor")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["ok"] is True
    assert report["schema_version"] == report["target_schema_version"] == 2
    assert report["loopback"] is True
    assert report["devices"] == 0


def test_doctor_fails_without_pepper(tmp_path):
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(PACKAGE),
           "CFP_DATA_DIR": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, "-m", "app.cli", "doctor"],
        cwd=str(PACKAGE), env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 2
    assert json.loads(result.stdout)["ok"] is False


def test_list_devices_empty(tmp_path):
    result = run_cli(tmp_path, "list-devices")
    assert result.returncode == 0
    assert "total: 0" in result.stdout
