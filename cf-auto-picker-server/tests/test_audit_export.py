"""The production audit export must be safe before anybody runs it on a VPS.

The export runs as root on the owner's server, so the properties tested here are
the ones that protect production: a strict allowlist, no secret in the copy, no
write to the source directory, no database rows, repeatable runs.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1]
TOOLS = PACKAGE / "tools"
SCRIPT = TOOLS / "audit_export.py"
WRAPPER = TOOLS / "audit-export.sh"


def load_module():
    spec = importlib.util.spec_from_file_location("audit_export_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolve their module through sys.modules while decorating
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


audit_export = load_module()


# ------------------------------------------------------------------- scanner
@pytest.mark.parametrize(
    "line,rule",
    [
        ("-----BEGIN OPENSSH PRIVATE KEY-----", "private-key"),
        ('ADMIN_TOKEN = "s3cr3t-value-1234"', "credential-assignment"),
        ("password: hunter2hunter2", "credential-assignment"),
        ('api_key = "AKIAIOSFODNN7EXAMPLE"', "credential-assignment"),
        ('token = "cfc_8f3ab19d2c4e5f60718293a4b5c6d7e8"', "token-assignment"),
        ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345", "bearer-token"),
        ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.x", "jwt"),
        ("postgres://app:s3cretpass@db.internal/app", "url-credentials"),
        ("CFP_TOKEN_PEPPER=0123456789abcdef0123456789abcdef", "env-line"),
    ],
)
def test_credential_patterns_block(line: str, rule: str) -> None:
    findings = audit_export.scan_text(line)
    assert any(finding.rule == rule and finding.severity == "block" for finding in findings)


@pytest.mark.parametrize(
    "line,rule",
    [
        ('DEVICE = "b3d7c1a2-4e5f-4a6b-8c9d-0e1f2a3b4c5d"', "uuid-literal"),
        ('blob = "' + "A" * 80 + '"', "encoded-blob"),
        ("digest = " + "a" * 64, "hex-blob"),
    ],
)
def test_uuid_and_blobs_warn_but_do_not_block(line: str, rule: str) -> None:
    findings = audit_export.scan_text(line)
    assert any(finding.rule == rule and finding.severity == "warn" for finding in findings)
    assert all(finding.severity != "block" for finding in findings)


@pytest.mark.parametrize(
    "line",
    [
        "token = new_token(\"scan\")",
        "device = device_by_scan_token(request, token)",
        "if not authorization.lower().startswith(\"bearer \"):",
        "response.headers[\"Expires\"] = \"0\"",
        "SELECT scan_token_hash FROM devices WHERE scan_token_hash = ?",
        "raise ConfigError(\"CFP_TOKEN_PEPPER is not set\")",
        "Bearer <scan token>",
    ],
)
def test_normal_server_code_is_not_flagged(line: str) -> None:
    assert audit_export.scan_text(line) == []


def test_the_package_sources_contain_no_credential() -> None:
    """The real app must pass its own scan; only tests embed fixture secrets."""
    for path in sorted((PACKAGE / "app").glob("*.py")):
        findings = audit_export.scan_file(path)
        assert findings == [], f"{path.name}: {findings}"


# ----------------------------------------------------------------- allowlist
def test_allowlist_excludes_databases_backups_and_env(tmp_path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
    (tmp_path / "settings.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / ".env").write_text("CFP_SNI=x\n", encoding="utf-8")
    (tmp_path / "data.sqlite3").write_bytes(b"SQLite format 3\x00")
    (tmp_path / "backup.tar.gz").write_bytes(b"\x1f\x8b")
    (tmp_path / "certs.pem").write_text("x\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("x\n", encoding="utf-8")
    (tmp_path / "secrets.json").write_text("{}\n", encoding="utf-8")
    (tmp_path / "trojan.db").write_bytes(b"x")

    candidates, skipped = audit_export.collect_candidates(tmp_path, tmp_path / "missing.service")
    names = sorted(candidate.relative for candidate in candidates)
    assert names == ["app-dir/app.py", "app-dir/requirements.txt", "app-dir/settings.json"]
    assert {".env", "data.sqlite3", "backup.tar.gz", "certs.pem", "notes.txt"} <= set(skipped)


# ---------------------------------------------------------------- self-test
def test_self_test_exercises_the_export_end_to_end() -> None:
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--self-test"],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "SELFTEST OK" in result.stdout
    assert "allowlist" in result.stdout


def test_export_without_root_is_refused() -> None:
    if os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0):
        pytest.skip("needs an unprivileged POSIX account")
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--source", str(PACKAGE), "--quiet"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 1
    assert "run as root" in result.stderr


# ------------------------------------------------- other file formats and traps
@pytest.mark.parametrize(
    "line,rule",
    [
        ('{"password": "jsonpass-1234"}', "credential-assignment"),
        ("api_key: yamlpass-1234", "credential-assignment"),
        ('admin_token = "tomlpass-1234"', "credential-assignment"),
        ('{"access_token": "abc123def456ghi789"}', "credential-assignment"),
        ("secret: 'quoted-secret-value'", "credential-assignment"),
    ],
)
def test_json_yaml_toml_shapes_are_detected(line: str, rule: str) -> None:
    findings = audit_export.scan_text(line)
    assert any(finding.rule == rule and finding.severity == "block" for finding in findings)


def test_certificate_is_reported_but_does_not_block() -> None:
    findings = audit_export.scan_text("-----BEGIN CERTIFICATE-----")
    assert [finding.rule for finding in findings] == ["certificate"]
    assert findings[0].severity == "warn"


def test_hardlinked_candidate_is_refused(tmp_path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("not part of the tree\n", encoding="utf-8")
    try:
        os.link(outside, tmp_path / "extra.py")
    except (OSError, NotImplementedError, AttributeError):
        pytest.skip("this filesystem has no hardlinks")
    candidates, skipped = audit_export.collect_candidates(tmp_path, tmp_path / "missing.service")
    assert "app-dir/extra.py" not in [candidate.relative for candidate in candidates]
    assert any("hardlink" in entry for entry in skipped)


def test_wal_presence_is_reported_and_never_created(tmp_path) -> None:
    database = tmp_path / "data.sqlite3"
    connection = __import__("sqlite3").connect(database)
    connection.execute("CREATE TABLE devices (device_id TEXT)")
    connection.commit()
    connection.close()
    (tmp_path / "data.sqlite3-wal").write_bytes(b"")
    text, note = audit_export.read_schema(database)
    assert text and "CREATE TABLE devices" in text
    assert "wal=" in note
    assert not (tmp_path / "data.sqlite3-shm").exists(), "the read created a -shm file"


def test_export_refuses_when_the_filesystem_is_full(tmp_path, monkeypatch) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(audit_export, "free_bytes", lambda path: 10)
    code = audit_export.main(
        [
            "--source", str(source), "--unit", str(tmp_path / "missing.service"),
            "--audit-root", str(tmp_path / "audit"), "--allow-nonroot", "--quiet",
        ]
    )
    assert code == 6
    assert not (tmp_path / "audit").exists(), "a directory was created without space"


def test_write_error_is_reported_without_a_traceback(tmp_path, monkeypatch, capsys) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n", encoding="utf-8")

    def boom(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(audit_export, "_place", boom)
    code = audit_export.main(
        [
            "--source", str(source), "--unit", str(tmp_path / "missing.service"),
            "--audit-root", str(tmp_path / "audit"), "--allow-nonroot", "--quiet",
        ]
    )
    assert code == 6
    assert "cannot write the export" in capsys.readouterr().err


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell check")
def test_wrapper_is_posix_valid_and_only_delegates() -> None:
    syntax = subprocess.run(["sh", "-n", str(WRAPPER)], capture_output=True, text=True)
    assert syntax.returncode == 0, syntax.stderr
    text = WRAPPER.read_text(encoding="utf-8")
    assert "audit_export.py" in text
    for forbidden in ("chown ", "chmod ", "install -", "mv ", "rm -rf"):
        assert forbidden not in text, f"the wrapper must not modify anything: {forbidden}"
