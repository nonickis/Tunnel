"""The reproducible Linux runner: modes, gates and exit codes (no network)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "linux_onboarding_e2e", ROOT / "tools" / "linux_onboarding_e2e.py"
)
tool = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(tool)


def facts(**overrides):
    base = {
        "release": {
            "id": "ubuntu",
            "id_like": ["debian"],
            "version_id": "24.04",
            "codename": "noble",
            "pretty_name": "Ubuntu 24.04.1 LTS",
            "name": "Ubuntu",
        },
        "arch": "x86_64",
        "systemd": True,
        "systemd_version": "systemd 255",
        "systemd_running": True,
        "python": "Python 3.12.3",
        "apt": True,
        "privileged": True,
        "packages": {
            "python3": True,
            "python3-venv": True,
            "tar": True,
            "curl": True,
            "ca-certificates": True,
        },
        "installed_known": True,
        "installed": ["python3", "python3-venv", "tar", "curl", "ca-certificates"],
        "missing_binaries": [],
        "disk_free": 8 * 1024**3,
        "hostname": "test-vps",
        "release_text": "",
    }
    base.update(overrides)
    return base


@pytest.fixture()
def posix(monkeypatch):
    monkeypatch.setattr(tool.os, "name", "posix")


def run_local(monkeypatch, capsys, *, argv=(), **overrides):
    monkeypatch.setattr(tool, "local_facts", lambda: facts(**overrides))
    return tool.main(["--local", *argv]), capsys.readouterr()


def test_supported_host_reports_capabilities(posix, monkeypatch, capsys):
    code, out = run_local(monkeypatch, capsys)
    assert code == tool.EXIT_OK
    payload = json.loads(out.out)
    assert payload["capabilities"]["status"] == "supported"
    assert payload["capabilities"]["version"] == "24.04"
    assert any("real SSH" in item for item in payload["skipped"])


def test_debian_12_passes_expected_version(posix, monkeypatch, capsys):
    overrides = {
        "release": {
            "id": "debian",
            "id_like": [],
            "version_id": "12",
            "codename": "bookworm",
            "pretty_name": "Debian GNU/Linux 12 (bookworm)",
            "name": "Debian",
        }
    }
    monkeypatch.setattr(tool, "local_facts", lambda: facts(**overrides))
    code = tool.main(["--local", "--expect-os", "debian", "--expect-version", "12"])
    assert code == tool.EXIT_OK


def test_version_mismatch_fails_the_runner(posix, monkeypatch, capsys):
    code, out = run_local(
        monkeypatch, capsys, argv=["--expect-version", "22.04"]
    )
    assert code == tool.EXIT_UNSUPPORTED
    assert "expected" in out.err


def test_unsupported_distro_exit_code(posix, monkeypatch, capsys):
    code, out = run_local(
        monkeypatch,
        capsys,
        release={
            "id": "fedora",
            "id_like": [],
            "version_id": "40",
            "codename": "",
            "pretty_name": "Fedora Linux 40",
            "name": "Fedora",
        },
    )
    assert code == tool.EXIT_UNSUPPORTED
    assert "UNSUPPORTED" in out.err


def test_missing_binary_exit_code(posix, monkeypatch, capsys):
    code, out = run_local(monkeypatch, capsys, missing_binaries=["tar"])
    assert code == tool.EXIT_DEPENDENCIES
    assert "MISSING BINARIES" in out.err


def test_dead_systemd_blocks_unless_container_mode(posix, monkeypatch, capsys):
    code, out = run_local(monkeypatch, capsys, systemd_running=False)
    assert code == tool.EXIT_UNSUPPORTED
    assert "PID 1" in out.err

    # Container mode: OS/apt checks proceed, systemd lifecycle is explicitly skipped.
    monkeypatch.setattr(tool, "local_facts", lambda: facts(systemd_running=False))
    code = tool.main(["--local", "--allow-no-systemd"])
    assert code == tool.EXIT_OK
    # ... but it can never be requested as a real systemd run.
    code = tool.main(["--local", "--allow-no-systemd", "--require-systemd"])
    assert code == tool.EXIT_SYSTEMD


def test_remote_mode_refuses_without_ownership_confirmation():
    assert tool.main(["--host", "203.0.113.10"]) == tool.EXIT_USAGE


def test_remote_mode_refuses_without_secret_file():
    assert (
        tool.main(["--host", "203.0.113.10", "--i-own-this-test-vps"])
        == tool.EXIT_USAGE
    )


def test_remote_mode_refuses_a_known_hosts_file_without_the_pin(tmp_path, capsys):
    key = tmp_path / "id_test"
    key.write_text("placeholder-key-material\n", encoding="utf-8")
    known = tmp_path / "known_hosts.json"
    known.write_text('{"version": 1, "hosts": {}}\n', encoding="utf-8")

    code = tool.main(
        [
            "--host",
            "127.0.0.1",
            "--port",
            "2222",
            "--key-file",
            str(key),
            "--known-hosts",
            str(known),
            "--i-own-this-test-vps",
            "--preflight-only",
            "--state-dir",
            str(tmp_path / "state"),
        ]
    )

    assert code == tool.EXIT_HOST_KEY
    assert "no pinned key" in capsys.readouterr().err
