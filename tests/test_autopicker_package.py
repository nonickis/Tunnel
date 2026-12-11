"""Admin App foundation for installing CF Auto-Picker Server on another VPS.

No server is contacted: a fake connection records commands, so the test pins
the safe behaviour (probe is read-only, an existing install blocks, install
needs confirmation) and the archive contents.
"""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from cfpicker.servers.autopicker_package import (
    AutoPickerInstaller,
    autopicker_archive_info,
    autopicker_source_root,
    build_autopicker_archive,
    parse_probe,
    render_plan,
)
from cfpicker.servers.ssh import SSHResult

ROOT = autopicker_source_root()

PROBE_OK = """OS_ID=ubuntu
OS_VERSION=24.04
ARCH=x86_64
SYSTEMD=yes
PYTHON=yes
ROOT=0
EXISTING=no
SERVICE=inactive
"""


class FakeConnection:
    def __init__(self, stdout: str = PROBE_OK, uploads: list | None = None) -> None:
        self.stdout = stdout
        self.commands: list[str] = []
        self.uploads: list[tuple[Path, str]] = uploads if uploads is not None else []

    def execute_command(self, command: str, *args, **kwargs) -> SSHResult:
        self.commands.append(command)
        return SSHResult(
            command=command, exit_status=0, stdout=self.stdout, stderr="", duration_ms=1
        )

    def upload_file(self, local, remote: str) -> None:
        self.uploads.append((Path(local), remote))


pytestmark = pytest.mark.skipif(
    not (ROOT / "VERSION").is_file(), reason="cf-auto-picker-server package is absent"
)


def test_archive_contains_the_release_but_no_data_or_secrets():
    data = build_autopicker_archive()
    names = tarfile.open(fileobj=io.BytesIO(data)).getnames()
    assert "cf-auto-picker-server/install.sh" in names
    assert "cf-auto-picker-server/app/main.py" in names
    assert "cf-auto-picker-server/migrations/0001_init.sql" in names
    assert "cf-auto-picker-server/tests/test_api.py" not in names
    assert not [n for n in names if n.endswith((".sqlite3", ".env", ".pyc"))]
    assert not [n for n in names if "source-snapshot" in n]
    assert not [n for n in names if "__pycache__" in n]


def test_archive_info_is_stable():
    data = build_autopicker_archive()
    info = autopicker_archive_info(data)
    assert info["filename"].endswith(".tar.gz")
    assert len(info["sha256"]) == 64
    assert info["size"] == len(data)


def test_probe_parsing():
    values = parse_probe(PROBE_OK)
    assert values["OS_ID"] == "ubuntu" and values["EXISTING"] == "no"


def test_plan_for_a_clean_target_is_executable():
    connection = FakeConnection()
    plan = AutoPickerInstaller(connection).plan()
    assert plan.executable
    assert plan.facts.os_id == "ubuntu"
    rendered = "\n".join(render_plan(plan))
    assert "run installer" in rendered
    # the probe must be read-only
    assert all(
        word not in connection.commands[0]
        for word in ("rm ", "mv ", "apt-get", "systemctl start")
    )


def test_existing_installation_blocks_the_plan():
    connection = FakeConnection(PROBE_OK.replace("EXISTING=no", "EXISTING=yes"))
    plan = AutoPickerInstaller(connection).plan()
    assert not plan.executable
    assert "already exists" in plan.blocked_reason
    assert "BLOCKED" in "\n".join(render_plan(plan))


def test_missing_systemd_blocks_the_plan():
    plan = AutoPickerInstaller(
        FakeConnection(PROBE_OK.replace("SYSTEMD=yes", "SYSTEMD=no"))
    ).plan()
    assert not plan.executable and "systemd" in plan.blocked_reason


def test_install_requires_confirmation():
    connection = FakeConnection()
    with pytest.raises(PermissionError):
        AutoPickerInstaller(connection).install(confirm=False)
    assert connection.uploads == []


def test_confirmed_install_uploads_then_cleans_up():
    connection = FakeConnection()
    outcome = AutoPickerInstaller(connection).install(confirm=True)
    assert outcome.status == "installed"
    assert len(connection.uploads) == 1
    path, remote = connection.uploads[0]
    assert remote.startswith("/tmp/cf-auto-picker-install/")
    assert connection.commands[-1].startswith("rm -rf ")
    assert any("install.sh" in command for command in connection.commands)


def test_install_refuses_when_target_already_has_the_service():
    connection = FakeConnection(PROBE_OK.replace("EXISTING=no", "EXISTING=yes"))
    with pytest.raises(RuntimeError, match="refusing to install"):
        AutoPickerInstaller(connection).install(confirm=True)
    assert connection.uploads == []
