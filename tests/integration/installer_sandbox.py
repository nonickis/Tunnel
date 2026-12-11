"""Unprivileged Linux sandbox for REAL installer integration tests.

REAL: SSH transport, shell commands, ``tar`` extraction, the virtualenv, the
agent process, ``curl`` health/auth checks.
STUBBED (recorded, never touching the host): ``systemctl``, ``useradd``,
``groupadd``, ``chown``, ``dpkg-query`` and ``apt-get`` — CI has no root and
must not install a real service or packages.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

import pytest

from cfpicker.servers.installer import AgentInstaller

from .ssh_server import SSHTestServer

REQUIRES_LINUX = pytest.mark.skipif(
    os.name == "nt"
    or shutil.which("python3") is None
    or shutil.which("tar") is None
    or shutil.which("curl") is None,
    reason="real installer lifecycle needs a POSIX host with python3/tar/curl",
)

SYSTEMCTL = """#!/bin/sh
printf '%s\\n' "systemctl $*" >> "$STUB_LOG"
case "$*" in
  *stop*|*disable*)
    if [ -f "$CFP_TEST_PID" ]; then
      kill "$(cat "$CFP_TEST_PID")" 2>/dev/null || true
      rm -f "$CFP_TEST_PID"
    fi
    ;;
esac
case "$*" in
  *enable*|*restart*|*start*)
    "$CFP_TEST_START" || exit 0
    i=0
    while [ "$i" -lt 100 ]; do
      if curl -fsS --max-time 1 "http://127.0.0.1:$CFP_TEST_PORT/health" >/dev/null 2>&1; then
        exit 0
      fi
      i=$((i+1))
      sleep 0.1
    done
    ;;
esac
exit 0
"""

RECORDER = """#!/bin/sh
printf '%s\\n' "$(basename "$0") $*" >> "$STUB_LOG"
exit 0
"""

# The sandbox runs unprivileged, so package installation cannot happen.  Report
# the agent dependencies as already installed; the apt install path itself is
# covered by tests/test_agent_installer_compat.py.
DPKG_QUERY = """#!/bin/sh
printf 'install ok installed\\n'
exit 0
"""


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_health(port: int, *, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                pass
            return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"agent did not become healthy on port {port}")


class InstallerSandbox:
    def __init__(self, root: Path, *, port: int | None = None) -> None:
        self.root = Path(root)
        self.port = int(port or free_port())
        self.install_dir = self.root / "opt" / "cloudflare-picker-agent"
        self.data_dir = self.root / "var" / "lib" / "cloudflare-picker-agent"
        self.config_dir = self.root / "etc" / "cloudflare-picker-agent"
        self.config_path = self.config_dir / "config.json"
        self.unit_dir = self.root / "etc" / "systemd" / "system"
        self.bin = self.root / "bin"
        self.stub_log = self.root / "stub.log"
        self.agent_log = self.root / "agent.log"
        self.pid_file = self.root / "agent.pid"
        self.start_script = self.bin / "start-agent.sh"

    # ------------------------------------------------------------------ setup
    def prepare(self) -> "InstallerSandbox":
        self.bin.mkdir(parents=True, exist_ok=True)
        self.stub_log.write_text("")
        for name, body in (
            ("systemctl", SYSTEMCTL),
            ("useradd", RECORDER),
            ("groupadd", RECORDER),
            ("chown", RECORDER),
            ("dpkg-query", DPKG_QUERY),
            ("apt-get", RECORDER),
        ):
            path = self.bin / name
            path.write_text(body)
            path.chmod(0o755)
        self.start_script.write_text(
            "#!/bin/sh\n"
            'if curl -fsS --max-time 1 "http://127.0.0.1:$CFP_TEST_PORT/health" '
            '>/dev/null 2>&1; then exit 0; fi\n'
            'PY="$CFP_TEST_INSTALL_DIR/venv/bin/python"\n'
            '[ -x "$PY" ] || exit 1\n'
            'cd "$CFP_TEST_INSTALL_DIR/app" || exit 1\n'
            'PYTHONPATH="$CFP_TEST_INSTALL_DIR/app" "$PY" -m agent.main '
            '--config "$CFP_TEST_CONFIG" >>"$CFP_TEST_LOG" 2>&1 &\n'
            'echo $! > "$CFP_TEST_PID"\n'
        )
        self.start_script.chmod(0o755)
        return self

    def env(self) -> dict[str, str]:
        return {
            "PATH": str(self.bin) + os.pathsep + os.environ.get("PATH", ""),
            "STUB_LOG": str(self.stub_log),
            "CFP_TEST_START": str(self.start_script),
            "CFP_TEST_INSTALL_DIR": str(self.install_dir),
            "CFP_TEST_CONFIG": str(self.config_path),
            "CFP_TEST_LOG": str(self.agent_log),
            "CFP_TEST_PID": str(self.pid_file),
            "CFP_TEST_PORT": str(self.port),
            "PYTHONUNBUFFERED": "1",
        }

    # ------------------------------------------------------------------ agent
    def installer(
        self,
        connection: Any,
        *,
        server_id: str,
        token: str,
        archive: bytes,
        version: str = "1.1.0",
    ) -> AgentInstaller:
        return AgentInstaller(
            connection,
            server_id=server_id,
            token=token,
            archive=archive,
            version=version,
            install_dir=str(self.install_dir),
            data_dir=str(self.data_dir),
            config_path=str(self.config_path),
            config_dir=str(self.config_dir),
            unit_dir=str(self.unit_dir),
            port=self.port,
        )

    def systemctl_calls(self) -> list[str]:
        try:
            return self.stub_log.read_text().splitlines()
        except OSError:
            return []

    def stop_agent(self) -> None:
        try:
            pid = int(self.pid_file.read_text().strip())
        except (OSError, ValueError):
            return
        try:
            os.kill(pid, 15)
        except OSError:
            pass
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                os.kill(pid, 0)
            except OSError:
                break
            time.sleep(0.05)
        try:
            self.pid_file.unlink()
        except OSError:
            pass

    def start_agent(self) -> None:
        env = dict(os.environ)
        env.update(self.env())
        subprocess.run(["sh", str(self.start_script)], env=env, check=True)
        wait_health(self.port)

    def config(self) -> dict[str, Any]:
        return json.loads(self.config_path.read_text())

    def rewrite_config(self, mutate: Callable[[dict[str, Any]], None]) -> None:
        config = self.config()
        mutate(config)
        self.stop_agent()
        self.config_path.write_text(json.dumps(config, indent=2) + "\n")
        self.start_agent()

    # ------------------------------------------------------------------ teardown
    def close(self) -> None:
        self.stop_agent()


def isolated_ssh(
    host_key: Any, fs_root: Path, sandbox: InstallerSandbox
) -> SSHTestServer:
    return SSHTestServer(
        host_key, fs_root=fs_root, env=sandbox.env(), cwd=fs_root
    ).start()
