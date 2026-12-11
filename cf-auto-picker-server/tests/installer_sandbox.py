"""Unprivileged sandbox for the REAL installer lifecycle tests.

REAL: the shell scripts, file copies, the virtualenv interpreter, the database,
the migrations, the running API process and every HTTP request.
STUBBED: systemd and the system account — CI has no root and must not install a
unit or create a user on the host.  ``CFP_SKIP_SYSTEMD=1`` and
``CFP_NO_ROOT=1`` make that explicit in the script itself, not in a mock.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

PACKAGE = Path(__file__).resolve().parents[1]

REQUIRES_POSIX = pytest.mark.skipif(
    os.name == "nt",
    reason="installer lifecycle uses POSIX shells, symlinks and systemd-style paths",
)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class ServerSandbox:
    def __init__(self, root: Path, package: Path | None = None) -> None:
        self.root = Path(root)
        self.package = Path(package or PACKAGE)
        self.app_dir = self.root / "opt" / "cf-auto-picker"
        self.data_dir = self.root / "var" / "lib" / "cf-auto-picker"
        self.config_dir = self.root / "etc" / "cf-auto-picker"
        self.unit_dir = self.root / "etc" / "systemd" / "system"
        self.env_file = self.config_dir / "cf-auto-picker.env"
        self.port = free_port()
        self.process: subprocess.Popen | None = None
        self.log = self.root / "server.log"

    # ------------------------------------------------------------------ setup
    def prepare(self) -> "ServerSandbox":
        for directory in (self.app_dir, self.data_dir, self.config_dir, self.unit_dir):
            directory.mkdir(parents=True, exist_ok=True)
        venv_bin = self.app_dir / "venv" / "bin"
        venv_bin.mkdir(parents=True, exist_ok=True)
        # A real (nested) virtualenv only, no downloaded packages: a symlink to
        # the test interpreter loses its venv prefix on Linux (/proc/self/exe
        # resolves to the system python, which has no pip) and the installer
        # then fails on a perfectly good interpreter.  --system-site-packages
        # keeps every dependency available while PIP_NO_INDEX=1 stays offline.
        python = venv_bin / "python"
        if not python.exists():
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "venv",
                    "--system-site-packages",
                    str(self.app_dir / "venv"),
                ],
                check=True,
                capture_output=True,
            )
            # --system-site-packages points at the *base* interpreter (the
            # system python), not at the venv running the tests, so fastapi is
            # still invisible and PIP_NO_INDEX=1 cannot fetch it.  Link the
            # test interpreter's packages in: pip then reports the runtime
            # requirements as already satisfied, fully offline.
            parent_site = subprocess.run(
                [sys.executable, "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            child_site = subprocess.run(
                [str(python), "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            if parent_site and child_site:
                Path(child_site, "parent-interpreter.pth").write_text(
                    parent_site + "\n", encoding="utf-8"
                )
        return self

    def environment_file_values(self) -> dict[str, str]:
        """The same values systemd injects through ``EnvironmentFile=``.

        The real unit gets `CFP_TOKEN_PEPPER` and friends from the env file, so
        a CLI or server started by hand must get them the same way; without
        this the harness would test an unconfigured server that cannot work in
        production either.
        """
        values: dict[str, str] = {}
        if not self.env_file.is_file():
            return values
        for line in self.env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
        return values

    def env(self, **extra: str) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.root),
            "PIP_NO_INDEX": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PYTHONUNBUFFERED": "1",
            "CFP_NO_ROOT": "1",
            "CFP_SKIP_SYSTEMD": "1",
            "CFP_PYTHON": sys.executable,
            "CFP_APP_DIR": str(self.app_dir),
            "CFP_DATA_DIR": str(self.data_dir),
            "CFP_CONFIG_DIR": str(self.config_dir),
            "CFP_UNIT_DIR": str(self.unit_dir),
            "CFP_BIND_HOST": "127.0.0.1",
            "CFP_BIND_PORT": str(self.port),
            "CFP_SNI": "example.test",
            "CFP_PUBLIC_BASE_URL": f"http://127.0.0.1:{self.port}",
        }
        env.update(self.environment_file_values())
        env.update(extra)
        return env

    # ------------------------------------------------------------------ run
    def script(self, name: str, *args: str, **env: str) -> subprocess.CompletedProcess:
        path = self.package / name
        return subprocess.run(
            ["sh", str(path), *args],
            cwd=str(self.package),
            env=self.env(**env),
            capture_output=True,
            text=True,
            timeout=300,
        )

    def cli(self, *args: str) -> subprocess.CompletedProcess:
        env = self.env()
        # "app" is a package imported relatively, so sys.path needs its parent
        env["PYTHONPATH"] = str(self.app_dir)
        return subprocess.run(
            [str(self.app_dir / "venv" / "bin" / "python"), "-m", "app.cli", *args],
            cwd=str(self.app_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    # ------------------------------------------------------------------ server
    def start(self) -> None:
        env = self.env()
        env["PYTHONPATH"] = str(self.app_dir)
        handle = open(self.log, "w", encoding="utf-8")
        self.process = subprocess.Popen(
            [str(self.app_dir / "venv" / "bin" / "python"), "-m", "app.cli", "serve"],
            cwd=str(self.app_dir),
            env=env,
            stdout=handle,
            stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}/health", timeout=1
                ) as response:
                    if json.loads(response.read())["status"] == "ok":
                        return
            except (urllib.error.URLError, OSError, ValueError):
                time.sleep(0.1)
        raise AssertionError(f"server did not start:\n{self.log.read_text()}")

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process = None

    def request(self, method: str, path: str, body: Any = None, headers: dict[str, str] | None = None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            method=method,
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, response.read().decode(), dict(response.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode(), dict(exc.headers)

    def close(self) -> None:
        self.stop()
        shutil.rmtree(self.root, ignore_errors=True)
