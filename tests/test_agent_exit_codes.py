"""systemd contract: exit 2 means an unhealable config error, 1 is runtime.

`RestartPreventExitStatus=2` is only safe when exit 2 is uniquely produced by a
broken configuration.  These tests pin that contract on the real entry point.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

import agent.main as agent_main
from agent.config import AgentConfig

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def write_config(tmp_path: Path, **overrides) -> Path:
    data = {
        "schema_version": 1,
        "server_id": "a" * 32,
        "agent_version": "1.1.0",
        "host": "127.0.0.1",
        "port": free_port(),
        "data_dir": str(tmp_path / "data"),
        "backup_dir": str(tmp_path / "data" / "backups"),
        "token": None,
        "rate_limit": 120,
        "rate_window": 60,
        "max_body_bytes": 65536,
        "request_timeout": 8,
        "xui_base_url": "http://127.0.0.1:30626",
        "xui_token_file": "",
        "xui_timeout": 6,
        "autopicker_base_url": "http://127.0.0.1:8000",
        "autopicker_token_file": "",
        "autopicker_timeout": 6,
        "allow_public": False,
        "extra": {},
    }
    data.update(overrides)
    path = tmp_path / "config.json"
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


# --------------------------------------------------------------------- exit 2
def test_invalid_json_is_a_config_error(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{not-json", encoding="utf-8")
    assert agent_main.main(["--check", "--config", str(path)]) == 2


def test_missing_config_file_is_a_config_error(tmp_path):
    assert agent_main.main(["--check", "--config", str(tmp_path / "absent.json")]) == 2


def test_wrong_field_type_is_a_config_error(tmp_path):
    path = write_config(tmp_path, port="not-a-port")
    assert agent_main.main(["--check", "--config", str(path)]) == 2


def test_missing_required_value_is_a_config_error(tmp_path):
    path = write_config(tmp_path, max_body_bytes=1024 * 1024 * 10)
    assert agent_main.main(["--check", "--config", str(path)]) == 2


def test_invalid_token_shape_is_a_config_error(tmp_path):
    path = write_config(tmp_path, token="plain-token-is-not-a-hash")
    assert agent_main.main(["--check", "--config", str(path)]) == 2


def test_valid_config_check_succeeds(tmp_path):
    path = write_config(tmp_path)
    assert agent_main.main(["--check", "--config", str(path)]) == 0
    parsed = AgentConfig.from_file(path)
    assert parsed.server_id == "a" * 32


# --------------------------------------------------------------------- exit 1
def test_startup_exception_is_a_runtime_failure(tmp_path, monkeypatch):
    path = write_config(tmp_path)

    def boom(_config):
        raise RuntimeError("bind failed")

    monkeypatch.setattr(agent_main, "create_server", boom)
    assert agent_main.main(["--config", str(path)]) == 1


def test_dead_serving_thread_is_a_runtime_failure(tmp_path, monkeypatch):
    path = write_config(tmp_path)

    class CrashingServer:
        def serve_forever(self, **_kwargs):
            raise RuntimeError("serve crashed")

        def shutdown(self) -> None:
            pass

        def server_close(self) -> None:
            pass

    monkeypatch.setattr(agent_main, "create_server", lambda _config: CrashingServer())
    assert agent_main.main(["--config", str(path)]) == 1


# ------------------------------------------------- real process / recovery
def _start(path: Path) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-m", "agent.main", "--config", str(path)],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def _wait_health(port: int, deadline: float = 20.0) -> bool:
    end = time.time() + deadline
    while time.time() < end:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as response:
                if response.status == 200:
                    return True
        except OSError:
            time.sleep(0.2)
    return False


def test_signal_handler_returns_clean_exit(tmp_path, monkeypatch):
    """The shutdown branch itself is platform-independent."""
    import threading

    path = write_config(tmp_path)

    class WaitingServer:
        def __init__(self) -> None:
            self.stopped = threading.Event()

        def serve_forever(self, **_kwargs) -> None:
            self.stopped.wait(10)

        def shutdown(self) -> None:
            self.stopped.set()

        def server_close(self) -> None:
            pass

    waiter = WaitingServer()
    monkeypatch.setattr(agent_main, "create_server", lambda _config: waiter)
    captured: dict[int, object] = {}

    def fake_signal(signum, handler):
        captured[signum] = handler
        return None

    monkeypatch.setattr(agent_main.signal, "signal", fake_signal)
    threading.Timer(0.3, lambda: captured[15](15, None)).start()
    assert agent_main.main(["--config", str(path)]) == 0


@pytest.mark.skipif(sys.platform == "win32", reason="Windows terminate() is not SIGTERM")
def test_sigterm_exits_cleanly(tmp_path):
    port = free_port()
    path = write_config(tmp_path, port=port)
    process = _start(path)
    try:
        assert _wait_health(port), process.stderr.read().decode(errors="replace")
        process.terminate()
        assert process.wait(timeout=20) == 0
    finally:
        if process.poll() is None:
            process.kill()


def test_broken_config_fails_fast_and_fixed_config_recovers(tmp_path):
    port = free_port()
    pathological = tmp_path / "config.json"
    pathological.write_text("broken", encoding="utf-8")
    broken = _start(pathological)
    try:
        assert broken.wait(timeout=20) == 2
    finally:
        if broken.poll() is None:
            broken.kill()

    # Same path, corrected content: the unit's `systemctl restart` must succeed.
    path = write_config(tmp_path, port=port)
    assert path == pathological
    recovered = _start(path)
    try:
        assert _wait_health(port), recovered.stderr.read().decode(errors="replace")
    finally:
        if recovered.poll() is None:
            recovered.kill()
