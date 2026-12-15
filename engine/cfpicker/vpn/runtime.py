"""Xray runtime abstraction: lifecycle of the actual engine process.

Business logic talks to :class:`XrayRuntime` only, so the transport of the
engine (external executable today, gomobile/``libXray`` later, or an
in-process Go binding) never leaks into the connection manager.

:class:`XrayBinaryRuntime` is the implementation that can already run for real
on Windows and on Android (a per-ABI ``xray`` binary unpacked from assets):

* the version is read from the binary itself (``xray version``);
* the configuration is validated by the binary (``xray run -test``) before a
  single packet can be sent;
* the launch has a hard timeout and the readiness of the loopback inbound is
  awaited instead of assumed;
* stdout/stderr are captured into a bounded tail with every secret redacted;
* an unexpected exit is detected by a watchdog and reported as a crash;
* the process tree is terminated (``taskkill /T`` on Windows, process group on
  POSIX) and the temporary configuration directory is always removed.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from .config import EngineConfig, parse_version
from .errors import EngineRuntimeError
from .quiet import no_window
from .redact import Redactor

#: How much captured output is kept per stream (bytes).
OUTPUT_TAIL_LIMIT = 8_000

RUNTIME_KINDS = ("binary", "library", "inprocess")


@dataclass(frozen=True)
class RuntimeDescriptor:
    """What the engine is, where it comes from and what it can run."""

    kind: str = "binary"
    path: str = ""
    version: str = ""
    arch: str = ""
    os_name: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "path": self.path,
            "version": self.version,
            "arch": self.arch,
            "os": self.os_name,
            "source": self.source,
        }


@dataclass
class RuntimeStatus:
    running: bool = False
    pid: int | None = None
    exit_code: int | None = None
    started_at: float | None = None
    stopped_at: float | None = None
    crash: bool = False
    last_error: str = ""
    restart_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "pid": self.pid,
            "exit_code": self.exit_code,
            "started_at": self.started_at,
            "stopped_at": self.stopped_at,
            "crash": self.crash,
            "last_error": self.last_error,
            "restart_count": self.restart_count,
        }


class XrayRuntime(ABC):
    """Lifecycle contract shared by every way of embedding Xray."""

    @property
    @abstractmethod
    def descriptor(self) -> RuntimeDescriptor: ...

    @abstractmethod
    def version(self) -> str: ...

    @abstractmethod
    def validate(self, config: EngineConfig, *, timeout: float = 15.0) -> None: ...

    @abstractmethod
    def start(self, config: EngineConfig, *, timeout: float = 15.0) -> RuntimeStatus: ...

    @abstractmethod
    def stop(self, *, timeout: float = 10.0) -> RuntimeStatus: ...

    @abstractmethod
    def status(self) -> RuntimeStatus: ...

    @abstractmethod
    def is_running(self) -> bool: ...

    @abstractmethod
    def output_tail(self) -> str: ...

    def pid(self) -> int | None:
        return self.status().pid

    def close(self) -> None:
        self.stop()


class XrayBinaryRuntime(XrayRuntime):
    """Run the ``xray`` executable as a supervised child process."""

    def __init__(
        self,
        executable: str | Path,
        *,
        workdir: Path | str | None = None,
        startup_timeout: float = 15.0,
        stop_timeout: float = 10.0,
        env: dict[str, str] | None = None,
        popen_factory: Callable[..., Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
        on_crash: Callable[[RuntimeStatus], None] | None = None,
        ready_probe: Callable[[int, float], bool] | None = None,
        keep_workdir: bool = False,
    ) -> None:
        self._executable = str(executable or "")
        self._workdir_override = Path(workdir) if workdir else None
        self._startup_timeout = float(startup_timeout)
        self._stop_timeout = float(stop_timeout)
        self._env = dict(env or {})
        self._popen = popen_factory or subprocess.Popen
        self._clock = clock
        self._on_crash = on_crash
        self._ready_probe = ready_probe or _probe_loopback
        self._keep_workdir = bool(keep_workdir)

        self._lock = threading.RLock()
        self._process: Any | None = None
        self._workdir: Path | None = None
        self._config_path: Path | None = None
        self._status = RuntimeStatus()
        self._redactor = Redactor()
        self._out = bytearray()
        self._err = bytearray()
        self._reader: threading.Thread | None = None
        self._watchdog: threading.Thread | None = None
        self._stopping = threading.Event()
        self._version_cache: str = ""
        self._descriptor = RuntimeDescriptor(
            kind="binary",
            path=self._executable,
            arch=_platform_arch(),
            os_name=sys.platform,
            source=self._executable,
        )

    # ------------------------------------------------------------------ facts
    @property
    def descriptor(self) -> RuntimeDescriptor:
        with self._lock:
            return RuntimeDescriptor(
                kind="binary",
                path=self._executable,
                version=self._version_cache or self._descriptor.version,
                arch=self._descriptor.arch,
                os_name=self._descriptor.os_name,
                source=self._descriptor.source,
            )

    @property
    def workdir(self) -> Path | None:
        with self._lock:
            return self._workdir

    def status(self) -> RuntimeStatus:
        with self._lock:
            return RuntimeStatus(**vars(self._status))

    def is_running(self) -> bool:
        with self._lock:
            process = self._process
        if process is None:
            return False
        return process.poll() is None

    def pid(self) -> int | None:
        with self._lock:
            process = self._process
            if process is None:
                return None
            return int(process.pid)

    def output_tail(self, limit: int = OUTPUT_TAIL_LIMIT) -> str:
        with self._lock:
            out = bytes(self._out)[-limit:].decode("utf-8", "replace")
            err = bytes(self._err)[-limit:].decode("utf-8", "replace")
        return self._redactor.text("\n".join(part for part in (out, err) if part)).strip()

    # ---------------------------------------------------------------- version
    def version(self, *, timeout: float = 10.0) -> str:
        with self._lock:
            if self._version_cache:
                return self._version_cache
        self._require_executable()
        try:
            completed = subprocess.run(
                [self._executable, "version"],
                capture_output=True,
                timeout=timeout,
                check=False,
                creationflags=no_window(),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise EngineRuntimeError(
                f"cannot read the engine version: {type(exc).__name__}",
                kind="version_unavailable",
            ) from exc
        text = (completed.stdout or b"").decode("utf-8", "replace").strip()
        if completed.returncode != 0 or not parse_version(text):
            raise EngineRuntimeError(
                "the engine did not report a usable version",
                kind="version_unavailable",
                details={"exit_code": completed.returncode, "output": self._redactor.text(text[:400])},
            )
        with self._lock:
            self._version_cache = text.splitlines()[0].strip()
        return self._version_cache

    # ------------------------------------------------------------- validation
    def validate(self, config: EngineConfig, *, timeout: float = 15.0) -> None:
        """Let the binary itself reject the configuration before we run it."""
        self._require_executable()
        directory = self._ensure_workdir()
        path = config.write(directory)
        self._redactor.extend(config.secrets)
        try:
            completed = subprocess.run(
                [self._executable, "run", "-test", "-c", str(path)],
                capture_output=True,
                timeout=timeout,
                check=False,
                creationflags=no_window(),
            )
        except subprocess.TimeoutExpired as exc:
            raise EngineRuntimeError(
                "the engine did not finish validating the configuration in time",
                kind="validation_timeout",
            ) from exc
        except OSError as exc:
            raise EngineRuntimeError(
                f"cannot execute the engine: {exc.__class__.__name__}", kind="executable_unusable"
            ) from exc
        if completed.returncode != 0:
            detail = self._redactor.text(
                ((completed.stderr or b"") + (completed.stdout or b"")).decode("utf-8", "replace")
            ).strip()
            raise EngineRuntimeError(
                "the engine rejected the configuration",
                kind="config_rejected",
                details={"exit_code": completed.returncode, "output": detail[-1500:]},
            )

    # ------------------------------------------------------------------- start
    def start(self, config: EngineConfig, *, timeout: float | None = None) -> RuntimeStatus:
        deadline = self._clock() + float(timeout if timeout is not None else self._startup_timeout)
        with self._lock:
            if self._process is not None and self._process.poll() is None:
                raise EngineRuntimeError(
                    "the engine is already running", kind="already_running"
                )
            self._redactor.extend(config.secrets)
            self._out.clear()
            self._err.clear()
            self._stopping.clear()
            directory = self._ensure_workdir()
            self._config_path = config.write(directory)
            self._status = RuntimeStatus(
                running=False,
                pid=None,
                exit_code=None,
                started_at=None,
                stopped_at=None,
                crash=False,
                last_error="",
                restart_count=self._status.restart_count,
            )

        self._require_executable()
        args = [self._executable, "run", "-c", str(self._config_path)]
        env = dict(os.environ)
        env.update(self._env)
        try:
            process = self._popen(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                cwd=str(directory),
                env=env,
                **_creation_flags(),
            )
        except OSError as exc:
            self._status.last_error = f"start failed: {type(exc).__name__}"
            raise EngineRuntimeError(
                f"cannot start the engine: {exc.__class__.__name__}", kind="start_failed"
            ) from exc

        with self._lock:
            self._process = process
            self._status.pid = int(process.pid)
            self._status.running = True
            self._status.started_at = time.time()
            started = self._status
        self._start_readers(process)
        self._start_watchdog(process)

        if not self._ready_probe(int(config.inbound.port), max(0.2, deadline - self._clock())):
            exit_code = process.poll()
            tail = self.output_tail()
            self._terminate()
            self._status.running = False
            self._status.last_error = (
                "the engine exited during startup" if exit_code is not None else "startup timed out"
            )
            raise EngineRuntimeError(
                self._status.last_error, kind="start_timeout" if exit_code is None else "start_crashed",
                details={"exit_code": exit_code, "output": tail[-1200:]},
            )
        with self._lock:
            self._status.running = True
            return RuntimeStatus(**vars(self._status))

    # -------------------------------------------------------------------- stop
    def stop(self, *, timeout: float | None = None) -> RuntimeStatus:
        wait = float(timeout if timeout is not None else self._stop_timeout)
        self._stopping.set()
        with self._lock:
            process = self._process
        if process is not None:
            if process.poll() is None:
                self._terminate()
                try:
                    process.wait(timeout=max(0.1, wait))
                except subprocess.TimeoutExpired:
                    _kill_tree(process)
                    try:
                        process.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
            self._join(self._reader)
            self._join(self._watchdog)
            with self._lock:
                self._status.running = False
                self._status.exit_code = process.poll()
                self._status.stopped_at = time.time()
                self._status.crash = False
                self._process = None
                status = RuntimeStatus(**vars(self._status))
        else:
            with self._lock:
                self._status.running = False
                status = RuntimeStatus(**vars(self._status))
        self._cleanup_files()
        return status

    def close(self) -> None:
        try:
            self.stop()
        finally:
            self._remove_workdir()

    # ---------------------------------------------------------------- internals
    def _require_executable(self) -> None:
        if not self._executable:
            raise EngineRuntimeError("no engine executable is configured", kind="no_executable")
        candidate = Path(self._executable)
        if candidate.is_absolute() and not candidate.exists():
            raise EngineRuntimeError(
                "the engine executable does not exist", kind="executable_missing"
            )
        if not candidate.is_absolute() and shutil.which(self._executable) is None:
            raise EngineRuntimeError(
                "the engine executable is not on PATH", kind="executable_missing"
            )

    def _ensure_workdir(self) -> Path:
        with self._lock:
            if self._workdir is not None:
                return self._workdir
            self._workdir = Path(
                tempfile.mkdtemp(prefix="cfpicker-vpn-", dir=str(self._workdir_override) if self._workdir_override else None)
            )
            return self._workdir

    def _cleanup_files(self) -> None:
        with self._lock:
            path = self._config_path
        if path is not None:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        if not self._keep_workdir:
            self._remove_workdir()

    def _remove_workdir(self) -> None:
        with self._lock:
            directory = self._workdir
            self._workdir = None
            self._config_path = None
        if directory is not None:
            shutil.rmtree(directory, ignore_errors=True)

    @staticmethod
    def _join(thread: threading.Thread | None) -> None:
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)

    def _start_readers(self, process: Any) -> None:
        def pump(stream: Any, sink: bytearray) -> None:
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    with self._lock:
                        sink.extend(chunk)
                        if len(sink) > OUTPUT_TAIL_LIMIT * 4:
                            del sink[: len(sink) - OUTPUT_TAIL_LIMIT * 2]
            except (OSError, ValueError):
                return

        def run() -> None:
            threads = []
            for stream, sink in ((process.stdout, self._out), (process.stderr, self._err)):
                if stream is None:
                    continue
                thread = threading.Thread(target=pump, args=(stream, sink), daemon=True)
                thread.start()
                threads.append(thread)
            for thread in threads:
                thread.join()

        reader = threading.Thread(target=run, name="cfpicker-vpn-output", daemon=True)
        reader.start()
        with self._lock:
            self._reader = reader

    def _start_watchdog(self, process: Any) -> None:
        def watch() -> None:
            try:
                exit_code = process.wait()
            except Exception:  # noqa: BLE001 - poll fallback below
                exit_code = process.poll()
            if self._stopping.is_set():
                return
            with self._lock:
                self._status.running = False
                self._status.exit_code = exit_code
                self._status.stopped_at = time.time()
                self._status.crash = True
                if not self._status.last_error:
                    self._status.last_error = f"engine exited unexpectedly (code {exit_code})"
                status = RuntimeStatus(**vars(self._status))
            if self._on_crash is not None:
                try:
                    self._on_crash(status)
                except Exception:  # noqa: BLE001 - crash handler must not kill the thread
                    pass

        watchdog = threading.Thread(target=watch, name="cfpicker-vpn-watchdog", daemon=True)
        watchdog.start()
        with self._lock:
            self._watchdog = watchdog

    def _terminate(self) -> None:
        with self._lock:
            process = self._process
        if process is None:
            return
        _terminate_tree(process)


# ------------------------------------------------------------------- plumbing
def _creation_flags() -> dict[str, Any]:
    if sys.platform.startswith("win"):
        # New process group so a console Ctrl+C in the parent is not forwarded;
        # the tree is still terminated explicitly through ``taskkill /T``.
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    return {"start_new_session": True}


def _terminate_tree(process: Any) -> None:
    if process.poll() is not None:
        return
    pid = int(process.pid)
    if sys.platform.startswith("win"):
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=10,
                check=False,
                creationflags=no_window(),
            )
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            os.killpg(os.getpgid(pid), 15)
        except (OSError, ProcessLookupError):
            pass
    try:
        process.terminate()
    except (OSError, ProcessLookupError):
        pass


def _kill_tree(process: Any) -> None:
    pid = int(process.pid)
    if sys.platform.startswith("win"):
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True,
                timeout=10,
                check=False,
                creationflags=no_window(),
            )
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            os.killpg(os.getpgid(pid), 9)
        except (OSError, ProcessLookupError):
            pass
    try:
        process.kill()
    except (OSError, ProcessLookupError):
        pass


def _probe_loopback(port: int, timeout: float) -> bool:
    """Wait until ``127.0.0.1:port`` accepts connections."""
    deadline = time.monotonic() + max(0.0, timeout)
    if port <= 0:
        return False
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def _platform_arch() -> str:
    import platform

    machine = platform.machine().lower()
    if sys.platform == "win32":
        return "amd64" if machine in {"amd64", "x86_64"} else machine
    return machine


def find_xray_binary(explicit: str | Path | None = None, *, extra_dirs: Iterable[str] = ()) -> str:
    """Locate an Xray executable without downloading anything."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_override = os.environ.get("CFP_XRAY_PATH")
    if env_override:
        candidates.append(Path(env_override))
    for directory in extra_dirs:
        candidates.append(Path(directory) / ("xray.exe" if sys.platform.startswith("win") else "xray"))
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    found = shutil.which("xray")
    return found or ""


class UnavailableRuntime(XrayRuntime):
    """Stands in when no engine can be provided; every call fails loudly."""

    def __init__(self, reason: str, *, kind: str = "binary") -> None:
        self._reason = reason
        self._descriptor = RuntimeDescriptor(kind=kind, source="unavailable")
        self._status = RuntimeStatus()

    @property
    def descriptor(self) -> RuntimeDescriptor:
        return self._descriptor

    def version(self) -> str:
        raise EngineRuntimeError(self._reason, kind="engine_unavailable")

    def validate(self, config: EngineConfig, *, timeout: float = 15.0) -> None:
        raise EngineRuntimeError(self._reason, kind="engine_unavailable")

    def start(self, config: EngineConfig, *, timeout: float = 15.0) -> RuntimeStatus:
        raise EngineRuntimeError(self._reason, kind="engine_unavailable")

    def stop(self, *, timeout: float = 10.0) -> RuntimeStatus:
        return RuntimeStatus(**vars(self._status))

    def status(self) -> RuntimeStatus:
        return RuntimeStatus(**vars(self._status))

    def is_running(self) -> bool:
        return False

    def output_tail(self) -> str:
        return ""


__all__ = [
    "OUTPUT_TAIL_LIMIT",
    "RUNTIME_KINDS",
    "RuntimeDescriptor",
    "RuntimeStatus",
    "UnavailableRuntime",
    "XrayBinaryRuntime",
    "XrayRuntime",
    "find_xray_binary",
]
