"""The TUN data plane: real IP packets between a TUN interface and SOCKS5.

A TUN interface alone carries nothing: it needs a **forwarder** that reads IP
packets from the interface, terminates TCP/UDP in userspace and relays every
flow into the engine's loopback SOCKS5 inbound.  Writing that IP stack is out
of scope on purpose, so the forwarder is a real, separate implementation:

    hev-socks5-tunnel 2.20.0 (MIT)
      * Windows  -- ``hev-socks5-tunnel.exe`` creates a Wintun adapter itself
                    (``wintun.dll`` ships next to it) and forwards to SOCKS5;
      * Android  -- ``libhev-socks5-tunnel.so`` (arm64-v8a/armeabi-v7a/x86/x86_64)
                    started by the VpnService on the descriptor it owns.

Both are the same upstream project, which is what makes one contract possible:

    start() stop() is_running() get_stats() get_diagnostics()

The contract encodes the failure rules the engine depends on:

* a forwarder that could not create its interface is **not running** -- there is
  no "probably fine" state;
* counters come from the kernel or from the library, never from an estimate;
* an unexpected exit is detected by a watchdog and surfaced as a crash;
* ``stop()`` is idempotent and leaves no process, no config file and no adapter
  behind.

Why not tun2socks (xjasonlyu, Go) or badvpn-tun2socks: tun2socks is GPL-3.0 and
needs a Go toolchain per platform, badvpn is unmaintained and has no Windows or
Android/descriptor mode.  hev covers IPv4/IPv6, TCP, UDP and DNS over one
implementation for both targets, is MIT licensed, needs no compiler at build
time here (official signed release binaries) and accepts a caller-owned
descriptor on Android -- which is exactly the VpnService model.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable

from .errors import PlatformError
from .quiet import no_window

#: Pinned upstream release; both the binary and the Android AAR come from here.
HEV_VERSION = "2.20.0"
HEV_LICENSE = "MIT"
HEV_EXECUTABLE = "hev-socks5-tunnel.exe"
HEV_WINTUN = "wintun.dll"
HEV_ANDROID_LIBRARY = "libhev-socks5-tunnel.so"
HEV_ANDROID_CLASS = "hev.htproxy.TProxyService"

OUTPUT_TAIL_LIMIT = 4_000
DEFAULT_MTU = 1500


# --------------------------------------------------------------------- config
@dataclass(frozen=True)
class TunForwarderConfig:
    """Everything the forwarder needs; no hidden defaults in the call sites."""

    tun_name: str = "cfpicker-tun"
    tun_address: str = ""
    tun_prefix: int = 24
    tun_ipv6: str = ""
    mtu: int = DEFAULT_MTU
    socks_host: str = "127.0.0.1"
    socks_port: int = 0
    udp: bool = True
    icmp: str = "off"
    log_level: str = "warn"
    #: Executable path (Windows/Linux process backend).
    executable: str = ""
    #: Directory holding ``wintun.dll``; defaults to the executable's directory.
    wintun_dir: str = ""
    #: Where the generated configuration is written.
    workdir: str = ""
    #: Adapter GUID; pinning it makes teardown deterministic on Windows.
    guid: str = ""
    wintun_ring_capacity: int = 512 * 1024

    def to_hev_yaml(self) -> str:
        """Render the upstream YAML configuration (2.20.0 schema)."""
        lines = ["tunnel:"]
        lines.append(f"  name: {self.tun_name}")
        if self.guid:
            lines.append(f"  guid: {self.guid}")
        lines.append(f"  mtu: {int(self.mtu)}")
        if self.tun_address:
            lines.append(f"  ipv4: {self.tun_address}")
        if self.tun_ipv6:
            lines.append(f"  ipv6: '{self.tun_ipv6}'")
        lines.append(f"  icmp: '{self.icmp}'")
        lines.append("socks5:")
        lines.append(f"  port: {int(self.socks_port)}")
        lines.append(f"  address: {self.socks_host}")
        lines.append(f"  udp: '{'udp' if self.udp else 'tcp'}'")
        lines.append("misc:")
        lines.append(f"  log-level: {self.log_level}")
        # ``stderr`` (not the default ``null``) so a failure is diagnosable; the
        # forwarder otherwise exits silently with a bare exit code.
        lines.append("  log-file: stderr")
        if sys.platform.startswith("win"):
            lines.append(f"  wintun-ring-capacity: {int(self.wintun_ring_capacity)}")
        return "\n".join(lines) + "\n"

    def with_socks_port(self, port: int) -> "TunForwarderConfig":
        return replace(self, socks_port=int(port))

    def to_dict(self) -> dict[str, Any]:
        return {
            "tun_name": self.tun_name,
            "tun_address": self.tun_address,
            "tun_prefix": int(self.tun_prefix),
            "tun_ipv6": self.tun_ipv6,
            "mtu": int(self.mtu),
            "socks_host": self.socks_host,
            "socks_port": int(self.socks_port),
            "udp": bool(self.udp),
            "icmp": self.icmp,
            "log_level": self.log_level,
            "executable": self.executable,
            "workdir": self.workdir,
            "guid": self.guid,
        }


@dataclass
class ForwarderStatus:
    """State of the forwarder, including what the kernel measured."""

    running: bool = False
    kind: str = ""
    pid: int | None = None
    started_at: float | None = None
    stopped_at: float | None = None
    exit_code: int | None = None
    crash: bool = False
    restarts: int = 0
    tun_name: str = ""
    adapter_up: bool = False
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    rx_packets: int | None = None
    tx_packets: int | None = None
    counters_source: str = "unavailable"
    last_error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "kind": self.kind,
            "pid": self.pid,
            "started_at": self.started_at,
            "stopped_at": self.stopped_at,
            "exit_code": self.exit_code,
            "crash": self.crash,
            "restarts": self.restarts,
            "tun_name": self.tun_name,
            "adapter_up": self.adapter_up,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "rx_packets": self.rx_packets,
            "tx_packets": self.tx_packets,
            "counters_source": self.counters_source,
            "last_error": self.last_error,
        }


class TunForwarder(ABC):
    """One contract for every way of forwarding TUN traffic into SOCKS5."""

    kind = "abstract"

    @property
    @abstractmethod
    def config(self) -> TunForwarderConfig | None: ...

    @abstractmethod
    def start(self, config: TunForwarderConfig, *, timeout: float = 20.0) -> ForwarderStatus: ...

    @abstractmethod
    def stop(self, *, timeout: float = 10.0) -> ForwarderStatus: ...

    @abstractmethod
    def is_running(self) -> bool: ...

    @abstractmethod
    def status(self) -> ForwarderStatus: ...

    def get_stats(self) -> dict[str, Any]:
        return self.status().to_dict()

    def get_diagnostics(self) -> dict[str, Any]:
        status = self.status()
        return {
            "kind": self.kind,
            "status": status.to_dict(),
            "config": (self.config.to_dict() if self.config else None),
        }

    def close(self) -> None:
        self.stop()


class UnavailableForwarder(TunForwarder):
    """Explicit refusal; never a silent no-op that would look like success."""

    kind = "unavailable"

    def __init__(self, reason: str, *, error_kind: str = "forwarder_unavailable") -> None:
        self.reason = str(reason)
        self.error_kind = error_kind
        self._config: TunForwarderConfig | None = None

    @property
    def config(self) -> TunForwarderConfig | None:
        return self._config

    def start(self, config: TunForwarderConfig, *, timeout: float = 20.0) -> ForwarderStatus:
        self._config = config
        raise PlatformError(self.reason, kind=self.error_kind)

    def stop(self, *, timeout: float = 10.0) -> ForwarderStatus:
        return ForwarderStatus(kind=self.kind)

    def is_running(self) -> bool:
        return False

    def status(self) -> ForwarderStatus:
        return ForwarderStatus(kind=self.kind, last_error=self.reason)


# ------------------------------------------------------------------ discovery
def project_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents[:5]:
        if (parent / "pyproject.toml").is_file() or (parent / "android").is_dir():
            return parent
    return here.parent


def bundled_dirs() -> list[Path]:
    """Where a shipped forwarder may live, most specific first."""
    candidates: list[Path] = []
    root = project_root()
    candidates.append(Path(__file__).resolve().parent / "bin")
    candidates.append(root / "vpn-forwarder")
    candidates.append(root / ".cache" / "vpn-forwarder" / "win64" / "hev-socks5-tunnel")
    candidates.append(root / "vendor" / "hev")
    return candidates


def find_hev_executable(explicit: str = "") -> str:
    """Resolve the forwarder binary without downloading anything at runtime."""
    for raw in (explicit, os.environ.get("CFP_HEV_TUNNEL_PATH", "")):
        if raw:
            path = Path(raw)
            if path.is_dir():
                path = path / HEV_EXECUTABLE
            if path.is_file():
                return str(path)
    on_path = shutil.which("hev-socks5-tunnel") or shutil.which("hev-socks5-tunnel.exe")
    if on_path:
        return on_path
    for directory in bundled_dirs():
        candidate = directory / HEV_EXECUTABLE
        try:
            if candidate.is_file():
                return str(candidate)
        except OSError:
            continue
    return ""


def find_wintun(exe_path: str = "", explicit: str = "") -> str:
    """``wintun.dll`` must match the executable's directory or be overridden."""
    override = explicit or os.environ.get("CFP_WINTUN_DLL", "")
    if override:
        return str(Path(override)) if Path(override).is_file() else ""
    if exe_path:
        sibling = Path(exe_path).with_name(HEV_WINTUN)
        if sibling.is_file():
            return str(sibling)
    for directory in bundled_dirs():
        candidate = directory / HEV_WINTUN
        try:
            if candidate.is_file():
                return str(candidate)
        except OSError:
            continue
    system_root = os.environ.get("SystemRoot") or r"C:\Windows"
    fallback = Path(system_root) / "System32" / HEV_WINTUN
    return str(fallback) if fallback.is_file() else ""


def forwarder_kind_available() -> tuple[bool, str]:
    """Probe without starting anything: is a real forwarder installable here?"""
    if sys.platform.startswith("win"):
        exe = find_hev_executable()
        if not exe:
            return False, "hev-socks5-tunnel.exe was not found (run tools/fetch_vpn_forwarder.py)"
        if not find_wintun(exe):
            return False, "wintun.dll was not found next to the forwarder"
        return True, f"hev-socks5-tunnel at {exe}"
    if sys.platform == "linux":
        exe = find_hev_executable()
        if not exe:
            return False, "hev-socks5-tunnel was not found"
        if not Path("/dev/net/tun").exists():
            return False, "/dev/net/tun is missing in this environment"
        return True, f"hev-socks5-tunnel at {exe}"
    return False, f"no TUN forwarder implementation for {sys.platform}"


# --------------------------------------------------------------- process impl
def _creation_flags() -> dict[str, Any]:
    if sys.platform.startswith("win"):
        creationflags = 0
        creationflags |= getattr(subprocess, "CREATE_NO_WINDOW", 0)
        return {"creationflags": creationflags}
    return {"start_new_session": True}


def _terminate_tree(process: Any) -> None:
    pid = int(getattr(process, "pid", 0) or 0)
    if pid <= 0:
        return
    if sys.platform.startswith("win"):
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(pid)],
                capture_output=True,
                timeout=15,
                check=False,
                creationflags=no_window(),
            )
            return
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        process.terminate()
    except (OSError, ValueError):
        pass


class HevSocks5TunnelForwarder(TunForwarder):
    """Supervised ``hev-socks5-tunnel`` process (Windows, and Linux for CI)."""

    kind = "hev-socks5-tunnel"

    def __init__(
        self,
        executable: str = "",
        *,
        wintun_dll: str = "",
        workdir: Path | str | None = None,
        popen_factory: Callable[..., Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
        on_crash: Callable[[ForwarderStatus], None] | None = None,
        ready_probe: Callable[[TunForwarderConfig, float], bool] | None = None,
        counters: Callable[[TunForwarderConfig], dict[str, Any] | None] | None = None,
        keep_config: bool = False,
        creation_flags: dict[str, Any] | None = None,
    ) -> None:
        self._executable = str(executable or find_hev_executable())
        self._wintun = str(wintun_dll or find_wintun(self._executable))
        self._workdir_override = Path(workdir) if workdir else None
        self._popen = popen_factory or subprocess.Popen
        self._clock = clock
        self._on_crash = on_crash
        self._ready_probe = ready_probe or _default_ready_probe
        self._counters = counters or _default_counters
        self._keep_config = bool(keep_config)
        self._creation_flags = dict(creation_flags or {}) if creation_flags is not None else _creation_flags()

        self._lock = threading.RLock()
        self._process: Any | None = None
        self._config: TunForwarderConfig | None = None
        self._config_path: Path | None = None
        self._workdir: Path | None = None
        self._status = ForwarderStatus(kind=self.kind)
        self._out = bytearray()
        self._err = bytearray()
        self._reader: threading.Thread | None = None
        self._watchdog: threading.Thread | None = None
        self._stopping = threading.Event()
        self._version = ""

    # ------------------------------------------------------------------ facts
    @property
    def config(self) -> TunForwarderConfig | None:
        with self._lock:
            return self._config

    @property
    def executable(self) -> str:
        return self._executable

    @property
    def wintun_dll(self) -> str:
        return self._wintun

    def version(self, *, timeout: float = 10.0) -> str:
        with self._lock:
            if self._version:
                return self._version
        if not self._executable or not Path(self._executable).is_file():
            raise PlatformError(
                "the TUN forwarder executable is not installed", kind="forwarder_unavailable"
            )
        try:
            completed = subprocess.run(
                [self._executable, "--version"],
                capture_output=True,
                timeout=timeout,
                check=False,
                creationflags=no_window(),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise PlatformError(
                f"cannot read the forwarder version: {type(exc).__name__}",
                kind="forwarder_unavailable",
            ) from exc
        text = ((completed.stdout or b"") + (completed.stderr or b"")).decode("utf-8", "replace")
        for line in text.splitlines():
            if line.strip().lower().startswith("version:"):
                with self._lock:
                    self._version = line.split(":", 1)[1].strip()
                return self._version
        raise PlatformError(
            "the forwarder did not report a version", kind="forwarder_unavailable",
            details={"output": text[-400:]},
        )

    def status(self) -> ForwarderStatus:
        with self._lock:
            snapshot = ForwarderStatus(**vars(self._status))
            config = self._config
        counters = self._read_counters(config)
        if counters:
            snapshot.rx_bytes = counters.get("rx_bytes", snapshot.rx_bytes)
            snapshot.tx_bytes = counters.get("tx_bytes", snapshot.tx_bytes)
            snapshot.rx_packets = counters.get("rx_packets", snapshot.rx_packets)
            snapshot.tx_packets = counters.get("tx_packets", snapshot.tx_packets)
            snapshot.counters_source = str(counters.get("source") or snapshot.counters_source)
            if "up" in counters:
                snapshot.adapter_up = bool(counters["up"])
        return snapshot

    def get_stats(self) -> dict[str, Any]:
        data = self.status().to_dict()
        data["version"] = self._version
        data["executable"] = self._executable
        return data

    def output_tail(self, limit: int = OUTPUT_TAIL_LIMIT) -> str:
        with self._lock:
            out = bytes(self._out)[-limit:].decode("utf-8", "replace")
            err = bytes(self._err)[-limit:].decode("utf-8", "replace")
        return "\n".join(part for part in (out, err) if part).strip()

    def get_diagnostics(self) -> dict[str, Any]:
        data = super().get_diagnostics()
        data.update(
            {
                "executable": self._executable,
                "wintun": self._wintun,
                "version": self._version,
                "config_path": str(self._config_path) if self._config_path else "",
                "output_tail": self.output_tail(),
            }
        )
        return data

    # ------------------------------------------------------------- lifecycle
    def is_running(self) -> bool:
        with self._lock:
            process = self._process
        return process is not None and process.poll() is None

    def start(self, config: TunForwarderConfig, *, timeout: float = 20.0) -> ForwarderStatus:
        with self._lock:
            if self._process is not None and self._process.poll() is None:
                raise PlatformError("the TUN forwarder is already running", kind="already_running")
            self._require_bundle()
            self._config = config
            self._stopping.clear()
            self._out.clear()
            self._err.clear()
            path = self._write_config(config)
            self._status = ForwarderStatus(
                running=False,
                kind=self.kind,
                pid=None,
                started_at=time.time(),
                stopped_at=None,
                exit_code=None,
                crash=False,
                restarts=self._status.restarts,
                tun_name=config.tun_name,
                last_error="",
            )

        directory = Path(self._executable).parent
        try:
            process = self._popen(
                [self._executable, str(path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                cwd=str(directory),
                env=self._env(),
                **self._creation_flags,
            )
        except OSError as exc:
            with self._lock:
                self._status.last_error = f"start failed: {type(exc).__name__}"
            raise PlatformError(
                f"the TUN forwarder could not be started: {type(exc).__name__}",
                kind="forwarder_start_failed",
            ) from exc

        with self._lock:
            self._process = process
            self._status.pid = int(process.pid)
        self._start_readers(process)
        self._start_watchdog(process)

        deadline = self._clock() + max(0.1, float(timeout))
        while self._clock() < deadline:
            exit_code = process.poll()
            if exit_code is not None:
                self._stopping.set()
                tail = self.output_tail()
                self._join()
                with self._lock:
                    self._process = None
                    self._status.running = False
                    self._status.exit_code = exit_code
                    self._status.last_error = (
                        f"the forwarder exited during startup (code {exit_code})"
                    )
                self._cleanup_config()
                kind = _classify_failure(tail)
                raise PlatformError(
                    self._status.last_error,
                    kind=kind,
                    details={"exit_code": exit_code, "output": tail[-1200:], "tun": config.tun_name},
                )
            if self._ready_probe(config, max(0.1, deadline - self._clock())):
                with self._lock:
                    self._status.running = True
                    self._status.adapter_up = True
                    status = ForwarderStatus(**vars(self._status))
                return status
            time.sleep(0.05)

        tail = self.output_tail()
        self._terminate()
        self._join()
        with self._lock:
            self._process = None
            self._status.running = False
            self._status.last_error = "the forwarder did not bring the interface up in time"
        self._cleanup_config()
        raise PlatformError(
            self._status.last_error,
            kind="forwarder_start_timeout",
            details={"tun": config.tun_name, "output": tail[-800:]},
        )

    def stop(self, *, timeout: float = 10.0) -> ForwarderStatus:
        self._stopping.set()
        with self._lock:
            process = self._process
        if process is not None:
            if process.poll() is None:
                self._terminate()
                try:
                    process.wait(timeout=max(0.1, float(timeout)))
                except subprocess.TimeoutExpired:
                    _terminate_tree(process)
                    try:
                        process.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
            self._join()
            with self._lock:
                self._status.running = False
                self._status.exit_code = process.poll()
                self._status.stopped_at = time.time()
                self._status.crash = False
                self._process = None
        else:
            with self._lock:
                self._status.running = False
        final = self.status()
        self._cleanup_config()
        return final

    def close(self) -> None:
        try:
            self.stop()
        finally:
            with self._lock:
                directory = self._workdir
                self._workdir = None
        if directory is not None:
            shutil.rmtree(directory, ignore_errors=True)

    # ---------------------------------------------------------------- internals
    def _require_bundle(self) -> None:
        if not self._executable or not Path(self._executable).is_file():
            raise PlatformError(
                "the TUN forwarder executable is not installed (hev-socks5-tunnel)",
                kind="forwarder_unavailable",
                details={"expected": self._executable},
            )
        if sys.platform.startswith("win"):
            if not self._wintun:
                raise PlatformError(
                    "wintun.dll is not installed next to the forwarder; a TUN adapter cannot be created",
                    kind="driver_missing",
                )
            from .windows import is_elevated

            # Wintun refuses to create an adapter for a non-elevated process and
            # the forwarder exits with a bare code ("socks5 tunnel open (No
            # error)"), so the reason is stated here instead of guessed later.
            if not is_elevated():
                raise PlatformError(
                    "creating a Wintun adapter requires an elevated process",
                    kind="elevation_required",
                    details={"executable": self._executable, "wintun": self._wintun},
                )

    def _env(self) -> dict[str, str] | None:
        env = dict(os.environ)
        if sys.platform.startswith("win") and self._wintun:
            directory = str(Path(self._wintun).parent)
            current = env.get("PATH", "")
            if directory.lower() not in current.lower():
                env["PATH"] = directory + (os.pathsep + current if current else "")
            env.setdefault("CFP_WINTUN_DLL", self._wintun)
        return env

    def _ensure_workdir(self) -> Path:
        with self._lock:
            if self._workdir is not None:
                return self._workdir
            base = None
            if self._workdir_override:
                # Callers hand us a fresh temp base that may not exist yet (the
                # elevated integration test passes <temp>/tun); mkdtemp() fails
                # with WinError 3 instead of creating it.
                base = Path(self._workdir_override)
                base.mkdir(parents=True, exist_ok=True)
            self._workdir = Path(
                tempfile.mkdtemp(
                    prefix="cfpicker-tun-",
                    dir=str(base) if base is not None else None,
                )
            )
            return self._workdir

    def _write_config(self, config: TunForwarderConfig) -> Path:
        directory = self._ensure_workdir()
        path = directory / "hev-socks5-tunnel.yml"
        path.write_text(config.to_hev_yaml(), encoding="utf-8")
        with self._lock:
            self._config_path = path
        return path

    def _cleanup_config(self) -> None:
        with self._lock:
            path = self._config_path
        if path is not None and not self._keep_config:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    def _read_counters(self, config: TunForwarderConfig | None) -> dict[str, Any] | None:
        if config is None:
            return None
        try:
            return self._counters(config)
        except Exception:  # noqa: BLE001 - counters must never break status
            return None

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

        reader = threading.Thread(target=run, name="cfpicker-tun-output", daemon=True)
        reader.start()
        with self._lock:
            self._reader = reader

    def _start_watchdog(self, process: Any) -> None:
        def watch() -> None:
            try:
                exit_code = process.wait()
            except Exception:  # noqa: BLE001
                exit_code = process.poll()
            if self._stopping.is_set():
                return
            with self._lock:
                self._status.running = False
                self._status.adapter_up = False
                self._status.exit_code = exit_code
                self._status.stopped_at = time.time()
                self._status.crash = True
                if not self._status.last_error:
                    self._status.last_error = f"the forwarder exited unexpectedly (code {exit_code})"
                status = ForwarderStatus(**vars(self._status))
            if self._on_crash is not None:
                try:
                    self._on_crash(status)
                except Exception:  # noqa: BLE001 - a crash handler must not die
                    pass

        watchdog = threading.Thread(target=watch, name="cfpicker-tun-watchdog", daemon=True)
        watchdog.start()
        with self._lock:
            self._watchdog = watchdog

    def _terminate(self) -> None:
        with self._lock:
            process = self._process
        if process is not None:
            _terminate_tree(process)

    def _join(self) -> None:
        with self._lock:
            threads = [self._reader, self._watchdog]
            self._reader = None
            self._watchdog = None
        for thread in threads:
            if thread is not None and thread.is_alive() and thread is not threading.current_thread():
                thread.join(timeout=3.0)


# ------------------------------------------------------------------- helpers
def _classify_failure(output: str) -> str:
    """Map the forwarder's own words onto an actionable error kind."""
    text = (output or "").lower()
    if "tunnel open" in text or "wintun" in text and "open" in text:
        return "tunnel_open_failed"
    if "wintun" in text and ("not found" in text or "load" in text):
        return "driver_missing"
    if "administrator" in text or "access is denied" in text or "elevat" in text:
        return "elevation_required"
    if "socks5" in text and ("refused" in text or "failed" in text):
        return "forwarder_socks_unreachable"
    if "config" in text and ("invalid" in text or "parse" in text):
        return "forwarder_config_invalid"
    return "forwarder_start_failed"


def _default_ready_probe(config: TunForwarderConfig, timeout: float) -> bool:
    """The interface must exist in the kernel before the tunnel counts as up."""
    from . import netif

    if not config.tun_name:
        return True
    deadline = time.monotonic() + max(0.1, timeout)
    while time.monotonic() < deadline:
        if netif.interface_exists(config.tun_name):
            return True
        time.sleep(0.1)
    return False


def _default_counters(config: TunForwarderConfig) -> dict[str, Any] | None:
    from . import netif

    counters = netif.interface_counters(config.tun_name)
    return counters.to_dict() if counters is not None else None


# ---------------------------------------------------------------- TCP probe
@dataclass
class DataPlaneResult:
    ok: bool = False
    detail: str = ""
    latency_ms: float | None = None
    target: str = ""
    local_address: str = ""
    payload: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "detail": self.detail,
            "latency_ms": self.latency_ms,
            "target": self.target,
            "local_address": self.local_address,
            "payload": self.payload,
        }


def probe_tcp_through_tun(
    target_host: str,
    target_port: int,
    *,
    source_address: str,
    timeout: float = 6.0,
    request: str = "",
    expect: str = "",
) -> DataPlaneResult:
    """Open a real TCP connection *from the TUN address* to ``target``.

    The socket is bound to the tunnel's own address, so the kernel has to route
    the packet into the TUN interface; a successful reply therefore proves the
    whole chain (TUN -> forwarder -> SOCKS5 -> engine) carried real traffic.
    """
    result = DataPlaneResult(target=f"{target_host}:{int(target_port)}", local_address=source_address)
    started = time.monotonic()
    try:
        sock = socket.create_connection(
            (target_host, int(target_port)),
            timeout=max(0.5, float(timeout)),
            source_address=(source_address, 0) if source_address else None,
        )
    except OSError as exc:
        result.detail = f"{type(exc).__name__}: {exc}"[:200]
        return result
    try:
        elapsed_ms = (time.monotonic() - started) * 1000.0
        if request:
            sock.sendall(request.encode("ascii"))
            sock.settimeout(max(0.5, float(timeout)))
            chunks = []
            total = 0
            try:
                while total < 4096:
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if expect and expect.encode("ascii") in b"".join(chunks):
                        break
            except socket.timeout:
                pass
            result.payload = b"".join(chunks).decode("utf-8", "replace")[:400]
            if expect and expect not in result.payload:
                result.detail = f"the reply did not contain {expect!r}"
                return result
        result.ok = True
        result.latency_ms = round(elapsed_ms, 2)
        result.detail = "tcp through tun established"
        return result
    finally:
        try:
            sock.close()
        except OSError:
            pass


__all__ = [
    "DataPlaneResult",
    "ForwarderStatus",
    "HEV_ANDROID_CLASS",
    "HEV_ANDROID_LIBRARY",
    "HEV_EXECUTABLE",
    "HEV_LICENSE",
    "HEV_VERSION",
    "HEV_WINTUN",
    "HevSocks5TunnelForwarder",
    "TunForwarder",
    "TunForwarderConfig",
    "UnavailableForwarder",
    "bundled_dirs",
    "find_hev_executable",
    "find_wintun",
    "forwarder_kind_available",
    "probe_tcp_through_tun",
]
