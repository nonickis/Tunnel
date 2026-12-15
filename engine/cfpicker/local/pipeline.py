"""Pipelined Stage 1 -> Stage 2 scanner, transferred from the Termux picker.

The reference implementation lives in ``132/cf-auto-picker/picker.py``.  Its
defining property is preserved here: Stage 1 probes IPs concurrently and pushes
every admitted ``(ip, transport)`` into a bounded queue *while Stage 1 is still
running*; Stage 2 workers consume that queue immediately, so E2E verification
overlaps the rest of the scan instead of waiting for it to finish.

Differences from the reference (recorded in ``docs/CONFIG_REFRESH.md``):

* every parameter is configurable instead of a module constant;
* the candidate queue and the IP queue are bounded and awaited (backpressure);
* pause/resume/cancel and a resumable checkpoint are explicit;
* Stage 1 and Stage 2 collect per-transport counters, so a failing WS probe
  never removes an XHTTP candidate;
* the strict verdict is computed by :class:`LocalPickerResult`, i.e. by
  ``stage2_checkpoint.is_confirmed_pass``, not by this module.

Nothing here runs automatically: :class:`PipelineScanner` needs an explicit
``stage1_probe`` and ``e2e_verifier``.  The bundled :class:`TlsStage1Probe`
performs real TLS handshakes and :class:`XrayE2eVerifier` executes Xray, but the
latter refuses to run until ``allow_execution=True`` is passed explicitly.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import ssl
import tempfile
import time
import uuid as uuid_module
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Protocol

from ..vpn.quiet import no_window
from .pools import LocalPickerStore
from .results import LocalPickerResult, ResultError

TRANSPORTS = ("xhttp", "ws")
SCANNER_VERSION = "cfpicker-pipeline-1"
DEFAULT_TEST_URL = "https://www.cloudflare.com/cdn-cgi/trace"


class PipelineError(RuntimeError):
    def __init__(self, message: str, *, kind: str = "invalid") -> None:
        self.kind = kind
        super().__init__(message)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _round(value: float | None) -> float | None:
    return None if value is None else round(float(value), 1)


@dataclass(frozen=True)
class PipelineConfig:
    """All tunables of the Termux pipeline, including its device limits."""

    # Stage 1 (reference: 48-64 workers, TLS only)
    stage1_workers: int = 64
    tls_timeout: float = 3.0
    #: Optional preliminary latency gate.  The reference code has no such gate
    #: (its documentation claims 400 ms); ``None`` keeps code behaviour.
    latency_threshold_ms: float | None = None
    # Candidate density limits (reference: 3 per /16, 30 sampled per /24)
    max_per_prefix16: int = 3
    ips_per_24: int = 30
    #: Runtime cap per /24; 0 disables it (the reference only samples).
    max_per_prefix24: int = 0
    # Stage 2 (reference: 3 IP workers, at most 6 Xray processes)
    e2e_ip_workers: int = 3
    max_xray: int = 6
    target_configs: int = 10
    #: Bounded candidate queue; 0 means ``stage1_workers * 2`` like the original.
    queue_size: int = 0
    candidate_limit: int = 0
    # Transport ports and probe target
    xhttp_port: int = 443
    ws_port: int = 2053
    sni: str = "vpn.example.com"
    xhttp_path: str = "/stream-data/media"
    xhttp_mode: str = "auto"
    xpadding_bytes: str = "100-1000"
    ws_path: str = "/stream/media"
    ws_host: str = ""
    expected_exit_ip: str | None = None
    test_url: str = DEFAULT_TEST_URL
    socks_port_base: int = 19000

    def __post_init__(self) -> None:
        if self.stage1_workers < 1:
            raise ValueError("stage1_workers must be at least 1")
        if self.e2e_ip_workers < 1:
            raise ValueError("e2e_ip_workers must be at least 1")
        if self.max_xray < 1:
            raise ValueError("max_xray must be at least 1")
        if self.max_per_prefix16 < 0 or self.max_per_prefix24 < 0:
            raise ValueError("prefix limits must be >= 0")
        if not 1 <= self.ips_per_24 <= 254:
            raise ValueError("ips_per_24 must be between 1 and 254")
        if self.target_configs < 0:
            raise ValueError("target_configs must be >= 0")
        if self.queue_size < 0:
            raise ValueError("queue_size must be >= 0")
        if self.latency_threshold_ms is not None and self.latency_threshold_ms <= 0:
            raise ValueError("latency_threshold_ms must be positive or None")

    @property
    def queue_capacity(self) -> int:
        return self.queue_size or self.stage1_workers * 2

    def port_for(self, transport: str) -> int:
        if transport == "xhttp":
            return self.xhttp_port
        if transport == "ws":
            return self.ws_port
        raise PipelineError(f"unsupported transport {transport!r}", kind="unsupported_transport")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def recommended(cls, cpu_count: int | None = None, **overrides: Any) -> "PipelineConfig":
        """A device-aware default; never assumes a phone can run 64 sockets.

        The Termux reference was tuned on a specific device.  On a small host the
        worker count follows the CPU count and stays below the reference value;
        an explicit ``stage1_workers`` override is always honoured.
        """
        cpus = cpu_count if cpu_count is not None else (os.cpu_count() or 2)
        workers = max(4, min(64, cpus * 4))
        values: dict[str, Any] = {"stage1_workers": workers}
        values.update(overrides)
        if "max_xray" not in values:
            values["max_xray"] = min(6, max(2, int(values.get("e2e_ip_workers", 3)) * 2))
        return cls(**values)


# --------------------------------------------------------------------- IP pool
def build_ip_pool(
    cidr_text: str,
    *,
    ips_per_24: int = 30,
    rng: random.Random | None = None,
) -> tuple[list[str], int]:
    """Sample hosts per /24 from /16-..-/24 CIDRs, as the reference does."""
    generator = rng or random.Random()
    networks: list[ipaddress.IPv4Network] = []
    for raw in (cidr_text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue
        for token in re.split(r"[\s,]+", line):
            if not token:
                continue
            try:
                network = ipaddress.ip_network(token, strict=False)
            except ValueError:
                continue
            if isinstance(network, ipaddress.IPv4Network) and 16 <= network.prefixlen <= 24:
                networks.append(network)
    networks = list(dict.fromkeys(networks))
    pool: list[str] = []
    seen: set[str] = set()
    for network in networks:
        blocks = [network] if network.prefixlen == 24 else network.subnets(new_prefix=24)
        for block in blocks:
            hosts = generator.sample(range(1, 255), min(int(ips_per_24), 254))
            prefix = block.network_address.exploded.rsplit(".", 1)[0]
            for host in hosts:
                ip = f"{prefix}.{host}"
                if ip not in seen:
                    seen.add(ip)
                    pool.append(ip)
    generator.shuffle(pool)
    return pool, len(networks)


# --------------------------------------------------------------- stage 1 probe
async def tls_probe(
    ip: str,
    port: int,
    *,
    sni: str,
    timeout: float,
) -> dict[str, Any]:
    """TLS handshake to an IP with the service SNI; no HTTP request."""
    context = ssl.create_default_context()
    writer: asyncio.StreamWriter | None = None
    started = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=context, server_hostname=sni),
            timeout=timeout,
        )
        return {"ok": True, "latency_ms": _round((time.perf_counter() - started) * 1000), "error": None}
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - every probe failure is a typed row
        return {
            "ok": False,
            "latency_ms": _round((time.perf_counter() - started) * 1000),
            "error": type(exc).__name__,
        }
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass


class Stage1Probe(Protocol):
    async def probe(self, ip: str) -> dict[str, dict[str, Any]]: ...


class TlsStage1Probe:
    """Probe both real transport ports independently."""

    def __init__(self, config: PipelineConfig) -> None:
        self.config = config

    async def probe(self, ip: str) -> dict[str, dict[str, Any]]:
        xhttp, ws = await asyncio.gather(
            tls_probe(ip, self.config.xhttp_port, sni=self.config.sni, timeout=self.config.tls_timeout),
            tls_probe(ip, self.config.ws_port, sni=self.config.sni, timeout=self.config.tls_timeout),
        )
        return {"xhttp": xhttp, "ws": ws}


# --------------------------------------------------------------- stage 2 E2E
class E2eVerifier(Protocol):
    async def verify(self, ip: str, transport: str, *, port: int) -> dict[str, Any]: ...


def build_xray_config(
    ip: str,
    transport: str,
    uuid: str,
    socks_port: int,
    log_path: Path,
    config: PipelineConfig,
) -> dict[str, Any]:
    """Client config translated from the Termux reference, no hidden defaults."""
    port = config.port_for(transport)
    stream: dict[str, Any] = {
        "network": transport,
        "security": "tls",
        "tlsSettings": {
            "serverName": config.sni,
            "alpn": ["h2", "http/1.1"] if transport == "xhttp" else ["http/1.1"],
        },
    }
    if transport == "xhttp":
        stream["xhttpSettings"] = {
            "path": config.xhttp_path,
            "mode": config.xhttp_mode,
            "xPaddingBytes": config.xpadding_bytes,
        }
    else:
        stream["wsSettings"] = {
            "path": config.ws_path,
            "host": config.ws_host or config.sni,
        }
    return {
        "log": {"loglevel": "warning", "error": str(log_path)},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": ip,
                            "port": port,
                            "users": [{"id": uuid, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": stream,
            }
        ],
    }


class XrayE2eVerifier:
    """Real Xray + curl trace E2E, faithful to ``132/cf-auto-picker/picker.py``.

    Execution is gated behind ``allow_execution``: importing or constructing the
    verifier never starts a scan.  The UUID is written only into a temporary
    config with ``0600`` permissions and removed in ``finally``.
    """

    def __init__(
        self,
        *,
        config: PipelineConfig,
        identity: str,
        xray_path: str,
        curl_path: str = "",
        allow_execution: bool = False,
        socks_timeout: float = 7.0,
        curl_connect_timeout: int = 8,
        curl_max_time: int = 18,
        measure_speed: bool = False,
        speed_bytes: int = 4_000_000,
        speed_timeout: float = 15.0,
    ) -> None:
        if not identity:
            raise PipelineError("identity is required for E2E", kind="missing_identity")
        self.config = config
        self.identity = identity
        self.xray_path = xray_path
        self.curl_path = curl_path or shutil.which("curl") or "curl"
        self.allow_execution = allow_execution
        self.socks_timeout = socks_timeout
        self.curl_connect_timeout = curl_connect_timeout
        self.curl_max_time = curl_max_time
        #: Download a fixed block through the same SOCKS inbound and report the
        #: rate.  Off for bulk scans, on for a single-address check.
        self.measure_speed = measure_speed
        self.speed_bytes = max(100_000, int(speed_bytes))
        self.speed_timeout = float(speed_timeout)
        self._next_port = config.socks_port_base
        self._port_lock = asyncio.Lock()

    async def _socks_port(self) -> int:
        async with self._port_lock:
            port = self._next_port
            self._next_port += 2
            if self._next_port > 65000:
                self._next_port = self.config.socks_port_base
            return port

    async def _wait_socks(self, process: asyncio.subprocess.Process, port: int) -> bool:
        deadline = time.monotonic() + self.socks_timeout
        while time.monotonic() < deadline:
            if process.returncode is not None:
                return False
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    return True
            except OSError:
                await asyncio.sleep(0.1)
        return False

    async def _measure_speed(self, socks_port: int) -> dict[str, Any]:
        """Download a fixed block through an open SOCKS inbound, in Mbit/s."""
        url = f"https://speed.cloudflare.com/__down?bytes={self.speed_bytes}"
        try:
            curl = await asyncio.create_subprocess_exec(
                self.curl_path,
                "-sS",
                "--socks5-hostname",
                f"127.0.0.1:{socks_port}",
                "--connect-timeout",
                str(self.curl_connect_timeout),
                "--max-time",
                str(int(self.speed_timeout)),
                "-o",
                os.devnull,
                "-w",
                "%{speed_download} %{size_download}",
                url,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                creationflags=no_window(),
            )
        except OSError as exc:
            return {"error": f"speed_curl: {type(exc).__name__}", "mbps": None}
        try:
            out, _err = await asyncio.wait_for(
                curl.communicate(), timeout=self.speed_timeout + 5
            )
        except asyncio.TimeoutError:
            curl.kill()
            await curl.wait()
            return {"error": "speed_timeout", "mbps": None}
        parts = out.decode("utf-8", "replace").strip().split()
        if curl.returncode != 0 or len(parts) < 2:
            return {"error": "speed_failed", "mbps": None}
        try:
            rate = float(parts[0])
            size = int(float(parts[1]))
        except ValueError:
            return {"error": "speed_unreadable", "mbps": None}
        if rate <= 0 or size <= 0:
            return {"error": "speed_zero", "mbps": None, "bytes": size}
        return {"mbps": round(rate * 8 / 1_000_000, 1), "bytes": size, "error": None}

    async def verify(self, ip: str, transport: str, *, port: int) -> dict[str, Any]:
        if not self.allow_execution:
            raise PipelineError(
                "xray execution is not enabled; pass allow_execution=True explicitly",
                kind="execution_not_enabled",
            )
        if not Path(self.xray_path).is_file():
            raise PipelineError("xray binary is not configured", kind="missing_xray")
        socks_port = await self._socks_port()
        run_dir = Path(tempfile.mkdtemp(prefix="cfpicker-e2e-"))
        config_path = run_dir / f"{ip.replace('.', '_')}-{transport}.json"
        log_path = run_dir / f"{ip.replace('.', '_')}-{transport}-xray.log"
        config_path.write_text(
            json.dumps(build_xray_config(ip, transport, self.identity, socks_port, log_path, self.config)),
            encoding="utf-8",
        )
        try:
            os.chmod(config_path, 0o600)
        except OSError:
            pass
        result: dict[str, Any] = {
            "ip": ip,
            "port": port,
            "transport": transport,
            "mode": "strict",
            "e2e_ok": False,
            "http_code": 0,
            "trace_complete": False,
            "exit_ip": None,
            "exit_ip_verified": False,
            "colo": None,
            "e2e_latency_ms": None,
            "error": None,
            "scanner_version": SCANNER_VERSION,
        }
        process: asyncio.subprocess.Process | None = None
        started = time.monotonic()
        try:
            process = await asyncio.create_subprocess_exec(
                self.xray_path,
                "run",
                "-c",
                str(config_path),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                creationflags=no_window(),
            )
            if not await self._wait_socks(process, socks_port):
                result["error"] = "xray_stopped_or_socks_not_ready"
                return result
            curl = await asyncio.create_subprocess_exec(
                self.curl_path,
                "-sS",
                "--socks5-hostname",
                f"127.0.0.1:{socks_port}",
                "--connect-timeout",
                str(self.curl_connect_timeout),
                "--max-time",
                str(self.curl_max_time),
                "-w",
                "\n__HTTP_CODE__:%{http_code}\n",
                self.config.test_url,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                creationflags=no_window(),
            )
            try:
                out, err = await asyncio.wait_for(
                    curl.communicate(), timeout=self.curl_max_time + 3
                )
            except asyncio.TimeoutError:
                curl.kill()
                await curl.wait()
                result["error"] = "curl_process_timeout"
                return result
            result["e2e_latency_ms"] = _round((time.monotonic() - started) * 1000)
            output = out.decode("utf-8", "replace")
            marker = "__HTTP_CODE__:"
            body = output
            if marker in output:
                body, code = output.rsplit(marker, 1)
                try:
                    result["http_code"] = int(code.strip())
                except ValueError:
                    result["http_code"] = 0
            trace: dict[str, str] = {}
            for line in body.splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    trace[key] = value
            result["exit_ip"] = trace.get("ip")
            result["colo"] = trace.get("colo")
            result["trace_complete"] = (
                all(key in trace for key in ("ip", "colo", "http"))
                and result["http_code"] == 200
            )
            expected = self.config.expected_exit_ip
            result["exit_ip_verified"] = bool(
                expected and result["exit_ip"] == expected and curl.returncode == 0
            )
            result["e2e_ok"] = bool(
                result["trace_complete"]
                and curl.returncode == 0
                and (not expected or result["exit_ip_verified"])
            )
            if result["e2e_ok"] and self.measure_speed:
                measured = await self._measure_speed(socks_port)
                result["speed_mbps"] = measured.get("mbps")
                result["speed_bytes"] = measured.get("bytes")
                result["speed_error"] = measured.get("error")
            if not result["e2e_ok"]:
                error_text = err.decode("utf-8", "replace").strip()
                if error_text:
                    result["error"] = error_text[-240:]
                elif result["http_code"] != 200:
                    result["error"] = "http_status"
                elif expected and result["exit_ip"] != expected:
                    result["error"] = "exit_ip_mismatch"
                elif not result["trace_complete"]:
                    result["error"] = "incomplete_trace"
                else:
                    result["error"] = "e2e_failed"
            return result
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - a failed verifier is a typed row
            result["error"] = type(exc).__name__
            return result
        finally:
            if process is not None and process.returncode is None:
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), timeout=2)
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
            try:
                config_path.unlink(missing_ok=True)
            except OSError:
                pass
            shutil.rmtree(run_dir, ignore_errors=True)


# ------------------------------------------------------------------- progress
@dataclass
class PipelineProgress:
    state: str = "idle"
    scan_id: str = ""
    stage1_total: int = 0
    stage1_done: int = 0
    stage1_active: int = 0
    stage1_peak: int = 0
    stage1_pass: dict[str, int] = field(default_factory=lambda: {"xhttp": 0, "ws": 0})
    admitted: int = 0
    skipped_prefix: int = 0
    queue_candidates: int = 0
    queue_capacity: int = 0
    stage2_active: int = 0
    stage2_peak: int = 0
    xray_active: int = 0
    xray_peak: int = 0
    stage2_done: int = 0
    stage2_pass: dict[str, int] = field(default_factory=lambda: {"xhttp": 0, "ws": 0})
    stage2_fail: dict[str, int] = field(default_factory=lambda: {"xhttp": 0, "ws": 0})
    confirmed: int = 0
    target: int = 0
    paused: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PipelineReport:
    scan_id: str
    state: str
    profile_id: str
    protocol: str
    started_at: str
    finished_at: str
    elapsed_seconds: float
    counters: dict[str, Any]
    results: list[LocalPickerResult]
    diagnostics: list[LocalPickerResult] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    first_stage2_started_at: float | None = None
    last_stage1_finished_at: float | None = None
    checkpoint_path: str = ""
    errors: list[dict[str, Any]] = field(default_factory=list)

    @property
    def strict_passes(self) -> list[LocalPickerResult]:
        return [result for result in self.results if result.e2e_ok]

    @property
    def all_results(self) -> list[LocalPickerResult]:
        return list(self.results) + list(self.diagnostics)

    @property
    def overlap(self) -> bool:
        """True when Stage 2 started before Stage 1 finished the whole list."""
        return bool(
            self.first_stage2_started_at is not None
            and self.last_stage1_finished_at is not None
            and self.first_stage2_started_at < self.last_stage1_finished_at
        )

    def export_document(self) -> dict[str, Any]:
        return {
            "kind": "cfpicker.local-results",
            "schema_version": 1,
            "profile_id": self.profile_id,
            "exported_at": _now(),
            "results": [result.to_dict() for result in self.all_results],
        }

    def import_into(self, service: Any, *, profile_id: str = "", profile: Any = None) -> Any:
        """Feed every row through the existing :class:`LocalPickerImportService`."""
        return service.import_json(
            {"results": [result.to_dict() for result in self.all_results]},
            profile_id=profile_id or self.profile_id,
            profile=profile,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "state": self.state,
            "profile_id": self.profile_id,
            "protocol": self.protocol,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "counters": dict(self.counters),
            "confirmed": len(self.strict_passes),
            "diagnostic": len(self.diagnostics),
            "overlap": self.overlap,
            "results": [result.to_dict() for result in self.results],
            "diagnostics": [result.to_dict() for result in self.diagnostics],
            "errors": list(self.errors),
        }


# -------------------------------------------------------------------- scanner
class PipelineScanner:
    """One pipelined scan for one profile; run it explicitly with ``await run``."""

    def __init__(
        self,
        config: PipelineConfig | None = None,
        *,
        profile_id: str,
        protocol: str = "vless",
        stage1_probe: Stage1Probe | None = None,
        e2e_verifier: E2eVerifier | None = None,
        store: LocalPickerStore | None = None,
        checkpoint_path: Path | str | None = None,
        scan_id: str = "",
        clock: Callable[[], float] = time.perf_counter,
        on_result: Callable[[LocalPickerResult], None] | None = None,
    ) -> None:
        if not profile_id:
            raise PipelineError("profile_id is required; results are pool-scoped", kind="missing_profile")
        self.config = config or PipelineConfig()
        self.profile_id = profile_id
        self.protocol = protocol
        self.stage1_probe = stage1_probe or TlsStage1Probe(self.config)
        self.e2e_verifier = e2e_verifier
        self.scan_id = scan_id or uuid_module.uuid4().hex[:16]
        self.clock = clock
        self.on_result = on_result
        self.checkpoint_path = (
            Path(checkpoint_path)
            if checkpoint_path
            else (store.root / "pipeline" / f"{self.scan_id}.json" if store else None)
        )
        self._store = store
        self._reset()

    # ------------------------------------------------------------- lifecycle
    def _reset(self) -> None:
        self._state = "idle"
        self._stage1_done_ips: set[str] = set()
        self._prefix16: dict[str, int] = {}
        self._prefix24: dict[str, int] = {}
        self._pending: dict[str, dict[str, Any]] = {}
        self._confirmed: dict[str, LocalPickerResult] = {}
        self._results: list[LocalPickerResult] = []
        self._diagnostics: list[LocalPickerResult] = []
        self._events: list[dict[str, Any]] = []
        self._errors: list[dict[str, Any]] = []
        self._cancel_requested = False
        self._stop = asyncio.Event()
        self._gate = asyncio.Event()
        self._gate.set()
        self._lock: asyncio.Lock | None = None
        self._counters: dict[str, Any] = {
            "stage1_total": 0,
            "stage1_done": 0,
            "stage1_active": 0,
            "stage1_peak": 0,
            "stage1_pass": {"xhttp": 0, "ws": 0},
            "admitted": 0,
            "skipped_prefix": 0,
            "stage2_active": 0,
            "stage2_peak": 0,
            "stage2_done": 0,
            "stage2_pass": {"xhttp": 0, "ws": 0},
            "stage2_fail": {"xhttp": 0, "ws": 0},
            "xray_active": 0,
            "xray_peak": 0,
            "first_stage2_started_at": None,
            "last_stage1_finished_at": None,
            "started_perf": None,
            "elapsed_seconds": 0.0,
        }
        self._queue: asyncio.Queue | None = None
        self._started_at = ""
        self._finished_at = ""

    def _reset_async_primitives(self) -> None:
        self._stop = asyncio.Event()
        self._gate = asyncio.Event()
        self._gate.set()
        self._lock = asyncio.Lock()

    def cancel(self) -> None:
        self._cancel_requested = True
        self._stop.set()
        self._gate.set()

    def pause(self) -> None:
        if self._state == "running":
            self._gate.clear()
            self._state = "paused"

    def resume(self) -> None:
        if self._state == "paused":
            self._state = "running"
            self._gate.set()

    def _event(self, name: str, **fields: Any) -> None:
        self._events.append({"event": name, "ts": self.clock(), "wall": _now(), **fields})

    # -------------------------------------------------------------- progress
    def progress(self, *, queue: asyncio.Queue | None = None) -> PipelineProgress:
        active_queue = queue if queue is not None else self._queue
        counters = self._counters
        return PipelineProgress(
            state=self._state,
            scan_id=self.scan_id,
            stage1_total=counters["stage1_total"],
            stage1_done=counters["stage1_done"],
            stage1_active=counters["stage1_active"],
            stage1_peak=counters["stage1_peak"],
            stage1_pass=dict(counters["stage1_pass"]),
            admitted=counters["admitted"],
            skipped_prefix=counters["skipped_prefix"],
            queue_candidates=active_queue.qsize() if active_queue is not None else 0,
            queue_capacity=self.config.queue_capacity,
            stage2_active=counters["stage2_active"],
            stage2_peak=counters["stage2_peak"],
            xray_active=counters["xray_active"],
            xray_peak=counters["xray_peak"],
            stage2_done=counters["stage2_done"],
            stage2_pass=dict(counters["stage2_pass"]),
            stage2_fail=dict(counters["stage2_fail"]),
            confirmed=len(self._confirmed),
            target=self.config.target_configs,
            paused=self._state == "paused",
        )

    # ------------------------------------------------------------ checkpoint
    def save_checkpoint(self) -> Path | None:
        if self.checkpoint_path is None:
            return None
        path = Path(self.checkpoint_path)
        document = {
            "schema_version": 1,
            "scan_id": self.scan_id,
            "profile_id": self.profile_id,
            "protocol": self.protocol,
            "updated_at": _now(),
            "state": self._state,
            "stage1_done_ips": sorted(self._stage1_done_ips),
            "prefix16": dict(self._prefix16),
            "prefix24": dict(self._prefix24),
            "pending": [dict(item) for item in self._pending.values()],
            "confirmed": [result.to_dict() for result in self._confirmed.values()],
            "diagnostics": [result.to_dict() for result in self._diagnostics],
            "counters": {
                key: value
                for key, value in self._counters.items()
                if key not in {"started_perf"}
            },
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, path)
        return path

    def load_checkpoint(self, path: Path | str | None = None) -> dict[str, Any]:
        target = Path(path) if path else self.checkpoint_path
        if target is None or not Path(target).is_file():
            raise PipelineError("checkpoint not found", kind="missing_checkpoint")
        try:
            document = json.loads(Path(target).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PipelineError("checkpoint is unreadable", kind="corrupt_checkpoint") from exc
        if document.get("profile_id") != self.profile_id:
            raise PipelineError("checkpoint belongs to another profile", kind="profile_mismatch")
        self._stage1_done_ips = set(document.get("stage1_done_ips") or [])
        self._prefix16 = {str(k): int(v) for k, v in (document.get("prefix16") or {}).items()}
        self._prefix24 = {str(k): int(v) for k, v in (document.get("prefix24") or {}).items()}
        self._pending = {
            str(item.get("ip")): dict(item) for item in document.get("pending") or [] if item.get("ip")
        }
        self._confirmed = {}
        for row in document.get("confirmed") or []:
            try:
                result = LocalPickerResult.from_dict(
                    row,
                    profile_id=self.profile_id,
                    protocol=self.protocol,
                    source="pipeline",
                )
            except ResultError:
                continue
            self._confirmed[f"{result.ip}|{result.transport}"] = result
        self._results = list(self._confirmed.values())
        self._diagnostics = []
        for row in document.get("diagnostics") or []:
            try:
                self._diagnostics.append(
                    LocalPickerResult.from_dict(
                        row, profile_id=self.profile_id, protocol=self.protocol, source="pipeline"
                    )
                )
            except ResultError:
                continue
        counters = document.get("counters") or {}
        for key in (
            "stage1_done", "stage1_pass", "admitted", "skipped_prefix", "stage2_done",
            "stage2_pass", "stage2_fail",
        ):
            if key in counters:
                self._counters[key] = counters[key]
        return document

    # ------------------------------------------------------------------- run
    async def run(
        self,
        candidates: Iterable[str] | None = None,
        *,
        resume: bool = False,
    ) -> PipelineReport:
        if self.e2e_verifier is None:
            raise PipelineError(
                "an E2E verifier is required; scanning never runs without explicit verification",
                kind="verifier_missing",
            )
        self._reset_async_primitives()
        self._cancel_requested = False
        if resume and self.checkpoint_path is not None and Path(self.checkpoint_path).is_file():
            self.load_checkpoint()
        ips = list(candidates or [])
        if self.config.candidate_limit:
            ips = ips[: self.config.candidate_limit]
        ips = list(dict.fromkeys(ip for ip in ips if ip not in self._stage1_done_ips))
        self._counters["stage1_total"] = len(self._stage1_done_ips) + len(ips)
        self._state = "running"
        self._started_at = _now()
        self._counters["started_perf"] = self.clock()
        self._event("scan_start", candidates=len(ips))

        ip_queue: asyncio.Queue[str | None] = asyncio.Queue(
            maxsize=max(1, self.config.stage1_workers * 4)
        )
        self._queue = asyncio.Queue(maxsize=self.config.queue_capacity)
        stage1_sem = asyncio.Semaphore(self.config.stage1_workers)
        xray_sem = asyncio.Semaphore(self.config.max_xray)

        async def producer() -> None:
            # Candidates admitted before an interruption are verified first; a
            # re-verification is safe because admission is idempotent.
            for item in list(self._pending.values()):
                if self._stop.is_set():
                    break
                await self._queue.put(item)  # type: ignore[union-attr]
            for ip in ips:
                if self._stop.is_set():
                    break
                await ip_queue.put(ip)
            for _ in range(self.config.stage1_workers):
                await ip_queue.put(None)

        async def stage1_worker() -> None:
            while True:
                ip = await ip_queue.get()
                try:
                    await self._gate.wait()
                    if ip is None or self._stop.is_set():
                        return
                    async with stage1_sem:
                        await self._stage1_one(ip)
                finally:
                    ip_queue.task_done()

        async def e2e_worker() -> None:
            while True:
                item = await self._queue.get()
                try:
                    await self._gate.wait()
                    if item is None:
                        return
                    if self._stop.is_set():
                        continue
                    await self._stage2_one(item, xray_sem)
                finally:
                    self._queue.task_done()

        tasks: list[asyncio.Task] = []

        async def body() -> None:
            producer_task = asyncio.create_task(producer())
            stage1_tasks = [asyncio.create_task(stage1_worker()) for _ in range(self.config.stage1_workers)]
            e2e_tasks = [asyncio.create_task(e2e_worker()) for _ in range(self.config.e2e_ip_workers)]
            tasks.extend([producer_task, *stage1_tasks, *e2e_tasks])
            await producer_task
            await asyncio.gather(*stage1_tasks)
            for _ in range(self.config.e2e_ip_workers):
                await self._queue.put(None)  # type: ignore[union-attr]
            await asyncio.gather(*e2e_tasks)

        body_task = asyncio.create_task(body())
        stop_task = asyncio.create_task(self._stop.wait())
        try:
            done, _ = await asyncio.wait(
                {body_task, stop_task}, return_when=asyncio.FIRST_COMPLETED
            )
            if body_task in done:
                await body_task
            else:
                # Target reached or cancellation: stop promptly, keep partial results.
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                body_task.cancel()
                await asyncio.gather(body_task, return_exceptions=True)
        finally:
            stop_task.cancel()
            await asyncio.gather(stop_task, return_exceptions=True)
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        if self._state != "paused":
            self._state = "cancelled" if self._cancel_requested else "completed"
        self._finished_at = _now()
        elapsed = self.clock() - (self._counters.get("started_perf") or self.clock())
        self._counters["elapsed_seconds"] = round(elapsed, 3)
        self._event("scan_end", state=self._state)
        self.save_checkpoint()
        return self._report(elapsed)

    def _report(self, elapsed: float) -> PipelineReport:
        return PipelineReport(
            scan_id=self.scan_id,
            state=self._state,
            profile_id=self.profile_id,
            protocol=self.protocol,
            started_at=self._started_at,
            finished_at=self._finished_at,
            elapsed_seconds=elapsed,
            counters={
                key: value
                for key, value in self._counters.items()
                if key not in {"started_perf"}
            },
            results=sorted(self._results, key=lambda item: (item.transport, item.ip)),
            diagnostics=sorted(self._diagnostics, key=lambda item: (item.transport, item.ip)),
            events=list(self._events),
            first_stage2_started_at=self._counters["first_stage2_started_at"],
            last_stage1_finished_at=self._counters["last_stage1_finished_at"],
            checkpoint_path=str(self.checkpoint_path or ""),
            errors=list(self._errors),
        )

    # --------------------------------------------------------------- stage 1
    async def _stage1_one(self, ip: str) -> None:
        assert self._lock is not None
        async with self._lock:
            self._counters["stage1_active"] += 1
            self._counters["stage1_peak"] = max(
                self._counters["stage1_peak"], self._counters["stage1_active"]
            )
        try:
            try:
                ports = await self.stage1_probe.probe(ip)  # type: ignore[union-attr]
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - one bad probe must not stop the scan
                ports = {}
                self._errors.append({"stage": "stage1", "ip": ip, "kind": type(exc).__name__})
        finally:
            async with self._lock:
                self._counters["stage1_active"] -= 1

        selected: list[str] = []
        for transport in TRANSPORTS:
            row = ports.get(transport) if isinstance(ports, dict) else None
            if not isinstance(row, dict) or row.get("ok") is not True:
                continue
            latency = row.get("latency_ms")
            threshold = self.config.latency_threshold_ms
            if threshold is not None and latency is not None and float(latency) > threshold:
                continue
            selected.append(transport)

        async with self._lock:
            self._counters["stage1_done"] += 1
            self._stage1_done_ips.add(ip)
            for transport in selected:
                self._counters["stage1_pass"][transport] += 1
            self._counters["last_stage1_finished_at"] = self.clock()
        self._event("stage1_done", ip=ip, transports=selected)

        if not selected or self._stop.is_set():
            self.save_checkpoint()
            return
        prefix16 = ".".join(ip.split(".")[:2])
        prefix24 = ".".join(ip.split(".")[:3])
        async with self._lock:
            if self.config.max_per_prefix16 and self._prefix16.get(prefix16, 0) >= self.config.max_per_prefix16:
                self._counters["skipped_prefix"] += 1
                self.save_checkpoint()
                return
            if self.config.max_per_prefix24 and self._prefix24.get(prefix24, 0) >= self.config.max_per_prefix24:
                self._counters["skipped_prefix"] += 1
                self.save_checkpoint()
                return
            self._prefix16[prefix16] = self._prefix16.get(prefix16, 0) + 1
            if self.config.max_per_prefix24:
                self._prefix24[prefix24] = self._prefix24.get(prefix24, 0) + 1
            self._counters["admitted"] += 1
            item = {
                "ip": ip,
                "transports": selected,
                "stage1": {transport: ports[transport] for transport in TRANSPORTS if transport in ports},
            }
            self._pending[ip] = item
            self._event("stage1_admit", ip=ip, transports=selected)
        assert self._queue is not None
        await self._queue.put(item)  # bounded: backpressure when E2E is slower
        self.save_checkpoint()

    # --------------------------------------------------------------- stage 2
    async def _stage2_one(self, item: dict[str, Any], xray_sem: asyncio.Semaphore) -> None:
        assert self._lock is not None
        ip = str(item["ip"])
        transports = [str(name) for name in item.get("transports") or []]
        stage1 = item.get("stage1") or {}

        async def verify_one(transport: str) -> LocalPickerResult | None:
            assert self._lock is not None
            async with xray_sem:
                async with self._lock:
                    self._counters["xray_active"] += 1
                    self._counters["xray_peak"] = max(
                        self._counters["xray_peak"], self._counters["xray_active"]
                    )
                    self._counters["stage2_active"] += 1
                    self._counters["stage2_peak"] = max(
                        self._counters["stage2_peak"], self._counters["stage2_active"]
                    )
                    if self._counters["first_stage2_started_at"] is None:
                        self._counters["first_stage2_started_at"] = self.clock()
                try:
                    port = self.config.port_for(transport)
                    self._event("e2e_start", ip=ip, transport=transport)
                    row = await self.e2e_verifier.verify(ip, transport, port=port)  # type: ignore[union-attr]
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - typed failure row
                    row = {
                        "ip": ip,
                        "port": self.config.port_for(transport),
                        "transport": transport,
                        "e2e_ok": False,
                        "error": type(exc).__name__,
                        "mode": "strict",
                    }
                    self._errors.append(
                        {"stage": "stage2", "ip": ip, "transport": transport, "kind": type(exc).__name__}
                    )
                finally:
                    async with self._lock:
                        self._counters["xray_active"] -= 1
                        self._counters["stage2_active"] -= 1

            document = dict(row or {})
            document.setdefault("ip", ip)
            document.setdefault("port", self.config.port_for(transport))
            document.setdefault("transport", transport)
            document.setdefault("protocol", self.protocol)
            document["stage1"] = stage1.get(transport) or {}
            document["scanned_at"] = _now()
            document["source"] = "pipeline"
            document["scanner_version"] = SCANNER_VERSION
            document.setdefault("check_params", {})["fingerprint"] = str(
                document.get("fingerprint") or ""
            )
            try:
                result = LocalPickerResult.from_dict(
                    document,
                    profile_id=self.profile_id,
                    protocol=self.protocol,
                    source="pipeline",
                    scanner_version=SCANNER_VERSION,
                    expected_exit_ip=self.config.expected_exit_ip,
                )
            except ResultError as exc:
                self._errors.append(
                    {"stage": "stage2", "ip": ip, "transport": transport, "kind": exc.kind}
                )
                return None
            key = f"{result.ip}|{result.transport}"
            async with self._lock:
                self._counters["stage2_done"] += 1
                if result.e2e_ok:
                    self._counters["stage2_pass"][transport] += 1
                    if key not in self._confirmed:
                        self._confirmed[key] = result
                        self._results.append(result)
                        if self.on_result is not None:
                            self.on_result(result)
                else:
                    self._counters["stage2_fail"][transport] += 1
                    if not any(
                        item.ip == result.ip and item.transport == result.transport
                        for item in self._diagnostics
                    ):
                        self._diagnostics.append(result)
                confirmed = len(self._confirmed)
            self._event(
                "e2e_done",
                ip=ip,
                transport=transport,
                ok=result.e2e_ok,
                confirmed=confirmed,
            )
            if self.config.target_configs and confirmed >= self.config.target_configs:
                self._stop.set()
            self.save_checkpoint()
            return result

        await asyncio.gather(*(verify_one(transport) for transport in transports))
        async with self._lock:
            self._pending.pop(ip, None)
        self.save_checkpoint()


def run_pipeline(coro: Awaitable[Any]) -> Any:
    """Run a pipeline coroutine from synchronous code (tests, CLI)."""
    return asyncio.run(coro)


__all__ = [
    "DEFAULT_TEST_URL",
    "E2eVerifier",
    "PipelineConfig",
    "PipelineError",
    "PipelineProgress",
    "PipelineReport",
    "PipelineScanner",
    "SCANNER_VERSION",
    "Stage1Probe",
    "TlsStage1Probe",
    "TRANSPORTS",
    "XrayE2eVerifier",
    "build_ip_pool",
    "build_xray_config",
    "run_pipeline",
    "tls_probe",
]
