"""Traffic statistics taken from real sources.

There is exactly one honest way to report engine traffic before Xray's gRPC
stats API is wired in: read the counters the operating system keeps for the
engine process.  Values are therefore labelled with their source and are
``None`` when nothing can be measured -- a zero would be a lie, and a fake
number is worse than no number.

* Windows: ``GetProcessIoCounters`` (Read/Write transfer counts of the child).
* Linux/Android: ``/proc/<pid>/io`` (``rchar``/``wchar``, which include socket
  traffic for a proxy process).
* Anything else: unknown, ``source="unavailable"``.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

BYTE_SOURCES = ("process-io-counters", "proc-io", "unavailable")


@dataclass(frozen=True)
class ByteCounters:
    rx_bytes: int
    tx_bytes: int
    source: str

    def to_dict(self) -> dict[str, Any]:
        return {"rx_bytes": self.rx_bytes, "tx_bytes": self.tx_bytes, "source": self.source}


class _IoCountersStruct(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


def _windows_io_counters(pid: int) -> ByteCounters | None:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    process_query_limited_information = 0x1000
    handle = kernel32.OpenProcess(process_query_limited_information, False, int(pid))
    if not handle:
        return None
    try:
        counters = _IoCountersStruct()
        if not kernel32.GetProcessIoCounters(wintypes.HANDLE(handle), ctypes.byref(counters)):
            return None
        # ReadTransferCount is bytes read by the process: for a proxy engine
        # that is the traffic it received (from the network and the inbound).
        return ByteCounters(
            rx_bytes=int(counters.ReadTransferCount),
            tx_bytes=int(counters.WriteTransferCount),
            source="process-io-counters",
        )
    finally:
        kernel32.CloseHandle(wintypes.HANDLE(handle))


def _proc_io_counters(pid: int) -> ByteCounters | None:
    path = Path(f"/proc/{int(pid)}/io")
    try:
        data = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    values: dict[str, int] = {}
    for line in data.splitlines():
        key, _, raw = line.partition(":")
        try:
            values[key.strip()] = int(raw.strip())
        except ValueError:
            continue
    if "rchar" not in values or "wchar" not in values:
        return None
    return ByteCounters(
        rx_bytes=values["rchar"], tx_bytes=values["wchar"], source="proc-io"
    )


def read_byte_counters(pid: int | None) -> ByteCounters | None:
    """Best-effort real counters for one process, ``None`` when unmeasurable."""
    if not pid or pid <= 0:
        return None
    try:
        if sys.platform.startswith("win"):
            return _windows_io_counters(pid)
        return _proc_io_counters(pid)
    except (OSError, AttributeError, ValueError):
        return None


@dataclass
class StatsSnapshot:
    connected_at: float | None = None
    uptime_seconds: float = 0.0
    profile_id: str = ""
    profile_name: str = ""
    server: str = ""
    transport: str = ""
    protocol: str = ""
    security: str = ""
    latency_ms: float | None = None
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    byte_source: str = "unavailable"
    engine_running: bool = False
    engine_pid: int | None = None
    engine_version: str = ""
    tunnel_state: str = ""
    last_error: str = ""
    reconnect_count: int = 0
    sampled_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "connected_at": self.connected_at,
            "uptime_seconds": round(self.uptime_seconds, 1),
            "profile_id": self.profile_id,
            "profile_name": self.profile_name,
            "server": self.server,
            "transport": self.transport,
            "protocol": self.protocol,
            "security": self.security,
            "latency_ms": self.latency_ms,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "byte_source": self.byte_source,
            "engine_running": self.engine_running,
            "engine_pid": self.engine_pid,
            "engine_version": self.engine_version,
            "tunnel_state": self.tunnel_state,
            "last_error": self.last_error,
            "reconnect_count": self.reconnect_count,
            "sampled_at": self.sampled_at,
        }


class TrafficStats:
    """Collect a snapshot from live callbacks instead of storing fake numbers."""

    def __init__(
        self,
        *,
        byte_reader: Callable[[int | None], ByteCounters | None] = read_byte_counters,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._reader = byte_reader
        self._clock = clock
        self._lock = threading.RLock()
        self._connected_at: float | None = None
        self._baseline: ByteCounters | None = None
        self._latency_ms: float | None = None
        self._reconnects = 0
        self._last_error = ""
        self.reset()

    # --------------------------------------------------------------- mutation
    def reset(self) -> None:
        with self._lock:
            self._connected_at = None
            self._baseline = None
            self._latency_ms = None
            self._reconnects = 0
            self._last_error = ""

    def mark_connected(self, *, baseline_pid: int | None = None) -> None:
        with self._lock:
            self._connected_at = self._clock()
            self._baseline = self._reader(baseline_pid) if baseline_pid else None

    def mark_disconnected(self) -> None:
        with self._lock:
            self._connected_at = None
            self._baseline = None

    def record_latency(self, latency_ms: float | None) -> None:
        with self._lock:
            self._latency_ms = None if latency_ms is None else round(float(latency_ms), 1)

    def record_reconnect(self) -> None:
        with self._lock:
            self._reconnects += 1

    def record_error(self, message: str) -> None:
        with self._lock:
            self._last_error = str(message or "")[:300]

    # ------------------------------------------------------------------- read
    def snapshot(self, descriptor: dict[str, Any] | None = None) -> StatsSnapshot:
        info = dict(descriptor or {})
        pid = info.get("engine_pid")
        with self._lock:
            connected_at = self._connected_at
            baseline = self._baseline
            latency = self._latency_ms
            reconnects = self._reconnects
            last_error = self._last_error
            now = self._clock()
        current = self._reader(pid) if info.get("engine_running") else None
        rx = tx = None
        source = "unavailable"
        if current is not None:
            source = current.source
            base_rx = baseline.rx_bytes if baseline and baseline.source == current.source else 0
            base_tx = baseline.tx_bytes if baseline and baseline.source == current.source else 0
            rx = max(0, current.rx_bytes - base_rx)
            tx = max(0, current.tx_bytes - base_tx)
        return StatsSnapshot(
            connected_at=connected_at,
            uptime_seconds=max(0.0, now - connected_at) if connected_at else 0.0,
            profile_id=str(info.get("profile_id") or ""),
            profile_name=str(info.get("profile_name") or ""),
            server=str(info.get("server") or ""),
            transport=str(info.get("transport") or ""),
            protocol=str(info.get("protocol") or ""),
            security=str(info.get("security") or ""),
            latency_ms=latency,
            rx_bytes=rx,
            tx_bytes=tx,
            byte_source=source,
            engine_running=bool(info.get("engine_running")),
            engine_pid=int(pid) if pid else None,
            engine_version=str(info.get("engine_version") or ""),
            tunnel_state=str(info.get("tunnel_state") or ""),
            last_error=self._last_error or str(info.get("last_error") or ""),
            reconnect_count=reconnects,
        )


__all__ = [
    "BYTE_SOURCES",
    "ByteCounters",
    "StatsSnapshot",
    "TrafficStats",
    "read_byte_counters",
]
