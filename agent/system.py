"""Read-only system inventory for the agent."""

from __future__ import annotations

import os
import platform
import shutil
import socket
import time
from pathlib import Path
from typing import Any


def _uptime() -> float | None:
    try:
        text = Path("/proc/uptime").read_text(encoding="ascii").split()[0]
        return round(float(text), 2)
    except (OSError, ValueError, IndexError):
        return None


def _mem() -> dict[str, int | None]:
    try:
        lines = Path("/proc/meminfo").read_text(encoding="ascii").splitlines()
        values: dict[str, int] = {}
        for line in lines:
            key, _, rest = line.partition(":")
            if key in {"MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached"}:
                values[key] = int(rest.strip().split()[0]) * 1024
        total = values.get("MemTotal")
        free = values.get("MemAvailable", values.get("MemFree"))
        return {
            "total": total,
            "free": free,
            "used": (total - free) if total is not None and free is not None else None,
        }
    except (OSError, ValueError, IndexError):
        return {"total": None, "free": None, "used": None}


def _load() -> str:
    try:
        return Path("/proc/loadavg").read_text(encoding="ascii").strip()
    except OSError:
        return ""


def _disk() -> dict[str, int | None]:
    try:
        usage = shutil.disk_usage("/")
        return {"total": usage.total, "free": usage.free, "used": usage.used}
    except OSError:
        return {"total": None, "free": None, "used": None}


def system_info() -> dict[str, Any]:
    hostname = socket.gethostname()
    return {
        "hostname": hostname,
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "cpu_load": _load(),
        "memory": _mem(),
        "disk": _disk(),
        "uptime_seconds": _uptime(),
        "boot_time": None,
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def health_payload(version: str, started_at: float) -> dict[str, Any]:
    return {
        "status": "ok",
        "agent_version": version,
        "api_version": "v1",
        "uptime_seconds": round(max(0.0, time.monotonic() - started_at), 2),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


__all__ = ["health_payload", "system_info"]
