"""Fixed, read-only systemd/service inventory.

No command or unit name is accepted from the caller.  The runner boundary exists
only so tests can use deterministic output without changing this contract.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

UNITS = {
    "3x-ui": ("3x-ui.service", "x-ui.service"),
    "xray": ("xray.service",),
    "autopicker": ("cloudflare-picker.service", "cfp-picker.service"),
    "agent": ("cloudflare-picker-agent.service",),
    "cloudflare-tunnel": ("cloudflared.service", "cloudflared-tunnel.service"),
}

Runner = Callable[[list[str]], tuple[int, str, str]]


def _runner(command: list[str]) -> tuple[int, str, str]:
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
            shell=False,
        )
        return result.returncode, result.stdout, result.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", type(exc).__name__


@dataclass(frozen=True)
class ServiceInfo:
    name: str
    active: bool
    enabled: bool
    state: str
    unit: str
    version: str = ""
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "active": self.active,
            "enabled": self.enabled,
            "state": self.state,
            "unit": self.unit,
            "version": self.version,
            "path": self.path,
        }


def _systemctl(runner: Runner, action: str, unit: str) -> tuple[int, str, str]:
    return runner(["systemctl", action, unit])


def discover_services(runner: Runner | None = None) -> list[dict[str, Any]]:
    run = runner or _runner
    result: list[dict[str, Any]] = []
    for name, units in UNITS.items():
        selected = units[0]
        active = False
        enabled = False
        state = "unknown"
        version = ""
        for unit in units:
            code, out, _ = _systemctl(run, "is-active", unit)
            text = out.strip()
            if code == 0 or text in {"active", "activating", "reloading"}:
                selected = unit
                active = text == "active" or code == 0
                state = text or "active"
                code2, out2, _ = _systemctl(run, "is-enabled", unit)
                enabled = out2.strip() in {"enabled", "static"} and code2 == 0
                break
        if state == "unknown":
            # Detect an installed unit even when it is currently stopped.
            unit_path = Path("/etc/systemd/system") / selected
            if unit_path.exists():
                state = "inactive"
        if active or enabled or state != "unknown":
            path = shutil.which(name) or ""
            result.append(
                ServiceInfo(
                    name=name,
                    active=active,
                    enabled=enabled,
                    state=state,
                    unit=selected,
                    version=version,
                    path=path,
                ).to_dict()
            )
    return result


__all__ = ["ServiceInfo", "UNITS", "discover_services"]
