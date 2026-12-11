"""Honest platform status for running the picker locally.

This is an interface and an audit, not a hidden scanner launch.  A status is
``available`` only when the platform is supported *and* every external
prerequisite was explicitly configured; otherwise it says ``not_configured``
or ``unsupported`` and why.
"""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

RUNNER_STATUSES = ("available", "unsupported", "not_configured")


class RunnerUnavailable(RuntimeError):
    def __init__(self, message: str, *, status: str = "unsupported") -> None:
        self.status = status
        super().__init__(message)


@dataclass(frozen=True)
class RunnerStatus:
    platform: str
    status: str
    reason: str
    executable: str = ""
    xray: str = ""
    capabilities: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status not in RUNNER_STATUSES:
            raise ValueError(f"unknown runner status {self.status!r}")

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["capabilities"] = list(self.capabilities)
        return data


@dataclass
class RunnerRequest:
    """What the future runner would scan; it is only a description today."""

    profile_id: str
    transports: tuple[str, ...] = ()
    max_ips: int = 0
    options: dict[str, Any] = field(default_factory=dict)


class LocalPickerRunner(Protocol):
    name: str

    def status(self) -> RunnerStatus: ...

    def run(self, request: RunnerRequest) -> Any: ...


class BaseRunner:
    name = "base"

    def __init__(self, *, xray_path: str = "", python_path: str = "") -> None:
        self.xray_path = xray_path
        self.python_path = python_path

    def _find(self, value: str) -> str:
        if not value:
            return ""
        path = Path(value)
        if path.is_file():
            return str(path)
        found = shutil.which(value)
        return found or ""

    def status(self) -> RunnerStatus:
        raise NotImplementedError

    def run(self, request: RunnerRequest) -> Any:
        status = self.status()
        raise RunnerUnavailable(status.reason or "runner is not available", status=status.status)


class WindowsPickerRunner(BaseRunner):
    name = "windows"

    def status(self) -> RunnerStatus:
        if sys.platform != "win32":
            return RunnerStatus(
                platform="windows",
                status="unsupported",
                reason="this host is not Windows",
            )
        xray = self._find(self.xray_path)
        if not xray:
            return RunnerStatus(
                platform="windows",
                status="not_configured",
                reason="xray.exe is not configured; select a verified binary",
            )
        return RunnerStatus(
            platform="windows",
            status="not_configured",
            reason="xray was found, but scan execution is not wired in this stage",
            executable=self._find(self.python_path) or sys.executable,
            xray=xray,
            capabilities=("local-import",),
        )


class AndroidPickerRunner(BaseRunner):
    name = "android"

    @staticmethod
    def is_android() -> bool:
        return bool(os.environ.get("ANDROID_ARGUMENT") or os.environ.get("ANDROID_ROOT"))

    def status(self) -> RunnerStatus:
        if not self.is_android():
            return RunnerStatus(
                platform="android",
                status="unsupported",
                reason="not an Android runtime",
            )
        return RunnerStatus(
            platform="android",
            status="not_configured",
            reason=(
                "Android needs a packaged arm64 xray asset, foreground-service "
                "scanning and Keystore-backed secrets; no on-device run was verified"
            ),
            xray=self._find(self.xray_path),
        )


class UnsupportedRunner(BaseRunner):
    name = "unsupported"

    def __init__(self, platform: str, reason: str) -> None:
        super().__init__()
        self.platform = platform
        self.reason = reason

    def status(self) -> RunnerStatus:
        return RunnerStatus(platform=self.platform, status="unsupported", reason=self.reason)


def runner_for_platform(
    platform: str | None = None,
    *,
    xray_path: str = "",
    python_path: str = "",
) -> LocalPickerRunner:
    name = (platform or sys.platform).lower()
    if name.startswith("win"):
        return WindowsPickerRunner(xray_path=xray_path, python_path=python_path)
    if name.startswith("android"):
        return AndroidPickerRunner(xray_path=xray_path, python_path=python_path)
    return UnsupportedRunner(name, f"local scan execution is not supported on {name}")


def platform_audit() -> dict[str, Any]:
    """Facts gathered from the code and documented Android constraints."""
    android = AndroidPickerRunner.is_android()
    return {
        "windows": {
            "python_runtime": sys.platform == "win32",
            "xray_required": True,
            "child_processes": "supported through the existing Python scanner",
            "status": runner_for_platform("win32").status().status,
        },
        "android": {
            "python_runtime": android,
            "xray_required": True,
            "xray_bundled": False,
            "foreground_service": False,
            "network_changes_invalidate_run": True,
            "status": runner_for_platform("android").status().status if android else "unsupported",
            "note": "no Android device/APK verification was performed",
        },
        "linux": {
            "python_runtime": sys.platform.startswith("linux"),
            "status": "unsupported" if sys.platform != "linux" else "not_configured",
            "note": "used for import/storage tests only",
        },
    }


__all__ = [
    "AndroidPickerRunner",
    "BaseRunner",
    "LocalPickerRunner",
    "RUNNER_STATUSES",
    "RunnerRequest",
    "RunnerStatus",
    "RunnerUnavailable",
    "UnsupportedRunner",
    "WindowsPickerRunner",
    "platform_audit",
    "runner_for_platform",
]
