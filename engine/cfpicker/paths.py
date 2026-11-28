"""Filesystem locations for user data, artifacts and bundled reference data."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_DIR_NAME = "CloudflarePicker"


def app_data_dir() -> Path:
    """Per-user writable directory (never inside the repository)."""
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Local"
        return root / APP_DIR_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_DIR_NAME
    base = os.environ.get("XDG_DATA_HOME")
    return (Path(base) if base else Path.home() / ".local" / "share") / APP_DIR_NAME


def ensure_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def profile_path() -> Path:
    return app_data_dir() / "profile.json"


def secrets_path() -> Path:
    return app_data_dir() / "secrets.enc"


def artifacts_dir() -> Path:
    return ensure_dir(app_data_dir() / "artifacts")


def logs_dir() -> Path:
    return ensure_dir(app_data_dir() / "logs")


def bundled_data_dir() -> Path:
    """Reference data shipped with the engine (works in a PyInstaller bundle)."""
    bundle = getattr(sys, "_MEIPASS", None)
    if bundle:
        return Path(bundle) / "cfpicker_data"
    return Path(__file__).resolve().parent / "data"


def default_reference_source() -> Path:
    bundled = bundled_data_dir() / "drunkleen_ipv4.txt"
    if bundled.exists():
        return bundled
    return Path(__file__).resolve().parents[2] / "cf-auto-picker" / "downloads" / "drunkleen_ipv4.txt"
