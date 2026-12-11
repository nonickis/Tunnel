"""Agent configuration and safe atomic persistence."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .security import hash_token

DEFAULT_CONFIG = Path("/etc/cloudflare-picker-agent/config.json")
DEFAULT_DATA = Path("/var/lib/cloudflare-picker-agent")


class AgentConfigError(RuntimeError):
    pass


def _safe_path(value: Any, default: Path) -> Path:
    try:
        return Path(str(value)) if value else default
    except (TypeError, ValueError):
        return default


@dataclass
class AgentConfig:
    server_id: str = ""
    agent_version: str = __version__
    host: str = "127.0.0.1"
    port: int = 8765
    data_dir: Path = DEFAULT_DATA
    backup_dir: Path | None = None
    config_path: Path = DEFAULT_CONFIG
    token: dict[str, Any] | None = None
    rate_limit: int = 120
    rate_window: float = 60.0
    max_body_bytes: int = 64 * 1024
    request_timeout: float = 8.0
    xui_base_url: str = "http://127.0.0.1:30626"
    xui_token_file: Path | None = None
    xui_timeout: float = 6.0
    autopicker_base_url: str = "http://127.0.0.1:8000"
    autopicker_token_file: Path | None = None
    autopicker_timeout: float = 6.0
    allow_public: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.data_dir = _safe_path(self.data_dir, DEFAULT_DATA)
        self.backup_dir = _safe_path(self.backup_dir, self.data_dir / "backups")
        self.config_path = _safe_path(self.config_path, DEFAULT_CONFIG)
        self.xui_token_file = (
            Path(self.xui_token_file) if self.xui_token_file else None
        )
        self.autopicker_token_file = (
            Path(self.autopicker_token_file) if self.autopicker_token_file else None
        )

    @property
    def backup_root(self) -> Path:
        return self.backup_dir or (self.data_dir / "backups")

    def validate(self) -> None:
        if self.host not in {"127.0.0.1", "::1", "localhost"} and not self.allow_public:
            raise AgentConfigError(
                "agent must listen on loopback unless allow_public is explicitly true"
            )
        if not 1 <= int(self.port) <= 65535:
            raise AgentConfigError("port must be between 1 and 65535")
        if not 1024 <= int(self.max_body_bytes) <= 1024 * 1024:
            raise AgentConfigError("max_body_bytes is out of range")
        if self.token is not None and not isinstance(self.token, dict):
            raise AgentConfigError("token hash must be an object")
        if self.xui_base_url and not self.xui_base_url.startswith(
            ("http://127.0.0.1", "http://[::1]", "http://localhost", "https://")
        ):
            raise AgentConfigError("xui_base_url must be loopback or HTTPS")
        if self.autopicker_base_url and not self.autopicker_base_url.startswith(
            ("http://127.0.0.1", "http://[::1]", "http://localhost", "https://")
        ):
            raise AgentConfigError("autopicker_base_url must be loopback or HTTPS")

    def set_token(self, token: str) -> None:
        self.token = hash_token(token)
        self.save()

    def clear_token(self) -> None:
        self.token = None
        self.save()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "server_id": self.server_id,
            "agent_version": self.agent_version,
            "host": self.host,
            "port": int(self.port),
            "data_dir": str(self.data_dir),
            "backup_dir": str(self.backup_root),
            "token": self.token,
            "rate_limit": int(self.rate_limit),
            "rate_window": float(self.rate_window),
            "max_body_bytes": int(self.max_body_bytes),
            "request_timeout": float(self.request_timeout),
            "xui_base_url": self.xui_base_url,
            "xui_token_file": str(self.xui_token_file) if self.xui_token_file else "",
            "xui_timeout": float(self.xui_timeout),
            "autopicker_base_url": self.autopicker_base_url,
            "autopicker_token_file": (
                str(self.autopicker_token_file) if self.autopicker_token_file else ""
            ),
            "autopicker_timeout": float(self.autopicker_timeout),
            "allow_public": bool(self.allow_public),
            "extra": dict(self.extra),
        }

    def save(self, path: Path | None = None) -> None:
        target = Path(path or self.config_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(f".{target.name}.tmp")
        temporary.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        try:
            temporary.chmod(0o600)
        except OSError:
            pass
        os.replace(temporary, target)

    @classmethod
    def from_file(cls, path: Path | str) -> "AgentConfig":
        config_path = Path(path)
        try:
            data = json.loads(config_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise AgentConfigError(f"agent config not found: {config_path}") from None
        except (OSError, ValueError) as exc:
            raise AgentConfigError(f"cannot read agent config: {type(exc).__name__}") from None
        if not isinstance(data, dict):
            raise AgentConfigError("agent config must be an object")
        if data.get("token") is not None and not isinstance(data.get("token"), dict):
            raise AgentConfigError("token hash must be an object")
        try:
            config = cls(
            server_id=str(data.get("server_id") or ""),
            agent_version=str(data.get("agent_version") or __version__),
            host=str(data.get("host") or "127.0.0.1"),
            port=int(data.get("port") or 8765),
            data_dir=Path(str(data.get("data_dir") or DEFAULT_DATA)),
            backup_dir=Path(str(data["backup_dir"])) if data.get("backup_dir") else None,
            config_path=config_path,
            token=data.get("token") if isinstance(data.get("token"), dict) else None,
            rate_limit=int(data.get("rate_limit") or 120),
            rate_window=float(data.get("rate_window") or 60),
            max_body_bytes=int(data.get("max_body_bytes") or 64 * 1024),
            request_timeout=float(data.get("request_timeout") or 8),
            xui_base_url=str(data.get("xui_base_url") or "http://127.0.0.1:30626"),
            xui_token_file=Path(str(data["xui_token_file"]))
            if data.get("xui_token_file")
            else None,
            xui_timeout=float(data.get("xui_timeout") or 6),
            autopicker_base_url=str(
                data.get("autopicker_base_url") or "http://127.0.0.1:8000"
            ),
            autopicker_token_file=Path(str(data["autopicker_token_file"]))
            if data.get("autopicker_token_file")
            else None,
            autopicker_timeout=float(data.get("autopicker_timeout") or 6),
            allow_public=bool(data.get("allow_public", False)),
            extra=dict(data.get("extra") or {}),
        )
        except (TypeError, ValueError, KeyError) as exc:
            # A wrong type for port/timeout/etc. is a configuration error, not
            # a runtime crash: it must exit 2 so systemd does not loop on it.
            raise AgentConfigError(
                f"invalid agent config: {type(exc).__name__}"
            ) from None
        config.validate()
        return config


def default_config_path() -> Path:
    override = os.environ.get("CFP_AGENT_CONFIG")
    return Path(override) if override else DEFAULT_CONFIG


def main_config_from_args(argv: list[str] | None = None) -> AgentConfig:
    args = list(argv or sys.argv[1:])
    path = default_config_path()
    if "--config" in args:
        index = args.index("--config")
        if index + 1 < len(args):
            path = Path(args[index + 1])
    return AgentConfig.from_file(path)


__all__ = [
    "AgentConfig",
    "AgentConfigError",
    "DEFAULT_CONFIG",
    "DEFAULT_DATA",
    "default_config_path",
    "main_config_from_args",
]
