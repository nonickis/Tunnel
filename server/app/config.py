"""Server configuration from environment variables (never from the repository)."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path


def _bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    db_path: Path = Path("runtime/picker.db")
    public_base_url: str = "https://picker.example.com"
    admin_token: str = ""
    token_pepper: str = ""
    session_secret: str = ""
    admin_session_ttl: int = 8 * 3600

    # Transport parameters shared with the scanner profiles
    sni: str = "vpn.example.com"
    xhttp_port: int = 443
    xhttp_path: str = "/stream-data/media"
    xhttp_mode: str = "auto"
    xpadding_bytes: str = "100-1000"
    ws_port: int = 2053
    ws_path: str = "/stream/media"
    ws_host: str = ""

    # Node pool policy
    node_ttl_hours: int = 72
    max_nodes_per_user: int = 200
    max_payload_nodes: int = 200
    allowed_ports: tuple[int, ...] = (443, 2053)
    transports: tuple[str, ...] = ("xhttp", "ws")

    # Rate limits (per window, per client key)
    register_limit: int = 5
    register_window: int = 3600
    scan_limit: int = 30
    scan_window: int = 3600
    sub_limit: int = 60
    sub_window: int = 60
    admin_login_limit: int = 10
    admin_login_window: int = 300

    # X-UI integration (read/write only when explicitly enabled)
    xui_enabled: bool = False
    xui_base_url: str = "http://127.0.0.1:30626"
    xui_token_file: Path = Path("/home/cfagent/.config/cf-auto-picker/xui_api_token")
    xui_inbound_ids: tuple[int, ...] = (443, 2053)
    xui_timeout: float = 10.0
    xui_retries: int = 2

    api_version: int = 1
    min_supported_version: int = 1
    environment: str = "development"
    warnings: list[str] = field(default_factory=list)

    @classmethod
    def from_env(cls) -> "Settings":
        settings = cls()
        settings.db_path = Path(os.environ.get("CFP_DB_PATH", settings.db_path))
        settings.public_base_url = os.environ.get("CFP_PUBLIC_BASE_URL", settings.public_base_url)
        settings.admin_token = os.environ.get("CFP_ADMIN_TOKEN", "").strip()
        settings.token_pepper = os.environ.get("CFP_TOKEN_PEPPER", "").strip()
        settings.session_secret = os.environ.get("CFP_SESSION_SECRET", "").strip()
        settings.sni = os.environ.get("CFP_SNI", settings.sni)
        settings.xhttp_path = os.environ.get("CFP_XHTTP_PATH", settings.xhttp_path)
        settings.ws_path = os.environ.get("CFP_WS_PATH", settings.ws_path)
        settings.ws_host = os.environ.get("CFP_WS_HOST", settings.ws_host)
        settings.node_ttl_hours = int(os.environ.get("CFP_NODE_TTL_HOURS", settings.node_ttl_hours))
        settings.max_nodes_per_user = int(
            os.environ.get("CFP_MAX_NODES_PER_USER", settings.max_nodes_per_user)
        )
        settings.xui_enabled = _bool("CFP_XUI_ENABLED", settings.xui_enabled)
        settings.xui_base_url = os.environ.get("CFP_XUI_BASE_URL", settings.xui_base_url)
        settings.xui_token_file = Path(
            os.environ.get("CFP_XUI_TOKEN_FILE", str(settings.xui_token_file))
        )
        settings.environment = os.environ.get("CFP_ENV", settings.environment)

        # A missing secret is a configuration error, not something to invent:
        # without it tokens cannot be verified after a restart.  For local
        # development only, generate an ephemeral one and warn loudly.
        if not settings.token_pepper:
            settings.token_pepper = secrets.token_hex(32)
            settings.warnings.append(
                "CFP_TOKEN_PEPPER is not set: tokens will not verify after restart"
            )
        if not settings.session_secret:
            settings.session_secret = secrets.token_hex(32)
            settings.warnings.append(
                "CFP_SESSION_SECRET is not set: admin sessions expire on restart"
            )
        if not settings.admin_token:
            settings.warnings.append("CFP_ADMIN_TOKEN is not set: admin API disabled")
        return settings

    @property
    def admin_enabled(self) -> bool:
        return bool(self.admin_token)

    def validate(self) -> None:
        if self.api_version < 1:
            raise ValueError("api_version must be >= 1")
        if not 1 <= self.max_payload_nodes <= 1000:
            raise ValueError("max_payload_nodes out of range")
