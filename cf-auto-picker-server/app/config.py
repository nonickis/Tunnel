"""Configuration for CF Auto-Picker Server.

Every deployment-specific value comes from the environment (loaded by systemd
from ``/etc/cf-auto-picker/cf-auto-picker.env``).  Nothing about the owner's
VPS — domain, IP, ports, tokens, UUIDs — is compiled into the source.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(RuntimeError):
    """A required value is missing or unsafe."""


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    return default if value is None else value.strip()


def _int_env(name: str, default: int) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer") from None


def _bool_env(name: str, default: bool = False) -> bool:
    raw = _env(name)
    if not raw:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


LOOPBACK = {"127.0.0.1", "::1", "localhost"}


@dataclass
class Settings:
    # --- process / storage -------------------------------------------------
    data_dir: Path = Path("/var/lib/cf-auto-picker")
    db_path: Path = Path("/var/lib/cf-auto-picker/data.sqlite3")
    backup_dir: Path | None = None
    log_level: str = "info"

    # --- network -----------------------------------------------------------
    bind_host: str = "127.0.0.1"
    bind_port: int = 8000
    allow_public_bind: bool = False
    public_base_url: str = ""

    # --- secrets -----------------------------------------------------------
    token_pepper: str = ""
    admin_token: str = ""

    # --- transport parameters (must match the Xray inbounds) ---------------
    sni: str = ""
    xhttp_port: int = 443
    xhttp_path: str = "/stream-data/media"
    xhttp_mode: str = "auto"
    xpadding_bytes: str = "100-1000"
    ws_port: int = 2053
    ws_path: str = "/stream/media"
    ws_host: str = ""

    # --- pool policy -------------------------------------------------------
    pool_size: int = 5
    max_payload_nodes: int = 2000
    #: production rebuilds both pools from the last 24 hours of history on every
    #: scan; the value is configurable but its default must stay 24 to keep the
    #: pools of an existing deployment identical.
    node_ttl_hours: int = 24
    max_devices_notes: int = 1024
    subscription_requires_both: bool = True
    transports: tuple[str, ...] = ("xhttp", "ws")

    # --- registration ------------------------------------------------------
    invite_default_ttl_hours: int = 168
    allow_registration: bool = True

    environment: str = "production"
    warnings: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------ load
    @classmethod
    def from_env(cls) -> "Settings":
        settings = cls()
        settings.data_dir = Path(_env("CFP_DATA_DIR", str(settings.data_dir)))
        settings.db_path = Path(
            _env("CFP_DB_PATH", str(settings.data_dir / "data.sqlite3"))
        )
        backup_raw = _env("CFP_BACKUP_DIR")
        settings.backup_dir = Path(backup_raw) if backup_raw else settings.data_dir / "backups"
        settings.log_level = _env("CFP_LOG_LEVEL", settings.log_level).lower()

        settings.bind_host = _env("CFP_BIND_HOST", settings.bind_host)
        settings.bind_port = _int_env("CFP_BIND_PORT", settings.bind_port)
        settings.allow_public_bind = _bool_env("CFP_ALLOW_PUBLIC_BIND", False)
        settings.public_base_url = _env("CFP_PUBLIC_BASE_URL", "").rstrip("/")

        settings.token_pepper = _env("CFP_TOKEN_PEPPER")
        settings.admin_token = _env("CFP_ADMIN_TOKEN")

        settings.sni = _env("CFP_SNI")
        settings.xhttp_port = _int_env("CFP_XHTTP_PORT", settings.xhttp_port)
        settings.xhttp_path = _env("CFP_XHTTP_PATH", settings.xhttp_path)
        settings.xhttp_mode = _env("CFP_XHTTP_MODE", settings.xhttp_mode)
        settings.xpadding_bytes = _env("CFP_XPADDING_BYTES", settings.xpadding_bytes)
        settings.ws_port = _int_env("CFP_WS_PORT", settings.ws_port)
        settings.ws_path = _env("CFP_WS_PATH", settings.ws_path)
        settings.ws_host = _env("CFP_WS_HOST")

        settings.pool_size = _int_env("CFP_POOL_SIZE", settings.pool_size)
        settings.max_payload_nodes = _int_env("CFP_MAX_PAYLOAD_NODES", settings.max_payload_nodes)
        settings.node_ttl_hours = _int_env("CFP_NODE_TTL_HOURS", settings.node_ttl_hours)
        settings.subscription_requires_both = _bool_env("CFP_SUB_REQUIRES_BOTH", True)
        settings.invite_default_ttl_hours = _int_env(
            "CFP_INVITE_TTL_HOURS", settings.invite_default_ttl_hours
        )
        settings.allow_registration = _bool_env("CFP_ALLOW_REGISTRATION", True)
        settings.environment = _env("CFP_ENV", settings.environment)
        settings.validate()
        return settings

    # -------------------------------------------------------------- validate
    def validate(self) -> None:
        if not self.token_pepper:
            raise ConfigError("CFP_TOKEN_PEPPER is not set")
        if len(self.token_pepper) < 16:
            raise ConfigError("CFP_TOKEN_PEPPER must be at least 16 characters")
        if not 1 <= self.pool_size <= 50:
            raise ConfigError("CFP_POOL_SIZE out of range (1..50)")
        if not 1 <= self.max_payload_nodes <= 5000:
            raise ConfigError("CFP_MAX_PAYLOAD_NODES out of range (1..5000)")
        if not 1 <= self.node_ttl_hours <= 720:
            raise ConfigError("CFP_NODE_TTL_HOURS out of range (1..720)")
        if not 1 <= self.bind_port <= 65535:
            raise ConfigError("CFP_BIND_PORT out of range")
        if self.bind_host not in LOOPBACK and not self.allow_public_bind:
            raise ConfigError(
                "CFP_BIND_HOST is not a loopback address: publish the API through a "
                "reverse proxy or Cloudflare Tunnel, or set CFP_ALLOW_PUBLIC_BIND=1"
            )
        if not self.sni:
            raise ConfigError("CFP_SNI is not set (TLS server name of the Xray inbound)")
        for port in (self.xhttp_port, self.ws_port):
            if not 1 <= port <= 65535:
                raise ConfigError("transport port out of range")
        if not self.xhttp_path.startswith("/") or not self.ws_path.startswith("/"):
            raise ConfigError("transport paths must start with '/'")

    @property
    def admin_enabled(self) -> bool:
        return bool(self.admin_token)

    @property
    def base_url(self) -> str:
        """Public base URL used in subscription links (never derived from Host)."""
        return self.public_base_url
