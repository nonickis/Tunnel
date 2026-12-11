"""Scanner profiles: transport definitions, stage parameters, serialisation.

A profile is the only thing a user edits (through the GUI).  Secrets are kept
apart in :mod:`cfpicker.secure_store` and are never written into ``profile.json``.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field, fields
from typing import Any

from . import __version__
from .source_settings import FALLBACK_POLICIES, PARTIAL_POLICIES, SourcesSection

DEFAULT_SNI = "vpn.example.com"
DEFAULT_API_BASE = "https://picker.example.com"


@dataclass(frozen=True)
class Transport:
    """Transport parameters that must match the Xray inbound configuration."""

    name: str
    port: int
    sni: str
    alpn: tuple[str, ...]
    path: str
    host: str | None = None
    mode: str | None = None
    xpadding_bytes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "port": self.port,
            "sni": self.sni,
            "alpn": list(self.alpn),
            "path": self.path,
            "host": self.host,
            "mode": self.mode,
            "xpadding_bytes": self.xpadding_bytes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Transport":
        return cls(
            name=str(data["name"]),
            port=int(data["port"]),
            sni=str(data.get("sni") or DEFAULT_SNI),
            alpn=tuple(data.get("alpn") or ("http/1.1",)),
            path=str(data["path"]),
            host=data.get("host"),
            mode=data.get("mode"),
            xpadding_bytes=data.get("xpadding_bytes"),
        )


DEFAULT_TRANSPORTS: tuple[Transport, ...] = (
    Transport(
        name="xhttp",
        port=443,
        sni=DEFAULT_SNI,
        alpn=("h2", "http/1.1"),
        path="/stream-data/media",
        mode="auto",
        xpadding_bytes="100-1000",
    ),
    Transport(
        name="ws",
        port=2053,
        sni=DEFAULT_SNI,
        alpn=("http/1.1",),
        path="/stream/media",
        host=DEFAULT_SNI,
    ),
)

TRANSPORT_BY_NAME = {t.name: t for t in DEFAULT_TRANSPORTS}


@dataclass
class Stage1Config:
    """DrunkLeen discovery parameters.

    ``max_ips``       stop after this many accepted addresses.
    ``max_per_prefix16`` keeps candidates spread over different /16 ranges.
    ``ips_per_24``    random hosts sampled from every /24 of the source ranges.
    ``max_latency_ms`` average probe latency ceiling.
    ``timeouts``      per-attempt timeouts (seconds) copied from DrunkLeen JS.
    ``port``/``path`` cheap reachability probe (TLS to the edge).
    ``strict``        False reproduces the legacy "any non-timeout error counts"
                      scoring; used only for comparative testing.
    """

    source: str = ""
    max_ips: int = 50
    # 0 means "no cap".  A positive value bounds how many addresses are probed
    # (used for bounded integration runs, never changes scoring).
    max_checked: int = 0
    max_per_prefix16: int = 3
    ips_per_24: int = 30
    max_latency_ms: int = 400
    timeouts: tuple[float, ...] = (0.600, 0.480, 0.400, 0.400, 0.400)
    port: int = 2096
    path: str = "/__down"
    sni: str | None = None
    verify_tls: bool = False
    strict: bool = True
    seed: int | None = None
    pause_seconds: float = 0.0
    # 0 means "no deadline".  A positive value bounds one run in seconds.
    deadline_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        data = {f.name: getattr(self, f.name) for f in fields(self)}
        data["timeouts"] = list(self.timeouts)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Stage1Config":
        known = {f.name for f in fields(cls)}
        clean = {k: v for k, v in data.items() if k in known}
        if "timeouts" in clean:
            clean["timeouts"] = tuple(float(x) for x in clean["timeouts"])
        return cls(**clean)


@dataclass
class TlsConfig:
    concurrency: int = 32
    timeout: float = 3.0
    retries: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {f.name: getattr(self, f.name) for f in fields(self)}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TlsConfig":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class E2eConfig:
    """Stage 2 parameters.

    ``max_pairs`` is the planned cap on how many ``(ip, transport)`` pairs are
    verified; ``0`` means "no limit".  ``top_n`` is kept for backwards
    compatibility with existing profiles and is *not* removed yet.

    ``retries`` counts additional attempts after the first one (so the total
    number of attempts is ``retries + 1``); ``backoff_s`` is the base delay
    between those attempts.  ``checkpoint_every`` is how many finished pairs
    are batched before an fsync (``1`` = write every pair).

    Every new field has a default, so profiles written before these settings
    existed load unchanged.
    """

    workers: int = 4
    top_n: int = 50
    retries: int = 1
    backoff_s: float = 0.5
    max_pairs: int = 0
    shutdown_timeout: float = 1.0
    reuse_permanent: bool = True
    checkpoint_every: int = 1
    socks_timeout: float = 5.0
    request_timeout: float = 18.0
    test_url: str = "https://www.cloudflare.com/cdn-cgi/trace"
    expected_exit_ip: str | None = None
    strict: bool = True
    keep_temp: bool = False

    def __post_init__(self) -> None:
        # Normalise values coming from JSON (numbers may arrive as strings or
        # floats) before validating, then keep the normalised form.
        self.workers = int(self.workers)
        self.retries = int(self.retries)
        self.max_pairs = int(self.max_pairs)
        self.checkpoint_every = int(self.checkpoint_every)
        self.backoff_s = float(self.backoff_s)
        self.shutdown_timeout = float(self.shutdown_timeout)
        self.top_n = int(self.top_n)

        if not 1 <= self.workers <= 32:
            raise ValueError("e2e.workers must be between 1 and 32")
        if not 0 <= self.retries <= 3:
            raise ValueError("e2e.retries must be between 0 and 3")
        if self.max_pairs < 0:
            raise ValueError("e2e.max_pairs must be >= 0 (0 means no limit)")
        if self.checkpoint_every < 1:
            raise ValueError("e2e.checkpoint_every must be >= 1")
        if self.backoff_s <= 0:
            raise ValueError("e2e.backoff_s must be > 0")
        if self.shutdown_timeout <= 0:
            raise ValueError("e2e.shutdown_timeout must be > 0")
        if self.expected_exit_ip:
            ipaddress.IPv4Address(self.expected_exit_ip)

    def to_dict(self) -> dict[str, Any]:
        return {f.name: getattr(self, f.name) for f in fields(self)}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "E2eConfig":
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class Profile:
    """Complete scanner profile.

    ``api_token``, ``subscription_token`` and ``vless_uuid`` are secrets and
    are stripped by :meth:`public_dict`.
    """

    api_base: str = DEFAULT_API_BASE
    api_token: str = ""
    subscription_token: str = ""
    vless_uuid: str = ""
    device_name: str = ""
    xray_path: str = "xray"
    transports: tuple[Transport, ...] = DEFAULT_TRANSPORTS
    stage1: Stage1Config = field(default_factory=Stage1Config)
    tls: TlsConfig = field(default_factory=TlsConfig)
    e2e: E2eConfig = field(default_factory=E2eConfig)
    version: str = __version__
    #: Stable id of this profile's own source store.  Empty in legacy profiles;
    #: ``ProfileStore.save`` fills it once, so different profile files cannot
    #: silently share downloaded provider copies.
    profile_id: str = ""
    #: Document schema version.  Profiles written before this field existed
    #: read as version 1; migrations never rewrite the user's settings.
    schema_version: int = 1
    sources: SourcesSection = field(default_factory=SourcesSection)

    def transport(self, name: str) -> Transport:
        for item in self.transports:
            if item.name == name:
                return item
        raise KeyError(f"unknown transport: {name}")

    def public_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "schema_version": int(self.schema_version),
            "version": self.version,
            "api_base": self.api_base,
            "device_name": self.device_name,
            "xray_path": self.xray_path,
            "transports": [t.to_dict() for t in self.transports],
            "stage1": self.stage1.to_dict(),
            "tls": self.tls.to_dict(),
            "e2e": self.e2e.to_dict(),
        }
        if self.profile_id:
            data["profile_id"] = self.profile_id
        if (
            self.sources.is_configured()
            or self.sources.offline
            or self.sources.fallback_policy != "auto"
            or self.sources.partial_policy != "allow"
        ):
            data["sources"] = self.sources.to_dict()
        return data

    def secrets(self) -> dict[str, str]:
        return {
            "api_token": self.api_token,
            "subscription_token": self.subscription_token,
            "vless_uuid": self.vless_uuid,
        }

    def apply_secrets(self, data: dict[str, str]) -> None:
        self.api_token = data.get("api_token", "")
        self.subscription_token = data.get("subscription_token", "")
        self.vless_uuid = data.get("vless_uuid", "")

    def to_dict(self) -> dict[str, Any]:
        data = self.public_dict()
        data["secrets"] = self.secrets()
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Profile":
        transports = data.get("transports")
        profile = cls(
            api_base=str(data.get("api_base") or DEFAULT_API_BASE),
            device_name=str(data.get("device_name") or ""),
            xray_path=str(data.get("xray_path") or "xray"),
            transports=tuple(Transport.from_dict(t) for t in transports)
            if transports
            else DEFAULT_TRANSPORTS,
            stage1=Stage1Config.from_dict(data.get("stage1") or {}),
            tls=TlsConfig.from_dict(data.get("tls") or {}),
            e2e=E2eConfig.from_dict(data.get("e2e") or {}),
            version=str(data.get("version") or __version__),
            profile_id=str(data.get("profile_id") or ""),
            schema_version=int(data.get("schema_version") or 1),
            sources=SourcesSection.from_dict(data.get("sources")),
        )
        profile.apply_secrets(data.get("secrets") or {})
        return profile


def validate_ip(value: str) -> str:
    """Return a normalised public IPv4 address or raise ``ValueError``."""
    if not isinstance(value, str):
        raise ValueError("ip must be a string")
    address = ipaddress.ip_address(value.strip())
    if address.version != 4:
        raise ValueError("only IPv4 candidates are accepted")
    if not address.is_global:
        raise ValueError("ip is not public")
    return str(address)
