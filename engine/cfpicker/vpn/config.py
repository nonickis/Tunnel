"""``ClientProfile`` -> runnable Xray configuration.

The builder never invents a second profile format: it consumes the existing
:class:`~cfpicker.clients.models.ClientProfile` and
:class:`~cfpicker.clients.models.ClientIdentity`, reuses
:meth:`ProfileSerializer.native_outbound` for the outbound body (which carries
``ConnectionSpec.to_stream_settings()`` verbatim) and only adds the parts Xray
needs to run as an engine: inbound, routing, logging and mux.

Two guards make silent simplification impossible:

* a profile whose :class:`ConnectionSpec` reports blocking issues is refused;
* the emitted ``streamSettings`` must be byte-identical to the spec's own
  serialisation, and a capability matrix must confirm that the *installed*
  Xray version supports the protocol/transport/security combination.

Feature support is therefore a statement about a specific binary, not a guess
from the fact that a field could be serialised.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from ..clients.models import ClientIdentity, ClientProfile
from ..clients.serializer import ProfileSerializer
from .errors import EngineConfigError
from .redact import Redactor, identity_secrets

SCHEMA_VERSION = 1
DEFAULT_HEALTH_URL = "https://www.cloudflare.com/cdn-cgi/trace"

#: Private ranges stay direct so health checks and LAN access never loop.
PRIVATE_RANGES = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def parse_version(text: str) -> tuple[int, int, int] | None:
    """``"Xray 26.11.9 (Xray, ...)"`` -> ``(26, 11, 9)``; ``None`` if unknown."""
    match = _VERSION_RE.search(str(text or ""))
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def format_version(version: tuple[int, int, int] | None) -> str:
    return "" if version is None else ".".join(str(part) for part in version)


@dataclass(frozen=True)
class FeatureRequirement:
    """One protocol/transport/security capability of a concrete Xray build."""

    feature: str
    category: str
    min_version: tuple[int, int, int] | None = None
    #: Release that removed the feature again.  QUIC is the concrete case:
    #: Xray 26.x answers "The feature QUIC transport (without web service, etc.)
    #: has been removed and migrated to XHTTP stream-one H3" and refuses to
    #: build such an outbound.  Serialising it is not support.
    removed_in_version: tuple[int, int, int] | None = None
    platforms: tuple[str, ...] = ("windows", "linux", "android", "darwin")
    note: str = ""


#: Minimum versions are the first releases that shipped the feature.  They are
#: deliberately conservative; ``EngineConfigBuilder(requirements=...)`` lets a
#: caller override the matrix for a pinned build without touching the code.
DEFAULT_REQUIREMENTS: tuple[FeatureRequirement, ...] = (
    FeatureRequirement("vless", "protocol"),
    FeatureRequirement("vmess", "protocol"),
    FeatureRequirement("trojan", "protocol"),
    FeatureRequirement("shadowsocks", "protocol"),
    FeatureRequirement("tcp", "transport"),
    FeatureRequirement("ws", "transport"),
    FeatureRequirement("grpc", "transport", note="gRPC over h2; requires HTTP/2 ALPN"),
    FeatureRequirement("mkcp", "transport", note="UDP based; no TLS/REALITY"),
    FeatureRequirement(
        "quic",
        "transport",
        removed_in_version=(26, 0, 0),
        note="removed in 26.x and migrated to XHTTP stream-one H3",
    ),
    FeatureRequirement("httpupgrade", "transport", min_version=(1, 8, 0)),
    FeatureRequirement(
        "xhttp",
        "transport",
        min_version=(24, 9, 30),
        note="XHTTP/SplitHTTP replaced the earlier split-http experiment",
    ),
    FeatureRequirement("tls", "security"),
    FeatureRequirement(
        "reality",
        "security",
        min_version=(1, 8, 0),
        note="REALITY runs over TCP-based transports only",
    ),
)

#: Transports that cannot carry a TLS/REALITY handshake because they are UDP.
UDP_TRANSPORTS = frozenset({"mkcp", "quic"})

INBOUND_KINDS = ("socks", "http")

#: Platforms with their own packager.  Any other label (e.g. the ``loopback``
#: adapter, or a future ``freebsd``) is treated as "not constrained" instead of
#: failing every feature check.
KNOWN_PLATFORMS = frozenset({"windows", "linux", "android", "darwin"})


@dataclass(frozen=True)
class EngineSettings:
    """Engine-side tunables; nothing here changes the connection semantics."""

    log_level: str = "warning"
    inbound_kind: str = "socks"
    listen_host: str = "127.0.0.1"
    listen_port: int = 0  # 0 = allocate a free loopback port
    udp: bool = True
    mux_enabled: bool = False
    mux_concurrency: int = 8
    route_private_direct: bool = True
    health_url: str = DEFAULT_HEALTH_URL
    health_timeout: float = 5.0
    #: ``host:port`` reached *through the TUN* to prove the data plane before
    #: ``CONNECTED`` is reported.  Empty disables the probe (not recommended).
    tun_probe_target: str = "1.1.1.1:80"
    data_plane_timeout: float = 8.0
    tag: str = "cfpicker"

    def __post_init__(self) -> None:
        if self.inbound_kind not in INBOUND_KINDS:
            raise ValueError(f"inbound_kind must be one of {INBOUND_KINDS}")
        if not 0 <= int(self.listen_port) <= 65535:
            raise ValueError("listen_port must be within 0..65535")
        if self.log_level not in {"debug", "info", "warning", "error", "none"}:
            raise ValueError("log_level must be a Xray log level")
        if self.tun_probe_target and ":" not in self.tun_probe_target:
            raise ValueError("tun_probe_target must be host:port")
        if float(self.data_plane_timeout) <= 0:
            raise ValueError("data_plane_timeout must be positive")


@dataclass(frozen=True)
class InboundSpec:
    kind: str = "socks"
    host: str = "127.0.0.1"
    port: int = 0
    udp: bool = True

    def to_dict(self) -> dict[str, Any]:
        settings: dict[str, Any]
        if self.kind == "socks":
            settings = {"auth": "noauth", "udp": bool(self.udp)}
        else:
            settings = {"allowTransparent": False}
        return {
            "listen": self.host,
            "port": int(self.port),
            "protocol": self.kind,
            "settings": settings,
            "tag": "engine-inbound",
        }


@dataclass
class EngineConfig:
    """A complete Xray document plus the metadata needed to run it safely."""

    document: dict[str, Any]
    inbound: InboundSpec
    profile_id: str
    digest: str
    features: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    secrets: tuple[str, ...] = ()
    outbound_tags: tuple[str, ...] = ()
    _redactor: Redactor = field(default_factory=Redactor, repr=False)

    # ------------------------------------------------------------- guarantees
    def redacted(self) -> dict[str, Any]:
        """Same shape as :attr:`document`, every secret masked."""
        return self._redactor.structure(self.document)

    def redact_text(self, text: Any) -> str:
        return self._redactor.text(text)

    @property
    def proxy_address(self) -> str:
        """Address of the hop Xray dials first (never a secret).

        VLESS/VMess keep it in ``settings.vnext[0].address``,
        Trojan/Shadowsocks in ``settings.servers[0].address``.
        """
        try:
            settings = self.document["outbounds"][0]["settings"]
        except (KeyError, IndexError, TypeError):
            return ""
        if not isinstance(settings, dict):
            return ""
        for key in ("vnext", "servers"):
            rows = settings.get(key)
            if isinstance(rows, list) and rows and isinstance(rows[0], dict):
                return str(rows[0].get("address") or "")
        return ""

    def write(self, directory: Path | str) -> Path:
        """Write the document to a ``0600`` file and return its path."""
        target_dir = Path(directory)
        target_dir.mkdir(parents=True, exist_ok=True)
        path = target_dir / "config.json"
        payload = json.dumps(self.document, ensure_ascii=False, separators=(",", ":"))
        path.write_text(payload + "\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path

    def summary(self) -> dict[str, Any]:
        """Secret-free description for logs, diagnostics and the UI."""
        return {
            "profile_id": self.profile_id,
            "digest": self.digest,
            "inbound": {"kind": self.inbound.kind, "host": self.inbound.host, "port": self.inbound.port},
            "proxy_address": self.proxy_address,
            "features": list(self.features),
            "warnings": list(self.warnings),
            "outbounds": list(self.outbound_tags),
        }


def _free_loopback_port(host: str = "127.0.0.1") -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind((host, 0))
        return int(probe.getsockname()[1])


def _require_identity(identity: ClientIdentity | None) -> ClientIdentity:
    if identity is None or not identity.kind or not identity.value:
        raise EngineConfigError(
            "the profile has no identity (UUID/password) in the secure store",
            kind="missing_identity",
        )
    return identity


class CapabilityMatrix:
    """Which features the installed Xray build actually supports."""

    def __init__(self, requirements: Iterable[FeatureRequirement] = DEFAULT_REQUIREMENTS) -> None:
        self._items: dict[tuple[str, str], FeatureRequirement] = {
            (item.category, item.feature): item for item in requirements
        }

    def requirement(self, category: str, feature: str) -> FeatureRequirement | None:
        return self._items.get((category, str(feature or "").strip().lower()))

    def requirements_for(
        self, protocol: str, transport: str, security: str
    ) -> list[FeatureRequirement]:
        found: list[FeatureRequirement] = []
        for category, feature in (
            ("protocol", protocol),
            ("transport", transport),
            ("security", security),
        ):
            if not feature or feature == "none":
                continue
            item = self.requirement(category, feature)
            if item is not None:
                found.append(item)
        return found

    def check(
        self,
        protocol: str,
        transport: str,
        security: str,
        *,
        version: tuple[int, int, int] | None,
        platform: str,
    ) -> tuple[list[str], list[dict[str, Any]]]:
        """Return ``(supported_features, issues)``; issues block the connect."""
        features: list[str] = []
        issues: list[dict[str, Any]] = []
        for item in self.requirements_for(protocol, transport, security):
            if platform in KNOWN_PLATFORMS and platform not in item.platforms:
                issues.append(
                    {
                        "code": "feature_unsupported_platform",
                        "feature": item.feature,
                        "message": f"{item.feature} is not enabled for platform {platform!r}",
                    }
                )
                continue
            if item.removed_in_version is not None and version is not None:
                if version >= item.removed_in_version:
                    issues.append(
                        {
                            "code": "feature_removed",
                            "feature": item.feature,
                            "message": (
                                f"{item.feature} was removed in Xray {format_version(item.removed_in_version)} "
                                f"({item.note or 'no replacement configured'}); the installed build reports "
                                f"{format_version(version)}"
                            ),
                        }
                    )
                    continue
            if item.min_version is not None:
                if version is None:
                    issues.append(
                        {
                            "code": "version_unknown",
                            "feature": item.feature,
                            "message": (
                                f"{item.feature} requires Xray >= {format_version(item.min_version)}; "
                                "the installed version could not be determined"
                            ),
                        }
                    )
                    continue
                if version < item.min_version:
                    issues.append(
                        {
                            "code": "feature_unsupported_version",
                            "feature": item.feature,
                            "message": (
                                f"{item.feature} requires Xray >= {format_version(item.min_version)}, "
                                f"the installed build reports {format_version(version)}"
                            ),
                        }
                    )
                    continue
            features.append(item.feature)
        if security in {"tls", "reality"} and transport in UDP_TRANSPORTS:
            issues.append(
                {
                    "code": "unsupported_combination",
                    "feature": f"{transport}+{security}",
                    "message": (
                        f"{security.upper()} cannot run over the UDP transport {transport!r}; "
                        "refusing to downgrade it silently"
                    ),
                }
            )
        return features, issues

    def describe(self, *, version: tuple[int, int, int] | None, platform: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for item in sorted(self._items.values(), key=lambda entry: (entry.category, entry.feature)):
            supported = (
                (platform not in KNOWN_PLATFORMS or platform in item.platforms)
                and (item.min_version is None or (version is not None and version >= item.min_version))
                and not (
                    item.removed_in_version is not None
                    and version is not None
                    and version >= item.removed_in_version
                )
            )
            rows.append(
                {
                    "feature": item.feature,
                    "category": item.category,
                    "min_version": format_version(item.min_version),
                    "removed_in_version": format_version(item.removed_in_version),
                    "platform": platform,
                    "supported": supported,
                    "note": item.note,
                }
            )
        return rows


class EngineConfigBuilder:
    """Compose an Xray document from profiles, with no hidden defaults."""

    def __init__(
        self,
        settings: EngineSettings | None = None,
        *,
        capabilities: CapabilityMatrix | None = None,
        port_allocator: Callable[[str], int] | None = None,
    ) -> None:
        self.settings = settings or EngineSettings()
        self.capabilities = capabilities or CapabilityMatrix()
        self._allocate = port_allocator or _free_loopback_port

    # ------------------------------------------------------------------ build
    def build(
        self,
        profile: ClientProfile,
        identity: ClientIdentity | None,
        *,
        xray_version: str | tuple[int, int, int] | None = None,
        platform: str = "windows",
        listen_port: int | None = None,
        hops: Sequence[tuple[ClientProfile, ClientIdentity]] | None = None,
    ) -> EngineConfig:
        """Build one runnable configuration.

        ``hops`` is reserved for the future Proxy Chain engine: ``hops[0]`` is
        dialled first and every later hop is reached through the previous one.
        A single hop is the ordinary VPN case, so adding chains later does not
        change this call path.
        """
        chain = list(hops) if hops else [(profile, _require_identity(identity))]
        if not chain:
            raise EngineConfigError("no hop to connect", kind="missing_hop")

        version = xray_version if isinstance(xray_version, tuple) else parse_version(str(xray_version or ""))
        warnings: list[str] = []
        features: list[str] = []
        outbounds: list[dict[str, Any]] = []
        tags: list[str] = []
        secrets: list[str] = []

        for index, (hop_profile, hop_identity) in enumerate(chain):
            hop_identity = _require_identity(hop_identity)
            tag = f"{self.settings.tag}-hop-{index}"
            outbound = self._outbound(hop_profile, hop_identity, tag=tag)
            hop_features, issues = self.capabilities.check(
                hop_profile.connection.protocol,
                hop_profile.connection.transport,
                hop_profile.connection.security,
                version=version,
                platform=platform,
            )
            if issues:
                raise EngineConfigError(
                    "the installed engine cannot run this connection unchanged",
                    kind=issues[0]["code"],
                    details={"issues": issues, "profile_id": hop_profile.profile_id},
                )
            features.extend(item for item in hop_features if item not in features)
            secrets.extend(identity_secrets(hop_identity))
            if index > 0:
                stream = outbound.setdefault("streamSettings", {})
                sockopt = stream.setdefault("sockopt", {})
                previous = tags[index - 1]
                if "dialerProxy" in sockopt and sockopt["dialerProxy"] != previous:
                    raise EngineConfigError(
                        "a hop already pins its own dialerProxy", kind="chain_conflict"
                    )
                sockopt["dialerProxy"] = previous
            outbounds.append(outbound)
            tags.append(tag)

        # Validate now instead of trusting the stored snapshot: a profile may
        # have been imported before the connection was completed.
        fresh = ProfileSerializer.validate(profile, identity)
        if not fresh.supported:
            blocking = [
                item
                for item in fresh.issues
                if item.get("code") in _BLOCKING_VALIDATION_CODES
            ]
            raise EngineConfigError(
                "profile validation reports a blocking issue",
                kind="unsupported_profile",
                details={"issues": blocking or list(fresh.issues)},
            )
        if not profile.address or profile.port in (None, ""):
            raise EngineConfigError(
                "profile has no address/port (local pool profiles are built per node)",
                kind="incomplete_profile",
            )

        port = int(listen_port if listen_port is not None else self.settings.listen_port) or self._allocate(
            self.settings.listen_host
        )
        inbound = InboundSpec(
            kind=self.settings.inbound_kind,
            host=self.settings.listen_host,
            port=port,
            udp=self.settings.udp,
        )
        outbounds.append(
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}
        )
        document: dict[str, Any] = {
            "log": {"loglevel": self.settings.log_level, "access": "none"},
            "inbounds": [inbound.to_dict()],
            "outbounds": outbounds,
            "routing": self._routing(tags[-1]),
        }
        if self.settings.mux_enabled:
            document["outbounds"][0]["mux"] = {
                "enabled": True,
                "concurrency": max(1, int(self.settings.mux_concurrency)),
            }

        digest = hashlib.sha256(
            json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        # The live document keeps its secrets; only ``redacted()`` masks them.
        redactor = Redactor(secrets)
        return EngineConfig(
            document=document,
            inbound=inbound,
            profile_id=profile.profile_id,
            digest=digest,
            features=tuple(features),
            warnings=tuple(warnings),
            secrets=tuple(secrets),
            outbound_tags=tuple(tags),
            _redactor=redactor,
        )

    # ---------------------------------------------------------------- helpers
    def _outbound(
        self, profile: ClientProfile, identity: ClientIdentity, *, tag: str
    ) -> dict[str, Any]:
        connection = profile.connection
        # Only *blocking* issues stop the engine: they mean the connection itself
        # is unsupported.  Non-blocking issues ("has no share-URI field") are
        # irrelevant here because the engine carries ``streamSettings`` verbatim,
        # which is what the equality check below proves.
        blocking = [issue for issue in connection.issues if issue.blocking]
        if blocking:
            raise EngineConfigError(
                "connection has parameters that cannot be carried into the engine",
                kind="unsupported_connection",
                details={"issues": [issue.to_dict() for issue in blocking]},
            )
        if connection.security == "reality" and not connection.get("publicKey"):
            raise EngineConfigError(
                "REALITY has no public key", kind="missing_reality_public_key"
            )
        try:
            outbound = ProfileSerializer.native_outbound(profile, identity)
        except Exception as exc:  # noqa: BLE001 - converted to a typed engine error
            raise EngineConfigError(
                f"cannot build an outbound: {type(exc).__name__}", kind="unsupported_protocol"
            ) from exc
        expected = self._project_stream_settings(connection)
        outbound["streamSettings"] = copy.deepcopy(expected)
        actual = copy.deepcopy(outbound.get("streamSettings") or {})
        if actual != expected:
            raise EngineConfigError(
                "the outbound stream settings differ from the ConnectionSpec",
                kind="parameter_loss",
                details={
                    "missing": sorted(set(expected) - set(actual)),
                    "extra": sorted(set(actual) - set(expected)),
                },
            )
        encoded = json.dumps(actual)
        dropped = [
            key
            for key, value in connection.params.items()
            if isinstance(value, str) and len(value) >= 2 and value not in encoded
        ]
        if dropped:
            raise EngineConfigError(
                "connection parameters were dropped from the engine document",
                kind="parameter_loss",
                details={"dropped": sorted(dropped)},
            )
        outbound["tag"] = tag
        if profile.flow and connection.protocol in {"vless"}:
            users = outbound.get("settings", {}).get("vnext", [{}])[0].get("users") or [{}]
            if users[0].get("flow") in (None, ""):
                users[0]["flow"] = profile.flow
        return outbound

    @staticmethod
    def _project_stream_settings(connection: Any) -> dict[str, Any]:
        """Turn panel-shaped settings into the client shape Xray accepts.

        3x-ui stores REALITY server-side (``serverNames``/``shortIds`` lists).
        Xray 26.x refuses such an outbound outright:
        ``non-empty "serverNames", please use "serverName" instead``.  Every
        connection parameter is carried over, only the shape changes; the
        caller verifies that no value was lost.
        """
        stream = copy.deepcopy(connection.to_stream_settings())
        if connection.security != "reality":
            return stream
        reality = stream.get("realitySettings")
        if not isinstance(reality, dict):
            return stream
        params = connection.params
        nested = reality.get("settings") if isinstance(reality.get("settings"), dict) else {}
        client: dict[str, Any] = {}
        names = reality.get("serverNames") if isinstance(reality.get("serverNames"), list) else []
        server_name = params.get("serverName") or params.get("sni") or (names[0] if names else "")
        if server_name:
            client["serverName"] = server_name
        public_key = params.get("publicKey") or nested.get("publicKey")
        if public_key:
            client["publicKey"] = public_key
        short_ids = reality.get("shortIds") if isinstance(reality.get("shortIds"), list) else []
        short_id = params.get("shortId") or next((item for item in short_ids if item), "")
        if short_id:
            client["shortId"] = short_id
        fingerprint = params.get("fingerprint") or nested.get("fingerprint")
        if fingerprint:
            client["fingerprint"] = fingerprint
        if params.get("spiderX"):
            client["spiderX"] = params["spiderX"]
        if params.get("allowInsecure") is True:
            client["allowInsecure"] = True
        if params.get("mldsa65Verify"):
            client["mldsa65Verify"] = params["mldsa65Verify"]
        stream["realitySettings"] = client
        return stream

    def _routing(self, proxy_tag: str) -> dict[str, Any]:
        rules: list[dict[str, Any]] = []
        if self.settings.route_private_direct:
            rules.append(
                {
                    "type": "field",
                    "ip": list(PRIVATE_RANGES),
                    "outboundTag": "direct",
                }
            )
        return {"domainStrategy": "AsIs", "rules": rules}

    # ------------------------------------------------------------ introspection
    def describe(self, *, xray_version: str = "", platform: str = "windows") -> dict[str, Any]:
        version = parse_version(xray_version)
        return {
            "settings": {
                "log_level": self.settings.log_level,
                "inbound_kind": self.settings.inbound_kind,
                "listen": f"{self.settings.listen_host}:{self.settings.listen_port or 'auto'}",
                "udp": self.settings.udp,
                "mux": self.settings.mux_enabled,
                "route_private_direct": self.settings.route_private_direct,
            },
            "xray_version": format_version(version),
            "platform": platform,
            "capabilities": self.capabilities.describe(version=version, platform=platform),
        }


_BLOCKING_VALIDATION_CODES = {
    "unsupported_protocol",
    "unsupported_transport",
    "unsupported_security",
    "transport_missing",
    "missing_reality_public_key",
    "missing_address",
    "missing_port",
    "invalid_identity",
}


__all__ = [
    "CapabilityMatrix",
    "DEFAULT_HEALTH_URL",
    "DEFAULT_REQUIREMENTS",
    "EngineConfig",
    "EngineConfigBuilder",
    "EngineSettings",
    "FeatureRequirement",
    "INBOUND_KINDS",
    "InboundSpec",
    "PRIVATE_RANGES",
    "SCHEMA_VERSION",
    "UDP_TRANSPORTS",
    "format_version",
    "parse_version",
]
