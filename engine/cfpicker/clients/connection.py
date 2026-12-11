"""Normalised 3x-ui/Xray connection model (stdlib only).

The model is the single place that knows how an inbound's ``streamSettings``
and ``settings`` map to a client connection.  It is deliberately lossless:

* every recognised value is kept exactly as it appeared (including explicit
  empty strings and non-string scalars);
* an absent key is distinguishable from a key set to ``""``;
* transport/security sub-objects are kept verbatim (minus private keys), so
  unknown options survive normalisation and re-serialisation;
* anything this module cannot safely turn into a client profile raises
  :class:`UnsupportedConnection` with a reason instead of falling back to TCP
  or WebSocket.

No network access, no filesystem access, no imports outside the standard
library: the agent ships this file as-is.
"""

from __future__ import annotations

import base64
import copy
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = 1

#: Protocols this layer can serialise into a share URI.  Other panel
#: protocols are preserved and reported as observed but not serialisable.
URI_PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks")

PROTOCOL_ALIASES = {
    "vless": "vless",
    "vmess": "vmess",
    "trojan": "trojan",
    "shadowsocks": "shadowsocks",
    "ss": "shadowsocks",
}

#: Canonical transport names (Xray ``streamSettings.network``).
TRANSPORT_ALIASES = {
    "tcp": "tcp",
    "raw": "tcp",
    "ws": "ws",
    "websocket": "ws",
    "xhttp": "xhttp",
    "splithttp": "xhttp",
    "grpc": "grpc",
    "gun": "grpc",
    "httpupgrade": "httpupgrade",
    "kcp": "mkcp",
    "mkcp": "mkcp",
    "quic": "quic",
    "http": "http",
    "domainsocket": "domainsocket",
    "ds": "domainsocket",
}

#: Canonical transports with a share-URI representation in this layer.
#: ``http``/``domainsocket`` are parsed and reported, but a client profile
#: cannot be generated for them yet, so they are blocking.
URI_TRANSPORTS = ("tcp", "ws", "xhttp", "grpc", "httpupgrade", "mkcp", "quic")

TRANSPORT_SETTINGS_KEY = {
    "tcp": "tcpSettings",
    "ws": "wsSettings",
    "xhttp": "xhttpSettings",
    "grpc": "grpcSettings",
    "httpupgrade": "httpupgradeSettings",
    "mkcp": "kcpSettings",
    "quic": "quicSettings",
    "http": "httpSettings",
    "domainsocket": "dsSettings",
}

SECURITY_SETTINGS_KEY = {"tls": "tlsSettings", "reality": "realitySettings"}

SECURITY_ALIASES = {"": "none", "none": "none", "tls": "tls", "reality": "reality"}

#: Values under these keys are never exposed, even to an authorised caller,
#: because they are server-side secrets rather than connection parameters.
#: ``seed`` is a connection parameter for mKCP, so only the REALITY PQ seed
#: is treated as a secret (matched exactly).
_SECRET_KEY_MARKERS = ("private", "password", "secret", "apikey", "api_key", "mldsa65seed")

_UNSUPPORTED_CODES = {
    "unsupported_protocol",
    "unsupported_transport",
    "transport_missing",
    "unsupported_security",
    "unsupported_download_settings",
    "unsupported_transport_option",
    "missing_reality_public_key",
}

#: Keys that a share URI can carry for each transport.  Anything else is
#: either server-side only (listed below) or explicitly unsupported.
URI_TRANSPORT_KEYS = {
    "tcp": {"headerType", "header"},
    "ws": {"path", "host", "headers", "maxEarlyData", "earlyDataHeaderName", "acceptProxyProtocol", "heartbeatPeriod"},
    "xhttp": {"path", "host", "mode", "xPaddingBytes"},
    "grpc": {"serviceName", "authority", "multiMode"},
    "httpupgrade": {"path", "host", "headers"},
    "mkcp": {"headerType", "header", "seed", "mtu", "tti", "uplinkCapacity", "downlinkCapacity", "congestion", "readBufferSize", "writeBufferSize"},
    "quic": {"quicSecurity", "key", "headerType"},
    "http": {"path", "host", "headers"},
    "domainsocket": {"path"},
}

URI_EMITTED_TRANSPORT_KEYS = {
    "tcp": {"headerType"},
    "ws": {"path", "host"},
    "xhttp": {"path", "host", "mode", "xPaddingBytes"},
    "grpc": {"serviceName", "authority", "multiMode"},
    "httpupgrade": {"path", "host"},
    "mkcp": {"headerType", "seed"},
    "quic": {"quicSecurity", "key", "headerType"},
    "http": {"path", "host"},
    "domainsocket": {"path"},
}

SERVER_SIDE_TRANSPORT_KEYS = {"settings", "downloadSettings", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs", "noGRPCHeader"}
SERVER_SIDE_SECURITY_KEYS = {
    "certificates",
    "settings",
    "minVersion",
    "maxVersion",
    "rejectUnknownSni",
    "disableSystemRoot",
    "enableSessionResumption",
    "cipherSuites",
    "curvePreferences",
    "privateKey",
    "shortIds",
    "mldsa65Seed",
    "masterKeyLog",
}

TRANSPORT_OPTION_KEYS = (
    "path",
    "host",
    "serviceName",
    "mode",
    "xPaddingBytes",
    "extra",
    "headerType",
    "seed",
    "quicSecurity",
    "key",
    "authority",
    "multiMode",
    "maxEarlyData",
    "earlyDataHeaderName",
    "acceptProxyProtocol",
    "heartbeatPeriod",
)

SECURITY_OPTION_KEYS = (
    "serverName",
    "alpn",
    "fingerprint",
    "allowInsecure",
    "publicKey",
    "shortId",
    "spiderX",
    "mldsa65Verify",
    "target",
    "xver",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _loads(value: Any) -> tuple[dict[str, Any] | None, bool]:
    """Return ``(object, ok)``; ``ok=False`` means it was present but invalid."""
    if value is None:
        return {}, True
    if isinstance(value, dict):
        return copy.deepcopy(value), True
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return {}, True
        try:
            parsed = json.loads(raw)
        except ValueError:
            return None, False
        return (copy.deepcopy(parsed), True) if isinstance(parsed, dict) else (None, False)
    return None, False


def _sanitise(value: Any) -> Any:
    """Drop secret-bearing keys recursively, preserving everything else."""
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key).lower()
            if any(marker in name for marker in _SECRET_KEY_MARKERS):
                continue
            clean[key] = _sanitise(item)
        return clean
    if isinstance(value, list):
        return [_sanitise(item) for item in value]
    return value


def _secret_keys(value: Any, prefix: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key).lower()
            path = f"{prefix}.{key}" if prefix else str(key)
            if any(marker in name for marker in _SECRET_KEY_MARKERS):
                found.append(path)
            else:
                found.extend(_secret_keys(item, path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_secret_keys(item, f"{prefix}[{index}]"))
    return found


@dataclass(frozen=True)
class Issue:
    code: str
    message: str
    field: str = ""

    @property
    def blocking(self) -> bool:
        return self.code in _UNSUPPORTED_CODES

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "field": self.field}


class UnsupportedConnection(RuntimeError):
    """Raised instead of silently generating a different profile."""

    def __init__(self, issues: list[Issue] | tuple[Issue, ...], *, inbound_id: Any = None) -> None:
        self.issues = tuple(issues)
        self.inbound_id = inbound_id
        reason = "; ".join(issue.message for issue in self.issues) or "unsupported connection"
        super().__init__(reason)

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": "unsupported",
            "inbound_id": self.inbound_id,
            "reason": str(self),
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass
class ConnectionSpec:
    """One inbound's client-facing connection, losslessly normalised."""

    inbound_id: Any = None
    remark: str = ""
    port: Any = None
    protocol: str = ""
    protocol_raw: str = ""
    transport: str = ""
    transport_raw: str = ""
    security: str = ""
    security_explicit: bool = False
    params: dict[str, Any] = field(default_factory=dict)
    transport_settings: dict[str, Any] = field(default_factory=dict)
    security_settings: dict[str, Any] = field(default_factory=dict)
    stream_extra: dict[str, Any] = field(default_factory=dict)
    inbound_extra: dict[str, Any] = field(default_factory=dict)
    omissions: tuple[str, ...] = ()
    issues: tuple[Issue, ...] = ()

    # ------------------------------------------------------------------ facts
    @property
    def supported(self) -> bool:
        return not any(issue.blocking for issue in self.issues)

    @property
    def complete(self) -> bool:
        """A profile can be generated without guessing any connection field."""
        return self.supported and not self.issues and not self.omissions

    def has(self, key: str) -> bool:
        return key in self.params

    def get(self, key: str, default: Any = None) -> Any:
        return self.params.get(key, default)

    def check(self) -> None:
        blocking = [issue for issue in self.issues if issue.blocking]
        if blocking:
            raise UnsupportedConnection(blocking, inbound_id=self.inbound_id)

    # --------------------------------------------------------------- snapshot
    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "inbound_id": self.inbound_id,
            "remark": self.remark,
            "port": self.port,
            "protocol": self.protocol,
            "protocol_raw": self.protocol_raw,
            "transport": self.transport,
            "transport_raw": self.transport_raw,
            "security": self.security,
            "security_explicit": self.security_explicit,
            "params": copy.deepcopy(self.params),
            "transport_settings": copy.deepcopy(self.transport_settings),
            "security_settings": copy.deepcopy(self.security_settings),
            "stream_extra": copy.deepcopy(self.stream_extra),
            "inbound_extra": copy.deepcopy(self.inbound_extra),
            "omissions": list(self.omissions),
            "issues": [issue.to_dict() for issue in self.issues],
            "supported": self.supported,
            "complete": self.complete,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ConnectionSpec":
        return cls(
            inbound_id=data.get("inbound_id"),
            remark=str(data.get("remark") or ""),
            port=data.get("port"),
            protocol=str(data.get("protocol") or ""),
            protocol_raw=str(data.get("protocol_raw") or ""),
            transport=str(data.get("transport") or ""),
            transport_raw=str(data.get("transport_raw") or ""),
            security=str(data.get("security") or ""),
            security_explicit=bool(data.get("security_explicit")),
            params=copy.deepcopy(data.get("params") or {}),
            transport_settings=copy.deepcopy(data.get("transport_settings") or {}),
            security_settings=copy.deepcopy(data.get("security_settings") or {}),
            stream_extra=copy.deepcopy(data.get("stream_extra") or {}),
            inbound_extra=copy.deepcopy(data.get("inbound_extra") or {}),
            omissions=tuple(data.get("omissions") or ()),
            issues=tuple(
                Issue(str(item.get("code") or ""), str(item.get("message") or ""), str(item.get("field") or ""))
                for item in (data.get("issues") or [])
                if isinstance(item, dict)
            ),
        )

    # ------------------------------------------------------------ serialisation
    def to_stream_settings(self) -> dict[str, Any]:
        """Re-serialise the stream object without losing any kept value."""
        stream: dict[str, Any] = {}
        if self.transport_raw:
            stream["network"] = self.transport_raw
        if self.security_explicit:
            stream["security"] = self.security
        if self.transport_settings:
            key = TRANSPORT_SETTINGS_KEY.get(self.transport) or f"{self.transport_raw}Settings"
            stream[key] = copy.deepcopy(self.transport_settings)
        if self.security_settings and self.security in SECURITY_SETTINGS_KEY:
            stream[SECURITY_SETTINGS_KEY[self.security]] = copy.deepcopy(self.security_settings)
        for key, value in self.stream_extra.items():
            if key not in stream:
                stream[key] = copy.deepcopy(value)
        return stream


def _aliased(value: Any) -> str:
    return str(value or "").strip().lower()


def _flatten(settings: dict[str, Any], network: str) -> dict[str, Any]:
    params: dict[str, Any] = {}
    for key in TRANSPORT_OPTION_KEYS:
        if key in settings:
            params[key] = copy.deepcopy(settings[key])
    headers = settings.get("headers")
    if isinstance(headers, dict):
        if "host" not in params and isinstance(headers.get("Host"), str):
            params["host"] = headers["Host"]
        elif "host" not in params and isinstance(headers.get("host"), str):
            params["host"] = headers["host"]
    # tcpSettings.header is {"type": "http", ...}; keep it verbatim in the
    # transport object and expose the well-known header type.
    header = settings.get("header")
    if isinstance(header, dict) and "headerType" not in params:
        if header.get("type"):
            params["headerType"] = header["type"]
    if network == "mkcp" and "headerType" not in params and isinstance(settings.get("header"), dict):
        if settings["header"].get("type"):
            params["headerType"] = settings["header"]["type"]
    return params


def parse_inbound(inbound: dict[str, Any]) -> ConnectionSpec:
    """Parse one raw 3x-ui inbound (settings/streamSettings as str or dict)."""
    inbound = inbound if isinstance(inbound, dict) else {}
    issues: list[Issue] = []
    settings, settings_ok = _loads(inbound.get("settings"))
    stream, stream_ok = _loads(inbound.get("streamSettings"))
    if not settings_ok:
        issues.append(Issue("invalid_settings", "inbound settings are not a JSON object", "settings"))
    if not stream_ok:
        issues.append(Issue("invalid_stream", "inbound streamSettings are not a JSON object", "streamSettings"))
    settings = settings or {}
    stream = stream or {}

    protocol_raw = str(inbound.get("protocol") or "")
    protocol = PROTOCOL_ALIASES.get(_aliased(protocol_raw), "")
    if not protocol:
        issues.append(
            Issue(
                "unsupported_protocol",
                f"protocol {protocol_raw!r} has no client-profile serialiser",
                "protocol",
            )
        )

    transport_raw = str(stream.get("network") or "")
    if not transport_raw:
        issues.append(Issue("transport_missing", "streamSettings.network is not specified", "network"))
        transport = ""
    else:
        transport = TRANSPORT_ALIASES.get(_aliased(transport_raw), "")
        if not transport:
            issues.append(
                Issue(
                    "unsupported_transport",
                    f"transport {transport_raw!r} is not supported by this serialiser",
                    "network",
                )
            )
        elif transport not in URI_TRANSPORTS:
            issues.append(
                Issue(
                    "unsupported_transport",
                    f"transport {transport!r} is detected but has no share-URI serialiser yet",
                    "network",
                )
            )

    security_explicit = "security" in stream
    security_raw = str(stream.get("security") or "")
    security = SECURITY_ALIASES.get(_aliased(security_raw))
    if security is None:
        issues.append(
            Issue(
                "unsupported_security",
                f"security {security_raw!r} is not supported by this serialiser",
                "security",
            )
        )
        security = ""

    transport_key = TRANSPORT_SETTINGS_KEY.get(transport)
    transport_settings = {}
    if transport_key and isinstance(stream.get(transport_key), dict):
        transport_settings = _sanitise(stream[transport_key])
    security_key = SECURITY_SETTINGS_KEY.get(security or "")
    security_settings = {}
    if security_key and isinstance(stream.get(security_key), dict):
        security_settings = _sanitise(stream[security_key])

    known_stream_keys = {
        "network",
        "security",
        "sockopt",
        *TRANSPORT_SETTINGS_KEY.values(),
        *SECURITY_SETTINGS_KEY.values(),
    }
    stream_extra = {
        key: _sanitise(value) for key, value in stream.items() if key not in known_stream_keys
    }
    if "sockopt" in stream:
        stream_extra["sockopt"] = _sanitise(stream["sockopt"])

    params = _flatten(transport_settings, transport)
    for key in SECURITY_OPTION_KEYS:
        if key in security_settings:
            params[key] = copy.deepcopy(security_settings[key])
    # 3x-ui stores the client-facing REALITY/TLS values under the nested
    # ``settings`` object (publicKey, fingerprint, serverName, spiderX).
    nested = security_settings.get("settings")
    if isinstance(nested, dict):
        for key in ("fingerprint", "publicKey", "serverName", "spiderX", "allowInsecure"):
            if key in nested and key not in params:
                params[key] = copy.deepcopy(nested[key])
    if security == "reality":
        short_ids = security_settings.get("shortIds")
        if "shortId" not in params and isinstance(short_ids, list):
            for item in short_ids:
                if isinstance(item, str) and item:
                    params["shortId"] = item
                    break
        names = security_settings.get("serverNames")
        if "serverName" not in params and isinstance(names, list) and names:
            params["serverName"] = names[0]
    if "sni" not in params and params.get("serverName"):
        params["sni"] = params["serverName"]
    if security == "reality":
        params.setdefault("sni", params.get("serverName", ""))
        if not params.get("publicKey"):
            issues.append(
                Issue(
                    "missing_reality_public_key",
                    "REALITY settings have no publicKey; a client profile would be invalid",
                    "realitySettings.publicKey",
                )
            )
    if transport == "xhttp" and isinstance(transport_settings.get("downloadSettings"), dict):
        issues.append(
            Issue(
                "unsupported_download_settings",
                "xhttp downloadSettings cannot be serialised faithfully yet",
                "xhttpSettings.downloadSettings",
            )
        )
    allowed_transport = URI_TRANSPORT_KEYS.get(transport, set())
    emitted_transport = URI_EMITTED_TRANSPORT_KEYS.get(transport, set())
    for key in transport_settings:
        if key in SERVER_SIDE_TRANSPORT_KEYS:
            continue
        if key == "extra" and not transport_settings.get(key):
            continue  # the panel writes an empty object by default
        if key in allowed_transport and key not in emitted_transport:
            issues.append(
                Issue(
                    "transport_option_not_serialised",
                    f"transport option {key!r} is preserved but has no share-URI field",
                    f"{TRANSPORT_SETTINGS_KEY.get(transport, 'transportSettings')}.{key}",
                )
            )
            continue
        if key in allowed_transport:
            continue
        issues.append(
            Issue(
                "unsupported_transport_option",
                f"transport option {key!r} has no share-URI representation",
                f"{TRANSPORT_SETTINGS_KEY.get(transport, 'transportSettings')}.{key}",
            )
        )
    for key in security_settings:
        if key in SECURITY_OPTION_KEYS or key in SERVER_SIDE_SECURITY_KEYS:
            continue
        issues.append(
            Issue(
                "security_option_not_serialised",
                f"security option {key!r} is preserved but not represented in the URI",
                f"{SECURITY_SETTINGS_KEY.get(security or '', 'securitySettings')}.{key}",
            )
        )
    for key in stream_extra:
        if key == "sockopt":
            issues.append(
                Issue(
                    "sockopt_not_serialised",
                    "sockopt is preserved in the model but has no share-URI representation",
                    "streamSettings.sockopt",
                )
            )
        else:
            issues.append(
                Issue(
                    "stream_option_not_serialised",
                    f"stream option {key!r} is preserved but not represented in the URI",
                    f"streamSettings.{key}",
                )
            )

    inbound_known = {
        "id",
        "remark",
        "port",
        "protocol",
        "settings",
        "streamSettings",
        "enable",
        "tag",
        "listen",
        "up",
        "down",
        "total",
        "expiryTime",
        "clientStats",
        "trafficReset",
        "trafficResetDay",
        "lastTrafficResetTime",
        "subSortIndex",
        "excludeFromSub",
        "shareAddr",
        "shareAddrStrategy",
        "disableFlow",
        "originNodeGuid",
    }
    inbound_extra = {
        key: _sanitise(value) for key, value in inbound.items() if key not in inbound_known
    }

    omissions = tuple(sorted(_secret_keys(stream)))

    spec = ConnectionSpec(
        inbound_id=inbound.get("id"),
        remark=str(inbound.get("remark") or inbound.get("tag") or ""),
        port=inbound.get("port"),
        protocol=protocol,
        protocol_raw=protocol_raw,
        transport=transport,
        transport_raw=transport_raw,
        security=security or "",
        security_explicit=security_explicit or bool(security_raw),
        params=params,
        transport_settings=transport_settings,
        security_settings=security_settings,
        stream_extra=stream_extra,
        inbound_extra=inbound_extra,
        omissions=omissions,
        issues=tuple(issues),
    )
    return spec


def round_trip(spec: ConnectionSpec) -> ConnectionSpec:
    """Parse the serialised stream again and return the new normalisation."""
    rebuilt = {
        "id": spec.inbound_id,
        "remark": spec.remark,
        "port": spec.port,
        "protocol": spec.protocol_raw,
        "settings": {},
        "streamSettings": json.dumps(spec.to_stream_settings()),
        **copy.deepcopy(spec.inbound_extra),
    }
    return parse_inbound(rebuilt)


# ------------------------------------------------------------------ URI layer
def _put(params: list[tuple[str, str]], key: str, value: Any) -> None:
    if value is None:
        return
    if isinstance(value, (list, tuple)):
        text = ",".join(str(item) for item in value)
    else:
        text = str(value)
    params.append((key, text))


def _transport_query(spec: ConnectionSpec) -> list[tuple[str, str]]:
    transport = spec.transport
    query: list[tuple[str, str]] = []
    if transport == "tcp":
        if spec.has("headerType"):
            _put(query, "headerType", spec.get("headerType"))
    elif transport == "ws":
        _put(query, "path", spec.get("path"))
        _put(query, "host", spec.get("host"))
        _put(query, "maxEarlyData", spec.get("maxEarlyData"))
    elif transport == "xhttp":
        _put(query, "path", spec.get("path"))
        _put(query, "host", spec.get("host"))
        _put(query, "mode", spec.get("mode"))
        _put(query, "xPaddingBytes", spec.get("xPaddingBytes"))
    elif transport == "grpc":
        _put(query, "serviceName", spec.get("serviceName"))
        _put(query, "authority", spec.get("authority"))
        _put(query, "mode", "multi" if spec.get("multiMode") else None)
    elif transport == "httpupgrade":
        _put(query, "path", spec.get("path"))
        _put(query, "host", spec.get("host"))
    elif transport == "mkcp":
        _put(query, "headerType", spec.get("headerType"))
        _put(query, "seed", spec.get("seed"))
    elif transport == "quic":
        _put(query, "quicSecurity", spec.get("quicSecurity"))
        _put(query, "key", spec.get("key"))
        _put(query, "headerType", spec.get("headerType"))
    elif transport == "http":
        _put(query, "path", spec.get("path"))
        _put(query, "host", spec.get("host"))
    return query


def _security_query(spec: ConnectionSpec) -> list[tuple[str, str]]:
    query: list[tuple[str, str]] = []
    if spec.security == "tls":
        _put(query, "sni", spec.get("sni") or spec.get("serverName"))
        _put(query, "fp", spec.get("fingerprint"))
        _put(query, "alpn", spec.get("alpn"))
        if spec.get("allowInsecure") is True:
            _put(query, "allowInsecure", "1")
    elif spec.security == "reality":
        _put(query, "sni", spec.get("sni") or spec.get("serverName"))
        _put(query, "fp", spec.get("fingerprint"))
        _put(query, "pbk", spec.get("publicKey"))
        _put(query, "sid", spec.get("shortId"))
        _put(query, "spx", spec.get("spiderX"))
    return query


def _encode_query(pairs: list[tuple[str, str]]) -> str:
    from urllib.parse import quote

    return "&".join(f"{quote(k, safe='')}={quote(v, safe='')}" for k, v in pairs)


def share_uri(
    spec: ConnectionSpec,
    client_id: str,
    address: str,
    *,
    port: Any = None,
    remark: str = "",
    flow: str | None = None,
    allow_incomplete: bool = False,
) -> str:
    """Build a share URI for a supported connection.

    Raises :class:`UnsupportedConnection` rather than emitting a profile that
    silently differs from the inbound (unknown transport, REALITY without a
    public key, non-serialisable downloadSettings, unsupported protocol).
    """
    if not allow_incomplete:
        spec.check()
    if not client_id:
        raise UnsupportedConnection(
            [Issue("missing_client_id", "client UUID/password is missing")],
            inbound_id=spec.inbound_id,
        )
    if spec.omissions:
        # Server-only secrets are reported as omissions (``complete=False``),
        # but they are not part of the client profile, so the URI is still valid.
        pass
    host = str(address or "").strip()
    if not host:
        raise UnsupportedConnection(
            [Issue("missing_address", "connection address is missing")], inbound_id=spec.inbound_id
        )
    target = port if port is not None else spec.port
    if target in (None, ""):
        raise UnsupportedConnection(
            [Issue("missing_port", "connection port is missing")], inbound_id=spec.inbound_id
        )
    hostport = f"{host}:{target}"
    name = remark or spec.remark

    if spec.protocol == "vless":
        query = [("encryption", "none"), ("security", spec.security)]
        query += [("type", "kcp" if spec.transport == "mkcp" else spec.transport)]
        query += _transport_query(spec)
        query += _security_query(spec)
        _put(query, "flow", flow or spec.get("flow"))
        from urllib.parse import quote

        return f"vless://{client_id}@{hostport}?{_encode_query(query)}#{quote(name, safe='')}"

    if spec.protocol == "trojan":
        query = [("security", spec.security), ("type", "kcp" if spec.transport == "mkcp" else spec.transport)]
        query += _transport_query(spec)
        query += _security_query(spec)
        from urllib.parse import quote

        return f"trojan://{client_id}@{hostport}?{_encode_query(query)}#{quote(name, safe='')}"

    if spec.protocol == "vmess":
        payload: dict[str, Any] = {
            "v": "2",
            "ps": name,
            "add": host,
            "port": str(target),
            "id": client_id,
            "aid": "0",
            "scy": "auto",
            "net": "kcp" if spec.transport == "mkcp" else spec.transport,
            "type": "none",
            "host": spec.get("host") or "",
            "path": spec.get("path") or "",
            "tls": "tls" if spec.security in {"tls", "reality"} else "",
        }
        if spec.security == "tls":
            payload["sni"] = spec.get("sni") or ""
            payload["alpn"] = spec.get("alpn") or ""
            payload["fp"] = spec.get("fingerprint") or ""
        if spec.transport == "grpc":
            payload["path"] = spec.get("serviceName") or ""
        encoded = base64.b64encode(
            json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).decode("ascii")
        return f"vmess://{encoded}"

    if spec.protocol == "shadowsocks":
        if spec.transport != "tcp" or spec.security not in {"", "none"}:
            raise UnsupportedConnection(
                [
                    Issue(
                        "unsupported_combination",
                        "Shadowsocks with a non-TCP transport or TLS is not serialised",
                    )
                ],
                inbound_id=spec.inbound_id,
            )
        method = str(spec.get("method") or "")
        password = client_id
        if not method:
            raise UnsupportedConnection(
                [Issue("missing_method", "Shadowsocks method is missing")],
                inbound_id=spec.inbound_id,
            )
        from urllib.parse import quote

        credentials = base64.b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii")
        return f"ss://{credentials}@{hostport}#{quote(name, safe='')}"

    raise UnsupportedConnection(
        [Issue("unsupported_protocol", f"protocol {spec.protocol!r} is not serialisable")],
        inbound_id=spec.inbound_id,
    )


# ------------------------------------------------------------- capabilities
@dataclass
class CapabilityReport:
    """Observed capabilities of one panel/xray installation."""

    xray_version: str = ""
    panel_version: str = ""
    protocols: dict[str, int] = field(default_factory=dict)
    transports: dict[str, int] = field(default_factory=dict)
    securities: dict[str, int] = field(default_factory=dict)
    combos: list[dict[str, Any]] = field(default_factory=list)
    unknown_protocols: list[str] = field(default_factory=list)
    unknown_transports: list[str] = field(default_factory=list)
    unknown_securities: list[str] = field(default_factory=list)
    unsupported: list[dict[str, Any]] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    observed_at: str = ""

    def supports(self, protocol: str, transport: str | None = None, security: str | None = None) -> bool | None:
        """``True`` only when observed; ``None`` means "not observed / unknown"."""
        key = PROTOCOL_ALIASES.get(_aliased(protocol), "")
        if not key or key not in self.protocols:
            return None
        if transport is not None and TRANSPORT_ALIASES.get(_aliased(transport), _aliased(transport)) not in self.transports:
            return None
        if security is not None and SECURITY_ALIASES.get(_aliased(security), _aliased(security)) not in self.securities:
            return None
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "xray_version": self.xray_version,
            "panel_version": self.panel_version,
            "protocols": dict(sorted(self.protocols.items())),
            "transports": dict(sorted(self.transports.items())),
            "securities": dict(sorted(self.securities.items())),
            "combos": list(self.combos),
            "unknown": {
                "protocols": list(self.unknown_protocols),
                "transports": list(self.unknown_transports),
                "securities": list(self.unknown_securities),
            },
            "unsupported": list(self.unsupported),
            "sources": list(self.sources),
            "errors": list(self.errors),
            "observed_at": self.observed_at or _now(),
            "known": bool(self.protocols or self.transports),
        }


def capabilities_from_inbounds(
    inbounds: list[dict[str, Any]],
    *,
    xray_version: str = "",
    panel_version: str = "",
    errors: list[str] | None = None,
) -> CapabilityReport:
    """Capabilities are what this VPS actually has, not a global assumption."""
    report = CapabilityReport(xray_version=str(xray_version or ""), panel_version=str(panel_version or ""))
    report.sources = ["inbounds"]
    if xray_version:
        report.sources.append("xray_version")
    if panel_version:
        report.sources.append("panel_version")
    report.errors = list(errors or [])
    combo_counts: dict[tuple[str, str, str], int] = {}
    for inbound in inbounds or []:
        if not isinstance(inbound, dict):
            continue
        spec = parse_inbound(inbound)
        protocol = spec.protocol or spec.protocol_raw or "unknown"
        transport = spec.transport or spec.transport_raw or "unknown"
        security = spec.security or ("none" if not spec.security_explicit else "unknown")
        if spec.protocol:
            report.protocols[protocol] = report.protocols.get(protocol, 0) + 1
        else:
            if protocol not in report.unknown_protocols:
                report.unknown_protocols.append(protocol)
        if spec.transport:
            report.transports[transport] = report.transports.get(transport, 0) + 1
        else:
            if transport not in report.unknown_transports:
                report.unknown_transports.append(transport)
        if spec.security:
            report.securities[security] = report.securities.get(security, 0) + 1
        elif spec.security_explicit:
            if security not in report.unknown_securities:
                report.unknown_securities.append(security)
        else:
            report.securities["none"] = report.securities.get("none", 0) + 1
        key = (protocol, transport, security)
        combo_counts[key] = combo_counts.get(key, 0) + 1
        if not spec.supported:
            report.unsupported.append(
                {
                    "inbound_id": spec.inbound_id,
                    "remark": spec.remark,
                    "issues": [issue.to_dict() for issue in spec.issues],
                }
            )
    report.combos = [
        {"protocol": p, "transport": t, "security": s, "count": n}
        for (p, t, s), n in sorted(combo_counts.items())
    ]
    report.observed_at = _now()
    return report


def client_flow(settings: dict[str, Any]) -> str | None:
    """Return a flow value only when clients agree; ``None`` means unknown."""
    clients = settings.get("clients")
    if not isinstance(clients, list):
        return None
    flows = {
        str(client.get("flow") or "")
        for client in clients
        if isinstance(client, dict) and client.get("enable", True)
    }
    if len(flows) == 1:
        return flows.pop()
    return None


__all__ = [
    "CapabilityReport",
    "ConnectionSpec",
    "Issue",
    "SCHEMA_VERSION",
    "SECURITY_ALIASES",
    "TRANSPORT_ALIASES",
    "URI_PROTOCOLS",
    "URI_TRANSPORTS",
    "UnsupportedConnection",
    "capabilities_from_inbounds",
    "client_flow",
    "parse_inbound",
    "round_trip",
    "share_uri",
]
