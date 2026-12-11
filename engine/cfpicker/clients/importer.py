"""Import client profiles from URIs, subscriptions, Xray/client JSON, manual input.

Import only creates data: nothing is connected, installed or executed.  Invalid
items produce a typed error for that item and never abort a batch.
"""

from __future__ import annotations

import base64
import binascii
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .connection import ConnectionSpec, client_flow, parse_inbound
from .models import (
    ClientIdentity,
    ClientProfile,
    ProfileSource,
    new_profile_id,
    now_iso,
    profile_fingerprint,
)
from .serializer import EXPORT_KIND, ProfileSerializer

MAX_IMPORT_BYTES = 2 * 1024 * 1024
MAX_IMPORT_ITEMS = 500


class ImportError_(RuntimeError):
    def __init__(self, message: str, *, kind: str = "invalid") -> None:
        self.kind = kind
        super().__init__(message)


@dataclass
class ImportedItem:
    profile: ClientProfile
    identity: ClientIdentity
    fingerprint: str
    raw_format: str = ""
    index: int = 0

    def public(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "format": self.raw_format,
            "profile_id": self.profile.profile_id,
            "name": self.profile.name,
            "protocol": self.profile.protocol,
            "transport": self.profile.transport,
            "security": self.profile.security,
            "validation": self.profile.validation.status,
            "fingerprint": self.fingerprint,
        }


@dataclass
class ImportFailure:
    index: int
    source_format: str
    kind: str
    message: str
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "format": self.source_format,
            "kind": self.kind,
            "message": self.message,
            "raw": self.raw[:160],
        }


@dataclass
class ImportResult:
    items: list[ImportedItem] = field(default_factory=list)
    failures: list[ImportFailure] = field(default_factory=list)
    duplicates: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.items)

    @property
    def partial(self) -> bool:
        return bool(self.items) and bool(self.failures)

    def to_dict(self) -> dict[str, Any]:
        return {
            "imported": [item.public() for item in self.items],
            "failures": [item.to_dict() for item in self.failures],
            "duplicates": list(self.duplicates),
            "counts": {
                "imported": len(self.items),
                "failed": len(self.failures),
                "duplicates": len(self.duplicates),
            },
        }


def _b64decode(text: str) -> bytes:
    compact = "".join(str(text or "").split())
    compact += "=" * (-len(compact) % 4)
    try:
        return base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ImportError_("invalid base64 payload", kind="format") from exc


def _query(parsed: urllib.parse.ParseResult) -> dict[str, str]:
    return {
        key: values[0]
        for key, values in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()
    }


def _inbound_from_uri(protocol: str, host: str, port: int, query: dict[str, str], client_id: str, flow: str = "") -> dict[str, Any]:
    network = (query.get("type") or query.get("network") or "tcp").lower()
    security = (query.get("security") or "none").lower()
    stream: dict[str, Any] = {"network": network, "security": security}
    settings: dict[str, Any] = {}
    if network in {"ws", "xhttp", "grpc", "httpupgrade", "http", "tcp", "raw", "kcp", "mkcp", "quic"}:
        if network in {"kcp", "mkcp"}:
            key = "kcpSettings"
        elif network == "raw":
            key = "tcpSettings"
        else:
            key = f"{network}Settings"
        block: dict[str, Any] = {}
        for source, target in (
            ("path", "path"),
            ("host", "host"),
            ("mode", "mode"),
            ("serviceName", "serviceName"),
            ("authority", "authority"),
            ("headerType", "headerType"),
            ("seed", "seed"),
            ("quicSecurity", "quicSecurity"),
            ("key", "key"),
            ("xPaddingBytes", "xPaddingBytes"),
            # v2rayN/Hiddify write the same knob in snake_case; Xray calls it
            # xhttpSettings.xPaddingBytes, so dropping it would change padding.
            ("x_padding_bytes", "xPaddingBytes"),
        ):
            if source in query:
                block[target] = query[source]
        if network == "xhttp":
            # Some clients put the XHTTP knobs into one JSON ``extra`` blob
            # ({"mode": "auto", "xPaddingBytes": "100-1000"}).  Xray takes them
            # as xhttpSettings fields, so unpack the ones the URI also has and
            # let an explicit query parameter win.
            try:
                parsed_extra = json.loads(query.get("extra") or "null")
            except ValueError:
                parsed_extra = None
            if isinstance(parsed_extra, dict):
                # ``key`` is the settings key (xhttpSettings) here: reuse it and
                # the block would be written under the wrong name.
                for field_name in ("mode", "xPaddingBytes"):
                    if field_name in parsed_extra and field_name not in block:
                        block[field_name] = parsed_extra[field_name]
        if network == "grpc" and block.get("mode"):
            block["multiMode"] = block.pop("mode") == "multi"
        if network in {"kcp", "mkcp", "quic"} and "headerType" in block:
            block["header"] = {"type": block.pop("headerType")}
        if block:
            stream[key] = block
    if security == "tls":
        tls = {
            "serverName": query.get("sni") or query.get("host") or host,
            "fingerprint": query.get("fp", ""),
            "allowInsecure": query.get("allowInsecure") in {"1", "true"},
        }
        if query.get("alpn"):
            tls["alpn"] = [item for item in query["alpn"].split(",") if item]
        stream["tlsSettings"] = tls
    elif security == "reality":
        stream["realitySettings"] = {
            "serverName": query.get("sni") or host,
            "fingerprint": query.get("fp", ""),
            "publicKey": query.get("pbk", ""),
            "shortId": query.get("sid", ""),
            "spiderX": query.get("spx", ""),
        }
    if protocol in {"vless", "vmess"}:
        settings = {"clients": [{"id": client_id, "email": "", "enable": True, "flow": flow}], "decryption": "none"}
    elif protocol == "trojan":
        settings = {"clients": [{"password": client_id, "email": "", "enable": True}]}
    return {
        "id": None,
        "remark": "",
        "port": port,
        "protocol": protocol,
        "settings": json.dumps(settings),
        "streamSettings": json.dumps(stream),
    }


def parse_uri(uri: str, *, source: ProfileSource | None = None, name: str = "") -> ImportedItem:
    """Parse one VLESS/VMess/Trojan/Shadowsocks share URI."""
    raw = (uri or "").strip()
    if not raw or "://" not in raw:
        raise ImportError_("not a share URI", kind="format")
    parsed = urllib.parse.urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme == "vmess":
        try:
            payload = json.loads(_b64decode(raw.split("://", 1)[1]).decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ImportError_("invalid VMess payload", kind="format") from exc
        if not isinstance(payload, dict):
            raise ImportError_("VMess payload must be an object", kind="format")
        address = str(payload.get("add") or "")
        try:
            port = int(payload.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not address or not port:
            raise ImportError_("VMess payload has no address/port", kind="validation")
        query = {
            "type": str(payload.get("net") or "tcp"),
            "security": "tls" if str(payload.get("tls") or "") == "tls" else "none",
            "sni": str(payload.get("sni") or ""),
            "host": str(payload.get("host") or ""),
            "path": str(payload.get("path") or ""),
            "fp": str(payload.get("fp") or ""),
            "alpn": str(payload.get("alpn") or ""),
        }
        client_id = str(payload.get("id") or "")
        if not client_id:
            raise ImportError_("VMess payload has no id", kind="validation")
        item = _from_inbound(
            _inbound_from_uri("vmess", address, port, query, client_id),
            ClientIdentity(kind="uuid", value=client_id),
            address,
            port,
            name=str(payload.get("ps") or "") or name,
            raw_format="vmess-uri",
            source=source,
        )
        return item

    if scheme not in {"vless", "trojan", "ss"}:
        raise ImportError_(f"unsupported URI scheme {scheme!r}", kind="unsupported")
    if scheme == "ss":
        body = raw.split("://", 1)[1].split("#", 1)[0]
        if "@" not in body:
            raise ImportError_("Shadowsocks URI has no credentials", kind="format")
        credentials, hostport = body.rsplit("@", 1)
        try:
            decoded = _b64decode(credentials).decode("utf-8") if ":" not in credentials else credentials
        except (ImportError_, UnicodeDecodeError):
            raise ImportError_("invalid Shadowsocks credentials", kind="format") from None
        if ":" not in decoded:
            raise ImportError_("Shadowsocks credentials must be method:password", kind="format")
        method, password = decoded.split(":", 1)
        host, _, port_text = hostport.rpartition(":")
        try:
            port = int(port_text)
        except ValueError:
            raise ImportError_("Shadowsocks URI has no port", kind="validation") from None
        inbound = _inbound_from_uri("shadowsocks", host, port, {"type": "tcp", "security": "none"}, password)
        inbound["settings"] = json.dumps({"clients": [{"method": method, "password": password, "email": "", "enable": True}]})
        spec = parse_inbound(inbound)
        spec.params["method"] = method
        return _from_inbound(
            inbound,
            ClientIdentity(kind="password", value=password, extra={"method": method}),
            host,
            port,
            name=name or urllib.parse.unquote(parsed.fragment),
            raw_format="ss-uri",
            source=source,
        )

    client_id = urllib.parse.unquote(parsed.username or "")
    if not client_id:
        raise ImportError_("URI has no client id/password", kind="validation")
    if not parsed.hostname:
        raise ImportError_("URI has no host", kind="validation")
    try:
        port = int(parsed.port or 0)
    except ValueError:
        raise ImportError_("URI port is invalid", kind="validation") from None
    if not port:
        raise ImportError_("URI has no port", kind="validation")
    query = _query(parsed)
    protocol = "vless" if scheme == "vless" else "trojan"
    flow = str(query.get("flow") or "")
    inbound = _inbound_from_uri(protocol, parsed.hostname, port, query, client_id, flow)
    identity = ClientIdentity(kind="uuid" if protocol == "vless" else "password", value=client_id)
    unknown = {key: value for key, value in query.items() if key not in _KNOWN_URI_PARAMS}
    return _from_inbound(
        inbound,
        identity,
        parsed.hostname,
        port,
        name=name or urllib.parse.unquote(parsed.fragment),
        raw_format=f"{protocol}-uri",
        source=source,
        unknown_uri_params=unknown,
    )


def _settings_object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _from_inbound(
    inbound: dict[str, Any],
    identity: ClientIdentity,
    address: str,
    port: Any,
    *,
    name: str = "",
    raw_format: str = "",
    source: ProfileSource | None = None,
    unknown_uri_params: dict[str, str] | None = None,
) -> ImportedItem:
    spec = parse_inbound(inbound)
    if spec.protocol == "shadowsocks" and identity.extra.get("method"):
        spec.params.setdefault("method", identity.extra["method"])
    settings = _settings_object(inbound.get("settings"))
    flow = client_flow(settings) or ""
    metadata = {"uri_params": dict(unknown_uri_params or {})} if unknown_uri_params else {}
    profile = ProfileSerializer.from_connection(
        spec,
        identity,
        address=address,
        port=port,
        name=name,
        source=source or ProfileSource(kind="manual", imported_from=raw_format, imported_at=now_iso()),
        flow=flow,
        metadata=metadata,
    )
    return ImportedItem(
        profile=profile,
        identity=identity,
        fingerprint=profile_fingerprint(spec, identity, address, port, profile.flow),
        raw_format=raw_format,
    )


_KNOWN_URI_PARAMS = {
    "type", "network", "security", "sni", "host", "path", "mode", "fp", "alpn",
    "pbk", "sid", "spx", "flow", "headerType", "seed", "quicSecurity", "key",
    "serviceName", "authority", "xPaddingBytes", "x_padding_bytes", "extra",
    "allowInsecure", "encryption",
}


def parse_json_document(
    data: dict[str, Any],
    *,
    source: ProfileSource | None = None,
    name: str = "",
) -> list[ImportedItem]:
    """Parse an Xray client config, a single outbound or a cfpicker export."""
    if not isinstance(data, dict):
        raise ImportError_("JSON must be an object", kind="format")
    if data.get("kind") == EXPORT_KIND:
        profile_data = data.get("profile") if isinstance(data.get("profile"), dict) else {}
        profile = ClientProfile.from_dict(profile_data)
        secret = data.get("identity_secret")
        identity = ClientIdentity.from_payload(secret) if isinstance(secret, dict) else ClientIdentity()
        if not identity.kind or not identity.value:
            raise ImportError_("exported profile has no identity", kind="validation")
        profile.validation = ProfileSerializer.validate(profile, identity)
        return [
            ImportedItem(
                profile=profile,
                identity=identity,
                fingerprint=profile_fingerprint(profile.connection, identity, profile.address, profile.port, profile.flow),
                raw_format="cfpicker-export",
            )
        ]
    outbounds = data.get("outbounds")
    if outbounds is None:
        outbounds = [data] if data.get("protocol") else []
    if not isinstance(outbounds, list) or not outbounds:
        raise ImportError_("JSON has no outbounds", kind="format")
    items: list[ImportedItem] = []
    for outbound in outbounds:
        if not isinstance(outbound, dict):
            raise ImportError_("outbound must be an object", kind="format")
        protocol = str(outbound.get("protocol") or "").lower()
        if protocol in {"freedom", "blackhole", "dns"}:
            continue
        if protocol not in {"vless", "vmess", "trojan", "shadowsocks"}:
            raise ImportError_(f"unsupported outbound protocol {protocol!r}", kind="unsupported")
        settings = outbound.get("settings") if isinstance(outbound.get("settings"), dict) else {}
        address, port, identity = _identity_from_outbound(protocol, settings)
        if not address or not port:
            raise ImportError_("outbound has no address/port", kind="validation")
        stream = outbound.get("streamSettings")
        flow = _outbound_flow(protocol, settings)
        inbound = {
            "id": None,
            "remark": str(outbound.get("tag") or ""),
            "port": port,
            "protocol": protocol,
            "settings": json.dumps(
                {"clients": [{"id": identity.value, "password": identity.value, "method": identity.extra.get("method", ""), "flow": flow, "enable": True}]}
            ),
            "streamSettings": json.dumps(stream or {}),
        }
        item = _from_inbound(
            inbound,
            identity,
            address,
            port,
            name=str(outbound.get("tag") or "") or name,
            raw_format="xray-json",
            source=source,
        )
        item.profile.metadata.setdefault("outbound_extra", {
            key: value for key, value in outbound.items() if key not in {"protocol", "settings", "streamSettings", "tag", "mux"}
        })
        items.append(item)
    return items


def _outbound_flow(protocol: str, settings: dict[str, Any]) -> str:
    if protocol not in {"vless", "vmess"}:
        return ""
    vnext = settings.get("vnext") if isinstance(settings.get("vnext"), list) else []
    server = vnext[0] if vnext and isinstance(vnext[0], dict) else {}
    users = server.get("users") if isinstance(server.get("users"), list) else []
    user = users[0] if users and isinstance(users[0], dict) else {}
    return str(user.get("flow") or "")


def _identity_from_outbound(protocol: str, settings: dict[str, Any]) -> tuple[str, Any, ClientIdentity]:
    if protocol in {"vless", "vmess"}:
        vnext = settings.get("vnext") if isinstance(settings.get("vnext"), list) else []
        if not vnext or not isinstance(vnext[0], dict):
            raise ImportError_("outbound has no vnext entry", kind="validation")
        server = vnext[0]
        users = server.get("users") if isinstance(server.get("users"), list) else []
        user = users[0] if users and isinstance(users[0], dict) else {}
        return (
            str(server.get("address") or ""),
            server.get("port"),
            ClientIdentity(kind="uuid", value=str(user.get("id") or "")),
        )
    servers = settings.get("servers") if isinstance(settings.get("servers"), list) else []
    if not servers or not isinstance(servers[0], dict):
        raise ImportError_("outbound has no servers entry", kind="validation")
    server = servers[0]
    if protocol == "trojan":
        return (
            str(server.get("address") or ""),
            server.get("port"),
            ClientIdentity(kind="password", value=str(server.get("password") or "")),
        )
    return (
        str(server.get("address") or ""),
        server.get("port"),
        ClientIdentity(
            kind="password",
            value=str(server.get("password") or ""),
            extra={"method": str(server.get("method") or "")},
        ),
    )


def parse_manual(payload: dict[str, Any], *, source: ProfileSource | None = None) -> ImportedItem:
    """Create a profile from explicit fields (GUI form / future engine)."""
    try:
        address = str(payload.get("address") or "")
        port = int(payload.get("port") or 0)
        protocol = str(payload.get("protocol") or "").lower()
        identity_value = str(payload.get("identity") or payload.get("password") or payload.get("uuid") or "")
    except (TypeError, ValueError) as exc:
        raise ImportError_(f"invalid manual field: {exc}", kind="validation") from exc
    if not address or not port or not protocol or not identity_value:
        raise ImportError_("address, port, protocol and identity are required", kind="validation")
    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
    query = {
        "type": str(params.get("type") or payload.get("transport") or "tcp"),
        "security": str(params.get("security") or payload.get("security") or "none"),
        **{key: str(value) for key, value in params.items() if value is not None},
    }
    flow = str(payload.get("flow") or params.get("flow") or "")
    inbound = _inbound_from_uri(protocol, address, port, query, identity_value, flow)
    if protocol == "shadowsocks":
        method = str(payload.get("method") or "")
        identity = ClientIdentity(kind="password", value=identity_value, extra={"method": method})
        inbound["settings"] = json.dumps({"clients": [{"method": method, "password": identity_value, "enable": True}]})
    else:
        identity = ClientIdentity(kind="uuid" if protocol in {"vless", "vmess"} else "password", value=identity_value)
    return _from_inbound(
        inbound,
        identity,
        address,
        port,
        name=str(payload.get("name") or ""),
        raw_format="manual",
        source=source or ProfileSource(kind="manual", imported_from="manual", imported_at=now_iso()),
    )


FetchText = Callable[[str], str]


def fetch_subscription(url: str, *, timeout: float = 10.0) -> str:
    """Fetch a subscription without executing anything; http(s) only."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ImportError_("subscription URL must be http(s)", kind="unsupported")
    request = urllib.request.Request(url, headers={"User-Agent": "CloudflarePicker-Profiles/1", "Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_IMPORT_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ImportError_(f"subscription fetch failed: {type(exc).__name__}", kind="network") from exc
    if len(raw) > MAX_IMPORT_BYTES:
        raise ImportError_("subscription is too large", kind="limit")
    return raw.decode("utf-8", "replace")


class ProfileImporter:
    """Batch importer with per-item errors and duplicate detection."""

    def __init__(
        self,
        *,
        known_fingerprints: Iterable[str] | None = None,
        fetch_text: FetchText | None = None,
    ) -> None:
        self.known = set(known_fingerprints or ())
        self.fetch_text = fetch_text or fetch_subscription

    # ----------------------------------------------------------------- entry
    def import_text(self, text: str, *, source: ProfileSource | None = None) -> ImportResult:
        raw = (text or "").strip()
        if not raw:
            return ImportResult(failures=[ImportFailure(0, "text", "empty", "nothing to import")])
        if raw.startswith("{"):
            try:
                document = json.loads(raw)
            except ValueError as exc:
                return ImportResult(failures=[ImportFailure(0, "json", "format", f"invalid JSON: {exc}")])
            return self.import_json(document, source=source)
        return self.import_subscription_text(raw, source=source)

    def import_uris(self, uris: Iterable[str], *, source: ProfileSource | None = None) -> ImportResult:
        result = ImportResult()
        for index, uri in enumerate(uris):
            self._add(result, index, "uri", lambda u=uri: parse_uri(u, source=source))
        return result

    def import_subscription_text(self, text: str, *, source: ProfileSource | None = None) -> ImportResult:
        raw = (text or "").strip()
        if not raw:
            return ImportResult()
        if "://" not in raw:
            try:
                decoded = _b64decode(raw).decode("utf-8")
            except (ImportError_, UnicodeDecodeError):
                return ImportResult(
                    failures=[ImportFailure(0, "subscription", "format", "subscription is neither URI text nor base64")]
                )
            raw = decoded
        lines = [line.strip() for line in raw.splitlines() if line.strip() and not line.strip().startswith("#")]
        if len(lines) > MAX_IMPORT_ITEMS:
            return ImportResult(
                failures=[ImportFailure(0, "subscription", "limit", f"more than {MAX_IMPORT_ITEMS} entries")]
            )
        return self.import_uris(lines, source=source)

    def import_subscription_url(self, url: str, *, source: ProfileSource | None = None) -> ImportResult:
        try:
            text = self.fetch_text(url)
        except ImportError_ as exc:
            return ImportResult(failures=[ImportFailure(0, "subscription-url", exc.kind, str(exc))])
        result = self.import_subscription_text(text, source=source)
        for failure in result.failures:
            failure.source_format = "subscription-url"
        return result

    def import_json(self, document: dict[str, Any], *, source: ProfileSource | None = None) -> ImportResult:
        result = ImportResult()
        try:
            items = parse_json_document(document, source=source)
        except ImportError_ as exc:
            return ImportResult(failures=[ImportFailure(0, "json", exc.kind, str(exc))])
        for index, item in enumerate(items):
            self._accept(result, index, "json", item)
        return result

    def import_manual(self, payload: dict[str, Any], *, source: ProfileSource | None = None) -> ImportResult:
        result = ImportResult()
        self._add(result, 0, "manual", lambda: parse_manual(payload, source=source))
        return result

    # -------------------------------------------------------------- internals
    def _add(self, result: ImportResult, index: int, name: str, factory: Callable[[], ImportedItem]) -> None:
        try:
            item = factory()
        except ImportError_ as exc:
            result.failures.append(ImportFailure(index, name, exc.kind, str(exc)))
            return
        except Exception as exc:  # noqa: BLE001 - untrusted input never crashes a batch
            result.failures.append(ImportFailure(index, name, "internal", f"{type(exc).__name__}"))
            return
        self._accept(result, index, name, item)

    def _accept(self, result: ImportResult, index: int, name: str, item: ImportedItem) -> None:
        if item.fingerprint in self.known:
            result.duplicates.append({"index": index, "format": name, "fingerprint": item.fingerprint})
            return
        self.known.add(item.fingerprint)
        item.index = index
        result.items.append(item)


__all__ = [
    "ImportedItem",
    "ImportFailure",
    "ImportResult",
    "ProfileImporter",
    "fetch_subscription",
    "parse_json_document",
    "parse_manual",
    "parse_uri",
]
