"""Read-only, version-tolerant 3x-ui adapter.

The agent never writes clients, inbounds or database files.  It talks to the
panel API through a fixed GET client and normalises the two common response
shapes.  If the API is unavailable the caller receives an explicit error and no
credentials or raw configuration are returned.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .connections import (
    CapabilityReport,
    ConnectionSpec,
    UnsupportedConnection,
    capabilities_from_inbounds,
    client_flow,
    parse_inbound,
    share_uri,
)

#: Capabilities are declared per panel version range instead of scattering
#: version checks through the adapter.  ``supported=False`` means the adapter is
#: reading a panel generation it has not been verified against: reads still run
#: through the tolerant parser, but callers must treat the data as unverified.
XUI_CAPABILITY_RANGES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "3.0.0",
        (
            "panel_api_inbounds",
            "client_list",
            "client_uuid",
            "client_enable",
            "client_expiry",
            "traffic_limit",
            "inbound_statistics",
        ),
    ),
)

_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass(frozen=True)
class XUICapabilities:
    version: str
    known: bool
    supported: bool
    capabilities: tuple[str, ...]
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["capabilities"] = list(self.capabilities)
        return data


def parse_version(value: str) -> tuple[int, ...] | None:
    matched = _VERSION_RE.search(str(value or ""))
    if not matched:
        return None
    return tuple(int(part) for part in matched.groups() if part is not None)


def capabilities_for(version: str) -> XUICapabilities:
    """Return the capability set for a panel version string.

    An empty or unparsable version is explicitly *unknown*: the adapter never
    claims support it has not confirmed.
    """
    parsed = parse_version(version)
    if parsed is None:
        return XUICapabilities(str(version or ""), False, False, (), "unknown version")
    best: tuple[tuple[int, ...], tuple[str, ...]] | None = None
    for minimum, capabilities in XUI_CAPABILITY_RANGES:
        floor = parse_version(minimum) or ()
        if parsed[: len(floor)] >= floor:
            best = (floor, capabilities)
    if best is None:
        return XUICapabilities(str(version), True, False, (), "version is below the supported range")
    return XUICapabilities(str(version), True, True, best[1], "")


class XUIError(RuntimeError):
    def __init__(self, message: str, kind: str = "api") -> None:
        super().__init__(message)
        self.kind = kind


def _read_token(path: Path | None) -> str:
    if path is None:
        return ""
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise XUIError("cannot read 3x-ui token file", "token") from exc


def _loopback(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.hostname in {"127.0.0.1", "::1", "localhost"}


class XUIAdapter:
    def __init__(
        self,
        base_url: str,
        token_file: Path | None = None,
        *,
        token: str = "",
        timeout: float = 6.0,
        fetcher: Any = None,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise XUIError("invalid 3x-ui base URL", "config")
        if parsed.scheme == "http" and not _loopback(base_url):
            raise XUIError("plain HTTP 3x-ui endpoint must be loopback", "config")
        self.base_url = base_url.rstrip("/")
        self.token_file = token_file
        self._token = token
        self.timeout = timeout
        self.fetcher = fetcher

    def _get(self, path: str) -> Any:
        if self.fetcher is not None:
            return self.fetcher(path)
        token = self._token or _read_token(self.token_file)
        if not token:
            raise XUIError("3x-ui token is not configured", "token")
        request = urllib.request.Request(
            self.base_url + path,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "User-Agent": "cloudflare-picker-agent/1.1",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                data = response.read(2 * 1024 * 1024 + 1)
                if len(data) > 2 * 1024 * 1024:
                    raise XUIError("3x-ui response is too large", "format")
                return json.loads(data.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in {401, 403}:
                raise XUIError("3x-ui rejected the token", "auth") from None
            raise XUIError(f"3x-ui HTTP {exc.code}", "http") from None
        except (urllib.error.URLError, TimeoutError) as exc:
            raise XUIError(f"3x-ui unavailable: {type(exc).__name__}", "network") from None
        except ValueError:
            raise XUIError("3x-ui returned non-JSON", "format") from None

    @staticmethod
    def _version(payload: Any) -> str:
        if isinstance(payload, dict):
            for key in ("version", "xuiVersion", "panelVersion"):
                if payload.get(key):
                    return str(payload[key])
            obj = payload.get("obj")
            if isinstance(obj, dict):
                for key in ("version", "xuiVersion"):
                    if obj.get(key):
                        return str(obj[key])
        return ""

    @staticmethod
    def _inbounds(payload: Any) -> list[dict[str, Any]]:
        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
        if isinstance(payload, dict):
            obj = payload.get("obj", payload)
            if isinstance(obj, list):
                return [item for item in obj if isinstance(item, dict)]
            if isinstance(obj, dict):
                for key in ("inbounds", "items", "rows"):
                    if isinstance(obj.get(key), list):
                        return [item for item in obj[key] if isinstance(item, dict)]
        return []

    @staticmethod
    def _settings(inbound: dict[str, Any]) -> dict[str, Any]:
        value = inbound.get("settings")
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                return {}
        return value if isinstance(value, dict) else {}

    @staticmethod
    def _stream(inbound: dict[str, Any]) -> dict[str, Any]:
        value = inbound.get("streamSettings")
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                return {}
        return value if isinstance(value, dict) else {}

    def capabilities(self) -> XUICapabilities:
        try:
            payload = self._get("/panel/api/inbounds/list")
        except XUIError:
            return capabilities_for("")
        return capabilities_for(self._version(payload))

    def status(self) -> dict[str, Any]:
        try:
            payload = self._get("/panel/api/inbounds/list")
            inbounds = self._inbounds(payload)
            version = self._version(payload)
            server = self._server_status()
            return {
                "available": True,
                "version": version,
                "panel_version": self._panel_version(server) or version,
                "xray_version": self._xray_version(server),
                "inbound_count": len(inbounds),
                "capabilities": capabilities_for(version).to_dict(),
                "error": "",
            }
        except XUIError as exc:
            return {
                "available": False,
                "version": "",
                "panel_version": "",
                "xray_version": "",
                "inbound_count": 0,
                "capabilities": capabilities_for("").to_dict(),
                "error": str(exc),
                "error_kind": exc.kind,
            }

    def _server_status(self) -> dict[str, Any]:
        """``/panel/api/server/status`` is optional: older panels may not have it."""
        try:
            payload = self._get("/panel/api/server/status")
        except XUIError:
            return {}
        if isinstance(payload, dict):
            obj = payload.get("obj")
            return obj if isinstance(obj, dict) else payload
        return {}

    @staticmethod
    def _xray_version(server: dict[str, Any]) -> str:
        xray = server.get("xray") if isinstance(server.get("xray"), dict) else {}
        for value in (xray.get("version"), server.get("xrayVersion")):
            if value:
                return str(value)
        return ""

    @staticmethod
    def _panel_version(server: dict[str, Any]) -> str:
        for key in ("panelVersion", "version", "xuiVersion"):
            if server.get(key):
                return str(server[key])
        return ""

    def inbounds(self) -> list[dict[str, Any]]:
        payload = self._get("/panel/api/inbounds/list")
        result = []
        for inbound in self._inbounds(payload):
            stream = self._stream(inbound)
            settings = self._settings(inbound)
            clients = settings.get("clients") if isinstance(settings.get("clients"), list) else []
            spec = parse_inbound(inbound)
            result.append(
                {
                    "inbound_id": inbound.get("id"),
                    "remark": str(inbound.get("remark") or inbound.get("tag") or ""),
                    "protocol": str(inbound.get("protocol") or ""),
                    "port": inbound.get("port"),
                    "enabled": bool(inbound.get("enable", inbound.get("enabled", True))),
                    "network": str(stream.get("network") or stream.get("type") or ""),
                    "security": str(stream.get("security") or ""),
                    "transport": str(stream.get("network") or ""),
                    "client_count": len(clients),
                    # Lossless view for the client-profile layer (№21.12.9).
                    "connection": spec.to_dict(),
                    "supported": spec.supported,
                    "complete": spec.complete,
                }
            )
        return result

    def connections(self, *, include_uri: bool = False) -> list[dict[str, Any]]:
        """Normalised connection specs, optionally with a per-inbound URI.

        A URI is only produced when a client id and an address are available;
        otherwise the spec is returned with ``uri_error`` and no fallback.
        """
        payload = self._get("/panel/api/inbounds/list")
        result: list[dict[str, Any]] = []
        for inbound in self._inbounds(payload):
            spec = parse_inbound(inbound)
            row: dict[str, Any] = {
                "inbound_id": spec.inbound_id,
                "connection": spec.to_dict(),
                "flow": client_flow(self._settings(inbound)),
            }
            if include_uri:
                clients = self._settings(inbound).get("clients")
                enabled = [c for c in (clients or []) if isinstance(c, dict) and c.get("enable", True)]
                client_id = ""
                if enabled:
                    client_id = str(
                        enabled[0].get("id")
                        or enabled[0].get("password")
                        or enabled[0].get("uuid")
                        or ""
                    )
                try:
                    row["uri"] = share_uri(
                        spec,
                        client_id,
                        str(inbound.get("shareAddr") or inbound.get("listen") or ""),
                        remark=spec.remark,
                        flow=row["flow"],
                    )
                except UnsupportedConnection as exc:
                    row["uri_error"] = exc.as_dict()
            result.append(row)
        return result

    def connection_capabilities(self) -> dict[str, Any]:
        """Observed protocols/transports/security for *this* installation."""
        errors: list[str] = []
        try:
            payload = self._get("/panel/api/inbounds/list")
        except XUIError as exc:
            return {
                "available": False,
                "error": str(exc),
                "error_kind": exc.kind,
                "capabilities": CapabilityReport(errors=[str(exc)]).to_dict(),
            }
        inbounds = self._inbounds(payload)
        server = self._server_status()
        report = capabilities_from_inbounds(
            inbounds,
            xray_version=self._xray_version(server),
            panel_version=self._panel_version(server) or self._version(payload),
            errors=errors,
        )
        return {
            "available": True,
            "xray_version": report.xray_version,
            "panel_version": report.panel_version,
            "capabilities": report.to_dict(),
        }

    def clients(self) -> list[dict[str, Any]]:
        payload = self._get("/panel/api/inbounds/list")
        result: list[dict[str, Any]] = []
        for inbound in self._inbounds(payload):
            settings = self._settings(inbound)
            clients = settings.get("clients")
            if not isinstance(clients, list):
                clients = []
            for client in clients:
                if not isinstance(client, dict):
                    continue
                uuid = str(client.get("id") or client.get("uuid") or client.get("password") or "")
                result.append(
                    {
                        "client_id": str(client.get("email") or uuid or "client"),
                        "label": str(client.get("email") or client.get("comment") or ""),
                        "uuid": uuid,
                        "enabled": bool(client.get("enable", True)),
                        "created_at": client.get("created_at") or client.get("createdAt") or "",
                        "expiry": client.get("expiryTime") or client.get("expiry") or "",
                        "traffic_limit": client.get("totalGB"),
                        "subscription_id": str(client.get("subId") or ""),
                        "inbound_id": inbound.get("id"),
                        "inbound_remark": str(inbound.get("remark") or ""),
                        "protocol": str(inbound.get("protocol") or ""),
                    }
                )
        return result


__all__ = [
    "CapabilityReport",
    "ConnectionSpec",
    "UnsupportedConnection",
    "XUI_CAPABILITY_RANGES",
    "XUIAdapter",
    "XUICapabilities",
    "XUIError",
    "capabilities_for",
    "parse_version",
]
