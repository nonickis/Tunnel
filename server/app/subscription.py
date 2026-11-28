"""Personal VLESS subscription generation.

Only Cloudflare edge addresses from the requesting user's own pool are used;
the VPS origin address never appears here.  The user UUID is the only secret in
the output and is the caller's own.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import quote, urlencode

from .config import Settings


@dataclass(frozen=True)
class TransportSpec:
    name: str
    port: int
    sni: str
    alpn: tuple[str, ...]
    path: str
    host: str | None = None
    mode: str | None = None
    xpadding_bytes: str | None = None


def specs(settings: Settings) -> dict[str, TransportSpec]:
    xhttp = TransportSpec(
        name="xhttp",
        port=settings.xhttp_port,
        sni=settings.sni,
        alpn=("h2", "http/1.1"),
        path=settings.xhttp_path,
        mode=settings.xhttp_mode,
        xpadding_bytes=settings.xpadding_bytes,
    )
    ws = TransportSpec(
        name="ws",
        port=settings.ws_port,
        sni=settings.sni,
        alpn=("http/1.1",),
        path=settings.ws_path,
        host=settings.ws_host or settings.sni,
    )
    return {"xhttp": xhttp, "ws": ws}


def build_uri(
    uuid: str,
    ip: str,
    spec: TransportSpec,
    node_name: str,
) -> str:
    params: dict[str, str] = {
        "encryption": "none",
        "security": "tls",
        "sni": spec.sni,
        "alpn": ",".join(spec.alpn),
        "type": spec.name,
        "path": spec.path,
        "fp": "chrome",
    }
    if spec.host:
        params["host"] = spec.host
    if spec.name == "xhttp":
        params["mode"] = spec.mode or "auto"
        if spec.xpadding_bytes:
            params["xPaddingBytes"] = spec.xpadding_bytes
    query = urlencode(params, quote_via=quote, safe="")
    return (
        f"vless://{uuid}@{ip}:{spec.port}?{query}"
        f"#{quote(node_name, safe='')}"
    )


def select_nodes(
    nodes: Iterable[dict[str, Any]],
    sub_settings: dict[str, Any],
    specs_map: dict[str, TransportSpec],
) -> dict[str, list[dict[str, Any]]]:
    enabled = {
        "xhttp": bool(sub_settings.get("include_xhttp", 1)),
        "ws": bool(sub_settings.get("include_ws", 1)),
    }
    grouped: dict[str, list[dict[str, Any]]] = {"xhttp": [], "ws": []}
    for node in nodes:
        name = node.get("transport")
        if name not in grouped or not enabled[name]:
            continue
        grouped[name].append(node)
    for items in grouped.values():
        items.sort(key=lambda n: n.get("latency_ms") if n.get("latency_ms") is not None else 1e9)
    return {k: v for k, v in grouped.items() if v or enabled[k]}


def build_subscription(
    user: dict[str, Any],
    nodes: Iterable[dict[str, Any]],
    sub_settings: dict[str, Any],
    settings: Settings,
) -> tuple[str, list[dict[str, Any]]]:
    """Return (plaintext URI list, node list used)."""
    specs_map = specs(settings)
    grouped = select_nodes(nodes, sub_settings, specs_map)
    template = str(sub_settings.get("name_template") or "CF-{transport}-{index}")
    uris: list[str] = []
    used: list[dict[str, Any]] = []
    for transport, items in grouped.items():
        spec = specs_map[transport]
        for index, node in enumerate(items, 1):
            name = (
                template.replace("{transport}", transport)
                .replace("{index}", str(index))
                .replace("{colo}", str(node.get("colo") or "cf"))
            )
            uris.append(build_uri(user["vless_uuid"], node["ip"], spec, name))
            used.append(
                {
                    "transport": transport,
                    "ip": node["ip"],
                    "port": spec.port,
                    "latency_ms": node.get("latency_ms"),
                }
            )
    return "\n".join(uris), used


def encode_subscription(uris: str) -> str:
    return base64.b64encode(uris.encode("utf-8")).decode("ascii")
