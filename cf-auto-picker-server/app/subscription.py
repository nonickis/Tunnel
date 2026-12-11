"""VLESS subscription generation.

The URI layout is the one the production server emits (and every client
already has in its profile list): same ports, same paths, same ``extra``
value for XHTTP.  Everything deployment-specific comes from ``Settings``.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlencode

from .config import Settings


@dataclass(frozen=True)
class TransportSpec:
    name: str
    port: int
    path: str
    alpn: str
    host: str | None = None
    mode: str | None = None
    xpadding_bytes: str | None = None
    prefix: str = "CF"


def specs(settings: Settings) -> dict[str, TransportSpec]:
    xhttp = TransportSpec(
        name="xhttp",
        port=settings.xhttp_port,
        path=settings.xhttp_path,
        alpn="h2,http/1.1",
        mode=settings.xhttp_mode,
        xpadding_bytes=settings.xpadding_bytes,
        prefix="CF-XHTTP",
    )
    ws = TransportSpec(
        name="ws",
        port=settings.ws_port,
        path=settings.ws_path,
        alpn="http/1.1",
        host=settings.ws_host or settings.sni,
        prefix="CF-WS",
    )
    return {"xhttp": xhttp, "ws": ws}


def make_uri(uuid: str, ip: str, spec: TransportSpec, slot: int, settings: Settings) -> str:
    if spec.name == "xhttp":
        params: dict[str, str] = {
            "encryption": "none",
            "security": "tls",
            "sni": settings.sni,
            "alpn": spec.alpn,
            "type": "xhttp",
            "path": spec.path,
            "mode": spec.mode or "auto",
            "extra": json.dumps(
                {"mode": spec.mode or "auto", "xPaddingBytes": spec.xpadding_bytes or "100-1000"},
                separators=(",", ":"),
            ),
        }
    else:
        params = {
            "encryption": "none",
            "security": "tls",
            "sni": settings.sni,
            "alpn": spec.alpn,
            "type": "ws",
            "host": spec.host or settings.sni,
            "path": spec.path,
        }
    name = f"{spec.prefix}-{slot:02d}"
    return f"vless://{uuid}@{ip}:{spec.port}?{urlencode(params)}#{name}"


def build_lines(
    uuid: str,
    nodes: Iterable[dict[str, Any]],
    settings: Settings,
) -> list[str]:
    specs_map = specs(settings)
    grouped: dict[str, list[dict[str, Any]]] = {"xhttp": [], "ws": []}
    for node in nodes:
        transport = node.get("transport")
        if transport in grouped:
            grouped[transport].append(node)
    lines: list[str] = []
    for transport in ("xhttp", "ws"):
        items = sorted(grouped[transport], key=lambda n: (n.get("slot") or 0))
        spec = specs_map[transport]
        for index, node in enumerate(items, start=1):
            # Production names the node after its stored slot.  A pool is always
            # written 1..n, but keeping the stored slot means a hand-edited or
            # partially restored database still yields the same profile names.
            slot = node.get("slot")
            if not isinstance(slot, int) or slot < 1:
                slot = index
            lines.append(make_uri(uuid, node["ip"], spec, slot, settings))
    return lines


def encode(lines: list[str]) -> str:
    return base64.b64encode("\n".join(lines).encode("utf-8")).decode("ascii")
