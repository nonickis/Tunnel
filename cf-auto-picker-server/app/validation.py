"""Input validation shared by the API."""

from __future__ import annotations

import ipaddress
from typing import Any

MAX_LATENCY_MS = 120000.0


def parse_ip(value: Any) -> str | None:
    """Return a canonical global IPv4 address, or ``None``."""
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if ip.version != 4 or not ip.is_global:
        return None
    return str(ip)


def parse_latency(value: Any) -> float | None:
    try:
        latency = float(value)
    except (TypeError, ValueError):
        return None
    if not 0 < latency <= MAX_LATENCY_MS:
        return None
    return latency
