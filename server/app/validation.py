"""Shared validation helpers for untrusted client input."""

from __future__ import annotations

import ipaddress


def validate_public_ip(value: str) -> str:
    """Accept only a public, global IPv4 address.

    Rejects private ranges, loopback, multicast, link-local, IPv6 and anything
    that is not a literal address, so an upload cannot be used to probe the
    server's own network through the subscription.
    """
    address = ipaddress.ip_address(str(value).strip())
    if address.version != 4:
        raise ValueError("only IPv4 is supported")
    if not address.is_global:
        raise ValueError("address is not public")
    return str(address)
