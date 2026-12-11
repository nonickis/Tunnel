"""Ownership of the single agent installation on a physical VPS.

The agent uses one fixed systemd unit, one config path, one data dir and one
loopback port.  That makes an installation a per-host singleton: two server
cards pointing at the same endpoint cannot both own it.  The owner is recorded
on the host itself (``owner.json`` next to the config), so the rule survives a
lost local registry, a reinstall or a different desktop.

A duplicate profile is still allowed as a *card*, but it may not rewrite the
agent config of the owner card.  ``takeover`` is the only explicit way to move
an installation to another card.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .errors import AgentOwnershipError
from .models import now_iso
from .ssh import SSHConnection, quote_argument

OWNER_PATH = "/etc/cloudflare-picker-agent/owner.json"
SCHEMA_VERSION = 1


@dataclass(frozen=True)
class AgentOwnership:
    server_id: str
    server_name: str = ""
    endpoint: str = ""
    service_name: str = "cloudflare-picker-agent"
    config_path: str = "/etc/cloudflare-picker-agent/config.json"
    install_dir: str = "/opt/cloudflare-picker-agent"
    port: int = 8765
    claimed_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "server_id": self.server_id,
            "server_name": self.server_name,
            "endpoint": self.endpoint,
            "service_name": self.service_name,
            "config_path": self.config_path,
            "install_dir": self.install_dir,
            "port": int(self.port),
            "claimed_at": self.claimed_at or now_iso(),
        }

    def to_public(self) -> dict[str, Any]:
        """Owner metadata must never include tokens or config contents."""
        return self.to_dict()


def parse_ownership(text: str) -> AgentOwnership | None:
    """Parse the host marker; blank/invalid content means "unclaimed"."""
    raw = (text or "").strip()
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    server_id = str(data.get("server_id") or "").strip()
    if not server_id or not server_id.isalnum():
        return None
    try:
        port = int(data.get("port") or 8765)
    except (TypeError, ValueError):
        port = 8765
    return AgentOwnership(
        server_id=server_id,
        server_name=str(data.get("server_name") or ""),
        endpoint=str(data.get("endpoint") or ""),
        service_name=str(data.get("service_name") or "cloudflare-picker-agent"),
        config_path=str(
            data.get("config_path") or "/etc/cloudflare-picker-agent/config.json"
        ),
        install_dir=str(data.get("install_dir") or "/opt/cloudflare-picker-agent"),
        port=port,
        claimed_at=str(data.get("claimed_at") or ""),
    )


def read_ownership(connection: SSHConnection) -> AgentOwnership | None:
    """Read the marker over SSH. A missing file means the host is unclaimed."""
    result = connection.execute_command(
        f"cat {quote_argument(OWNER_PATH)}", timeout=15.0
    )
    if result.exit_status != 0:
        return None
    return parse_ownership(result.stdout)


def assert_owner(
    ownership: AgentOwnership | None,
    server_id: str,
    *,
    takeover: bool = False,
) -> None:
    """Refuse a foreign owner unless the caller explicitly takes over."""
    if ownership is None:
        return
    if ownership.server_id == server_id:
        return
    if takeover:
        return
    raise AgentOwnershipError(ownership, server_id)


def ownership_conflict(
    ownership: AgentOwnership | None, server_id: str
) -> AgentOwnership | None:
    """Return the foreign owner when this card does not own the install."""
    if ownership is None or ownership.server_id == server_id:
        return None
    return ownership


__all__ = [
    "OWNER_PATH",
    "SCHEMA_VERSION",
    "AgentOwnership",
    "assert_owner",
    "ownership_conflict",
    "parse_ownership",
    "read_ownership",
]
