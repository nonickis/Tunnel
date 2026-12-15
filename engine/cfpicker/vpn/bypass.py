"""Keep the engine's own hop outside the tunnel (no recursive routing).

The datapath is ``application -> TUN -> hev -> SOCKS5 -> Xray -> VPS``.  The
last leg is the one that breaks first: as soon as half-default routes point at
the Wintun adapter, Xray's TCP connection to the VPS is captured by the tunnel
as well, so the packet that should leave through the physical NIC is fed back
into the very tunnel it is supposed to build.

This module answers the three questions that have to be answered *before* the
routes are installed, and answers them without changing anything:

* which addresses does the endpoint really have (literal or DNS, v4 and v6);
* which physical interface and gateway would reach those addresses right now;
* is a ``/32`` bypass route for each of them valid, or does it point back into
  the tunnel (recursion), into a removed adapter, or at a gateway that is not
  on-link for that interface.

Everything here is read-only.  The routes themselves are added and removed by
:class:`~.windows.WindowsPlatformAdapter`, which journals each change.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable

from .platform import RouteSpec, covers_all_ipv4
from .quiet import no_window

DEFAULT_BYPASS_METRIC = 1


def _route_tool() -> str:
    return shutil.which("route") or str(
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "route.exe"
    )


def _run(command: list[str], timeout: float = 10.0) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            check=False,
            creationflags=no_window(),
        )
    except (OSError, subprocess.SubprocessError):
        return -1, ""
    raw = (completed.stdout or b"") + (completed.stderr or b"")
    for encoding in ("mbcs", "utf-8", "latin-1"):
        try:
            return int(completed.returncode), raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return int(completed.returncode), raw.decode("latin-1", "replace")


# ------------------------------------------------------------------- resolving


@dataclass(frozen=True)
class EndpointResolution:
    """Addresses the engine will actually dial for one profile."""

    host: str = ""
    port: int = 0
    ipv4: tuple[str, ...] = ()
    ipv6: tuple[str, ...] = ()
    source: str = ""  # "literal" | "dns" | "unresolved"
    error: str = ""

    @property
    def resolved(self) -> bool:
        return bool(self.ipv4 or self.ipv6)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "ipv4": list(self.ipv4),
            "ipv6": list(self.ipv6),
            "source": self.source,
            "resolved": self.resolved,
            "error": self.error,
        }


def _literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(host).strip())
    except ValueError:
        return None


def resolve_endpoint(host: str, port: int = 0, *, timeout: float = 5.0) -> EndpointResolution:
    """Resolve the endpoint without touching the system configuration.

    ``getaddrinfo`` is used instead of ``gethostbyname`` because the tunnel has
    to be told about **every** address (a hostname behind several A records
    rotates, and one un-bypassed address is an instant loop).
    """
    host = str(host or "").strip()
    if not host:
        return EndpointResolution(source="unresolved", error="the profile has no endpoint address")
    literal = _literal(host)
    if literal is not None:
        bucket = (str(literal),) if literal.version == 4 else ()
        v6 = (str(literal),) if literal.version == 6 else ()
        return EndpointResolution(host=host, port=int(port), ipv4=bucket, ipv6=v6, source="literal")
    previous = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        rows = socket.getaddrinfo(host, int(port) or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        return EndpointResolution(host=host, port=int(port), source="unresolved", error=str(exc))
    finally:
        socket.setdefaulttimeout(previous)
    v4: list[str] = []
    v6: list[str] = []
    for family, _, _, _, sockaddr in rows:
        address = str(sockaddr[0])
        target = v4 if family == socket.AF_INET else v6 if family == socket.AF_INET6 else None
        if target is not None and address not in target:
            target.append(address)
    return EndpointResolution(
        host=host,
        port=int(port),
        ipv4=tuple(v4),
        ipv6=tuple(v6),
        source="dns" if (v4 or v6) else "unresolved",
        error="" if (v4 or v6) else "DNS returned no address",
    )


# ------------------------------------------------------------ physical egress


@dataclass(frozen=True)
class PhysicalEgress:
    """Where traffic to one address leaves the machine today."""

    address: str = ""
    local_address: str = ""
    interface_name: str = ""
    interface_index: int = 0
    gateway: str = ""
    metric: int = 0
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "local_address": self.local_address,
            "interface": self.interface_name,
            "interface_index": self.interface_index,
            "gateway": self.gateway,
            "metric": self.metric,
            "source": self.source,
        }


TUNNEL_MARKERS = (
    "cfpicker",
    "wintun",
    "tun",
    "tap",
    "vpn",
    "socks",
    "wireguard",
    "tailscale",
    "zerotier",
    "openvpn",
    "clash",
    "sing-box",
    "singbox",
)


def _is_tunnel(adapter: dict[str, Any]) -> bool:
    """Recognise a VPN/tunnel adapter by name or driver description.

    ``sing-tun Tunnel`` (v2RayTun) and ``wintun``/``tap-*`` are all covered; the
    list is only a fast hint -- :func:`foreign_tunnels` also treats an adapter
    whose routes cover the whole IPv4 space as a tunnel, whatever it is called.
    """
    text = f"{adapter.get('name') or ''} {adapter.get('description') or ''}".lower()
    return any(marker in text for marker in TUNNEL_MARKERS)


def local_address_for(address: str) -> str:
    """Source address the stack would use for ``address`` (no packet is sent)."""
    family = socket.AF_INET6 if ":" in str(address) else socket.AF_INET
    probe = socket.socket(family, socket.SOCK_DGRAM)
    try:
        probe.connect((str(address), 9))
        return str(probe.getsockname()[0])
    except OSError:
        return ""
    finally:
        probe.close()


def gateway_for(local_address: str) -> tuple[str, int]:
    """Default gateway (and metric) of the interface that owns ``local_address``."""
    _, text = _run([_route_tool(), "print", "-4", "0.0.0.0"])
    best: tuple[str, int] | None = None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] != "0.0.0.0" or parts[1] != "0.0.0.0":
            continue
        gateway, interface = parts[2], parts[3]
        if local_address and interface != local_address:
            continue
        try:
            metric = int(parts[-1])
        except ValueError:
            continue
        if best is None or metric < best[1]:
            best = (gateway, metric)
    return best if best else ("", 0)


def find_egress(address: str, *, adapters: Iterable[dict[str, Any]] | None = None) -> PhysicalEgress:
    """Resolve which physical adapter (and gateway) reaches ``address``.

    ``adapters`` is injectable so the whole decision can be unit-tested on any
    platform without a NIC.
    """
    if adapters is None:
        from . import netif

        adapters = netif.windows_adapters()
    adapters = list(adapters)
    local = local_address_for(address)
    if local:
        for adapter in adapters:
            if local not in tuple(adapter.get("addresses") or ()):
                continue
            other_tunnel = _is_tunnel(adapter)
            gateway, metric = gateway_for(local)
            if other_tunnel and not gateway:
                # Another VPN owns the default route and has no on-link next
                # hop of its own; there is nothing safe to bind here.
                continue
            if other_tunnel:
                return PhysicalEgress(
                    address=address,
                    local_address=local,
                    interface_name=str(adapter.get("name") or ""),
                    interface_index=int(adapter.get("index") or 0),
                    gateway=gateway,
                    metric=metric,
                    source="other-tunnel",
                )
            if not _is_tunnel(adapter):
                return PhysicalEgress(
                    address=address,
                    local_address=local,
                    interface_name=str(adapter.get("name") or ""),
                    interface_index=int(adapter.get("index") or 0),
                    gateway=gateway,
                    metric=metric,
                    source="source-address",
                )
    # Fall back to the first up, non-tunnel adapter that has an IPv4 address.
    for adapter in adapters:
        if _is_tunnel(adapter) or int(adapter.get("oper_status") or 0) != 1:
            continue
        for candidate in tuple(adapter.get("addresses") or ()):
            if ":" in candidate or candidate.startswith(("127.", "169.254.")):
                continue
            gateway, metric = gateway_for(candidate)
            return PhysicalEgress(
                address=address,
                local_address=candidate,
                interface_name=str(adapter.get("name") or ""),
                interface_index=int(adapter.get("index") or 0),
                gateway=gateway,
                metric=metric,
                source="adapter-scan",
            )
    return PhysicalEgress(address=address, source="unresolved")


# --------------------------------------------------------------------- routing


@dataclass(frozen=True)
class ForeignTunnel:
    """Another VPN client's tunnel adapter, as seen right now."""

    name: str = ""
    description: str = ""
    interface_index: int = 0
    addresses: tuple[str, ...] = ()
    default_routes: tuple[str, ...] = ()
    metric: int = 0
    up: bool = False
    #: Whether its own routes together capture every IPv4 destination.
    covers_all_ipv4: bool = False
    route_count: int = 0

    @property
    def active(self) -> bool:
        return bool(self.up or self.default_routes or self.covers_all_ipv4)

    def describe(self) -> str:
        name = self.name or self.description or "tunnel"
        if self.covers_all_ipv4:
            return f"{name} (all-IPv4 split routes, {self.route_count} rows)"
        if self.default_routes:
            return f"{name} ({self.default_routes[0]} metric {self.metric})"
        if self.route_count:
            return f"{name} (up, {self.route_count} IPv4 routes)"
        return f"{name} (up)"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "interface_index": self.interface_index,
            "addresses": list(self.addresses),
            "default_routes": list(self.default_routes),
            "metric": self.metric,
            "up": self.up,
            "covers_all_ipv4": self.covers_all_ipv4,
            "route_count": self.route_count,
        }


@dataclass(frozen=True)
class BypassPlan:
    """The ``/32`` routes that keep the endpoint outside the tunnel."""

    routes: tuple[RouteSpec, ...] = ()
    egress: tuple[PhysicalEgress, ...] = ()
    unsupported: tuple[str, ...] = ()
    problems: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    foreign_tunnels: tuple[ForeignTunnel, ...] = ()
    #: ``"third_party_vpn_active"`` when a foreign tunnel blocked the plan.
    blocked_by: str = ""

    @property
    def ok(self) -> bool:
        return not self.problems

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "routes": [route.to_dict() for route in self.routes],
            "egress": [item.to_dict() for item in self.egress],
            "unsupported": list(self.unsupported),
            "problems": list(self.problems),
            "notes": list(self.notes),
            "foreign_tunnels": [item.to_dict() for item in self.foreign_tunnels],
            "blocked_by": self.blocked_by,
        }


def _same_network(address: str, tun_address: str, tun_prefix: int) -> bool:
    try:
        network = ipaddress.ip_network(f"{tun_address}/{int(tun_prefix)}", strict=False)
        return ipaddress.ip_address(address) in network
    except ValueError:
        return False


def plan_bypass(
    resolution: EndpointResolution,
    *,
    tun_name: str = "",
    tun_address: str = "",
    tun_prefix: int = 24,
    metric: int = DEFAULT_BYPASS_METRIC,
    adapters: Iterable[dict[str, Any]] | None = None,
    egress_resolver: Any = None,
    fallback_gateway: str = "",
    fallback_interface: str = "",
    fallback_interface_index: int = 0,
    allow_foreign_tunnel: bool = False,
    route_text: str | None = None,
) -> BypassPlan:
    """Build (but do not install) one ``/32`` route per endpoint address.

    ``egress_resolver`` defaults to :func:`find_egress`; tests inject a fake.
    A third-party VPN that is up (or holds a default-ish route) blocks the plan
    with ``blocked_by="third_party_vpn"``: installing ``/1`` routes next to it
    either overrides its routing or silently loses to its lower metric.
    """
    resolver = egress_resolver or find_egress
    routes: list[RouteSpec] = []
    egress: list[PhysicalEgress] = []
    unsupported: list[str] = []
    problems: list[str] = []
    notes: list[str] = []
    blocked_by = ""

    if not resolution.resolved:
        problems.append(
            resolution.error or f"the endpoint {resolution.host!r} did not resolve to any address"
        )
        return BypassPlan(problems=tuple(problems))

    # A simulated resolver means a simulated environment: tests inject the
    # egress decision and must not be influenced by the live NIC list.  Any
    # real call (no injected resolver) scans the machine read-only.
    simulated = egress_resolver is not None and adapters is None
    foreign = (
        ()
        if simulated
        else foreign_tunnels(adapters=adapters, text=route_text)
    )
    if foreign and not allow_foreign_tunnel:
        described = ", ".join(item.describe() for item in foreign)
        blocked_by = "third_party_vpn_active"
        problems.append(
            "another VPN tunnel is active ("
            + described
            + "): full-tunnel /1 routes would override its routing or silently lose to "
            "its lower metric; disconnect it first, or plan with "
            "allow_foreign_tunnel=True on purpose"
        )
        return BypassPlan(
            problems=tuple(problems), foreign_tunnels=foreign, blocked_by=blocked_by
        )

    for address in resolution.ipv6:
        # There is no IPv6 tunnel in this build; saying so is the honest answer.
        unsupported.append(address)
    if resolution.ipv6:
        notes.append(
            "IPv6 endpoint addresses are reported but not bypassed: the tunnel is IPv4-only"
        )

    for address in resolution.ipv4:
        if tun_name and _same_network(address, tun_address or "198.18.0.1", tun_prefix):
            problems.append(
                f"{address} is inside the tunnel subnet {tun_address}/{tun_prefix}: routing it "
                "through the tunnel would be recursive"
            )
            continue
        candidate = resolver(address) if egress_resolver else resolver(address, adapters=adapters)
        if fallback_gateway and not candidate.gateway:
            # ``plan(gateway=...)`` and the adapter's own discovery are both
            # valid sources for the next hop; the caller's answer wins.
            candidate = replace(candidate, gateway=fallback_gateway)
        if fallback_interface_index and not candidate.interface_index:
            candidate = replace(
                candidate,
                interface_index=int(fallback_interface_index),
                interface_name=candidate.interface_name or fallback_interface,
            )
        egress.append(candidate)
        if candidate.source == "other-tunnel":
            if not allow_foreign_tunnel:
                # Chaining would put the endpoint /32 into the other tunnel: our
                # traffic then depends on a VPN the user did not ask us to touch.
                blocked_by = blocked_by or "third_party_vpn_active"
                problems.append(
                    f"{address} leaves through another tunnel adapter "
                    f"({candidate.interface_name}): chaining tunnels is refused"
                )
                continue
            notes.append(
                f"{address} leaves through another tunnel adapter ({candidate.interface_name}): "
                "the tunnels are chained on purpose"
            )
        if not candidate.interface_index or not candidate.interface_name:
            problems.append(f"no physical interface reaches {address}")
            continue
        if tun_name and candidate.interface_name.strip().lower() == tun_name.strip().lower():
            problems.append(
                f"{address} would leave through the tunnel adapter {tun_name}: recursive route"
            )
            continue
        if not candidate.gateway:
            problems.append(f"no next hop (gateway) is known for {address}")
            continue
        if tun_name and _same_network(
            candidate.gateway, tun_address or "198.18.0.1", tun_prefix
        ):
            problems.append(
                f"the next hop {candidate.gateway} for {address} is inside the tunnel subnet: "
                "the route would be recursive"
            )
            continue
        if candidate.local_address:
            # The next hop has to be reachable from the interface we bind to.
            on_link = _gateway_on_link(candidate.gateway, candidate.local_address)
            if on_link is False:
                problems.append(
                    f"the next hop {candidate.gateway} is not on-link for {candidate.local_address}"
                )
                continue
            if on_link is None:
                notes.append(
                    f"the next hop {candidate.gateway} could not be checked against "
                    f"{candidate.local_address}; the route is installed with an explicit interface"
                )
        routes.append(
            RouteSpec(
                destination=address,
                prefix=32,
                gateway=candidate.gateway,
                interface=candidate.interface_name,
                interface_index=int(candidate.interface_index),
                metric=metric,
                purpose="bypass",
            )
        )
    if not routes and not problems:
        problems.append("no IPv4 endpoint address could be bypassed")
    notes.append(f"{len(routes)} bypass route(s) planned outside {tun_name or 'the tunnel'}")
    return BypassPlan(
        routes=tuple(routes),
        egress=tuple(egress),
        unsupported=tuple(unsupported),
        problems=tuple(problems),
        notes=tuple(notes),
        foreign_tunnels=tuple(foreign),
        blocked_by=blocked_by,
    )


def _gateway_on_link(gateway: str, local_address: str) -> bool | None:
    """Whether ``gateway`` shares a subnet with ``local_address`` (None = unknown)."""
    try:
        from . import netif

        prefix = 0
        for adapter in netif.windows_adapters():
            addresses = tuple(adapter.get("addresses") or ())
            if local_address not in addresses:
                continue
            prefix = int(adapter.get("prefix") or 0)
            break
        if not prefix:
            return None
        network = ipaddress.ip_network(f"{local_address}/{prefix}", strict=False)
        return ipaddress.ip_address(gateway) in network
    except (ValueError, OSError):
        return None


# ------------------------------------------------------------------ inspection


@dataclass(frozen=True)
class RouteInspection:
    destination: str = ""
    prefix: int = 0
    gateway: str = ""
    interface: str = ""
    metric: int = 0
    present: bool = False
    problems: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "destination": self.destination,
            "prefix": self.prefix,
            "gateway": self.gateway,
            "interface": self.interface,
            "metric": self.metric,
            "present": self.present,
            "problems": list(self.problems),
        }


_ROUTE_ROW = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$")


def _is_our_tunnel(adapter: dict[str, Any]) -> bool:
    text = f"{adapter.get('name') or ''} {adapter.get('description') or ''}".lower()
    return "cfpicker" in text


def _route_rows(text: str) -> list[tuple[str, int, str, str, int]]:
    """Parse the active IPv4 table: destination, prefix, gateway, interface, metric."""
    rows: list[tuple[str, int, str, str, int]] = []
    for line in (text or "").splitlines():
        match = _ROUTE_ROW.match(line)
        if not match:
            continue
        destination, mask, gateway, interface, metric = match.groups()
        try:
            prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
        except (ValueError, ipaddress.NetmaskValueError):
            continue
        rows.append((destination, prefix, gateway, interface, int(metric)))
    return rows


def foreign_tunnels(
    *, adapters: Iterable[dict[str, Any]] | None = None, text: str | None = None
) -> tuple[ForeignTunnel, ...]:
    """Other VPN adapters that are up or carry a default-ish route (read-only).

    A tunnel that is merely present and down is ignored: it changes no traffic.
    Injected ``adapters`` never trigger a live ``route print`` -- pass ``text``
    when the check has to see the table in a test.
    """
    if adapters is None:
        from . import netif

        adapters = netif.windows_adapters()
        if text is None:
            _, text = _run([_route_tool(), "print", "-4"])
    elif text is None:
        text = ""
    rows = _route_rows(text)
    found: list[ForeignTunnel] = []
    for adapter in adapters:
        if _is_our_tunnel(adapter):
            continue
        addresses = tuple(
            str(item) for item in adapter.get("addresses") or () if ":" not in str(item)
        )
        matching = [
            (f"{destination}/{prefix}", metric, gateway)
            for destination, prefix, gateway, interface, metric in rows
            if prefix <= 1 and interface in addresses
        ]
        # Name/description identifies the driver family; the routes describe the
        # damage.  v2RayTun (``sing-tun Tunnel``) installs a fragmented split
        # (0.0.0.0/8, 1.0.0.0/16, ...) with a real next hop, so "has a /0 or /1"
        # is not enough -- but a tunnel adapter that is *up* is active whatever
        # its table looks like.
        tunnel_like = _is_tunnel(adapter)
        owned = [
            RouteSpec(destination=destination, prefix=prefix)
            for destination, prefix, _gateway, interface, _metric in rows
            if interface in addresses
        ]
        hijacks = tunnel_like and covers_all_ipv4(owned)
        on_link_default = any(gateway == "0.0.0.0" for _route, _metric, gateway in matching)
        if not (tunnel_like or on_link_default):
            # A physical adapter always owns 0.0.0.0/0; that is not a VPN.
            continue
        up = int(adapter.get("oper_status") or 0) == 1
        if not up and not matching and not hijacks:
            continue
        found.append(
            ForeignTunnel(
                name=str(adapter.get("name") or ""),
                description=str(adapter.get("description") or ""),
                interface_index=int(adapter.get("index") or 0),
                addresses=addresses,
                default_routes=tuple(item[0] for item in matching),
                metric=min((item[1] for item in matching), default=0),
                up=up,
                covers_all_ipv4=hijacks,
                route_count=len(owned),
            )
        )
    return tuple(found)


def inspect_route(destination: str, prefix: int, *, text: str | None = None) -> RouteInspection:
    """Look one route up in ``route print`` (read-only)."""
    if text is None:
        _, text = _run([_route_tool(), "print", "-4", str(destination)])
    problems: list[str] = []
    for line in text.splitlines():
        match = _ROUTE_ROW.match(line)
        if not match:
            continue
        row_destination, mask, gateway, interface, metric = match.groups()
        if row_destination != str(destination):
            continue
        try:
            row_prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
        except ValueError:
            continue
        if row_prefix != int(prefix):
            continue
        return RouteInspection(
            destination=row_destination,
            prefix=row_prefix,
            gateway=gateway,
            interface=interface,
            metric=int(metric),
            present=True,
        )
    problems.append(f"no {destination}/{prefix} row in the IPv4 route table")
    return RouteInspection(destination=destination, prefix=prefix, problems=tuple(problems))


def verify_bypass(
    plan: BypassPlan, *, text: str | None = None
) -> dict[str, Any]:
    """Check the installed bypass routes against the physical egress plan."""
    rows: list[dict[str, Any]] = []
    ok = True
    for route in plan.routes:
        inspection = inspect_route(route.destination, route.prefix, text=text)
        problems = list(inspection.problems)
        if inspection.present:
            if route.gateway and inspection.gateway.lower() != route.gateway.lower():
                problems.append(
                    f"gateway is {inspection.gateway}, expected {route.gateway}"
                )
            expected_local = next(
                (item.local_address for item in plan.egress if item.address == route.destination),
                "",
            )
            if expected_local and inspection.interface != expected_local:
                problems.append(
                    f"interface is {inspection.interface}, expected the physical {expected_local}"
                )
        if problems:
            ok = False
        rows.append({**inspection.to_dict(), "problems": problems})
    return {"ok": ok and bool(plan.routes), "routes": rows, "unsupported": list(plan.unsupported)}


def egress_changed(plan: BypassPlan, *, adapters: Iterable[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Detect a reconnected physical interface (new gateway/index/address)."""
    changes: list[dict[str, Any]] = []
    for route, previous in zip(plan.routes, plan.egress):
        current = find_egress(previous.address, adapters=adapters)
        if (
            current.interface_index != previous.interface_index
            or current.gateway != previous.gateway
            or current.local_address != previous.local_address
        ):
            changes.append({"address": previous.address, "before": previous.to_dict(), "now": current.to_dict()})
    return {"changed": bool(changes), "changes": changes}


__all__ = [
    "BypassPlan",
    "EndpointResolution",
    "ForeignTunnel",
    "PhysicalEgress",
    "RouteInspection",
    "egress_changed",
    "find_egress",
    "foreign_tunnels",
    "gateway_for",
    "inspect_route",
    "local_address_for",
    "plan_bypass",
    "resolve_endpoint",
    "verify_bypass",
]

# ``sys`` is imported for the platform guards used by the callers of this module;
# keeping the import here documents that nothing in it runs on a non-Windows host
# unless an adapter list or route table text is supplied explicitly.
_ = sys
