"""Platform adapter contract and the safe proxy-only fallback.

The engine's lifecycle is platform independent; only the tunnel *plumbing* is
not.  A :class:`PlatformAdapter` describes what the operating system can offer
(TUN, routes, DNS, kill switch) and performs the smallest possible set of
system changes to route traffic through the engine.

Two rules are encoded here rather than in prose:

* nothing changes the machine without an explicit ``allow_system_changes=True``
  plus a :class:`PlatformPlan` the caller could inspect first;
* ``proxy-only`` is a first-class mode.  When TUN is unavailable (no driver, no
  privileges, no VpnService permission) the engine still works, but it reports
  which mode it is in instead of pretending a full tunnel exists.
"""

from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Iterable

from .config import EngineConfig
from .errors import PlatformError

TUNNEL_MODES = ("proxy-only", "tun")


@dataclass(frozen=True)
class PlatformCapabilities:
    platform: str
    tun: bool = False
    tun_reason: str = ""
    requires_elevation: bool = False
    elevation_present: bool = False
    route_control: bool = False
    dns_control: bool = False
    kill_switch: bool = False
    foreground_service: bool = False
    #: Whether this adapter can run a real "traffic crossed the TUN" probe.
    data_plane_probe: bool = False
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "data_plane_probe": self.data_plane_probe,
            "tun": self.tun,
            "tun_reason": self.tun_reason,
            "requires_elevation": self.requires_elevation,
            "elevation_present": self.elevation_present,
            "route_control": self.route_control,
            "dns_control": self.dns_control,
            "kill_switch": self.kill_switch,
            "foreground_service": self.foreground_service,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class RouteSpec:
    destination: str
    prefix: int
    gateway: str = ""
    interface: str = ""
    metric: int = 0
    purpose: str = "tunnel"
    #: Interface the route is bound to.  ``0`` means "the tunnel": bypass
    #: routes must carry the *physical* index, otherwise the engine's own hop
    #: is fed back into the tunnel it is building.
    interface_index: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "destination": self.destination,
            "prefix": self.prefix,
            "gateway": self.gateway,
            "interface": self.interface,
            "metric": self.metric,
            "purpose": self.purpose,
            "interface_index": self.interface_index,
        }


def _network(route: RouteSpec) -> ipaddress.IPv4Network | None:
    try:
        return ipaddress.ip_network(
            f"{route.destination}/{int(route.prefix)}", strict=False
        )
    except (ValueError, ipaddress.NetmaskValueError):
        return None


def longest_prefix_match(
    routes: Iterable[RouteSpec], destination: str
) -> RouteSpec | None:
    """Which route the IPv4 stack picks for ``destination`` (read-only).

    Longest prefix wins, then the lowest metric.  This is the rule the earlier
    report got backwards: ``0.0.0.0/1`` and ``128.0.0.0/1`` are *more* specific
    than ``0.0.0.0/0`` and therefore beat the default route instead of losing
    to it.
    """
    try:
        address = ipaddress.ip_address(str(destination).strip())
    except ValueError:
        return None
    if address.version != 4:
        return None
    best: RouteSpec | None = None
    for route in routes:
        network = _network(route)
        if network is None or address not in network:
            continue
        if best is None or int(route.prefix) > int(best.prefix):
            best = route
        elif int(route.prefix) == int(best.prefix) and int(route.metric or 0) < int(
            best.metric or 0
        ):
            best = route
    return best


def covers_all_ipv4(routes: Iterable[RouteSpec]) -> bool:
    """Whether these routes together capture every IPv4 destination."""
    remaining = [ipaddress.ip_network("0.0.0.0/0")]
    for route in routes:
        network = _network(route)
        if network is None:
            continue
        pending: list[ipaddress.IPv4Network] = []
        for chunk in remaining:
            if not network.overlaps(chunk):
                pending.append(chunk)
            elif network.prefixlen <= chunk.prefixlen and chunk.subnet_of(network):
                continue  # the whole chunk is covered by this route
            else:
                try:
                    pending.extend(chunk.address_exclude(network))
                except ValueError:
                    pending.append(chunk)
        remaining = pending
        if not remaining:
            return True
    return not remaining


def route_impact(routes: Iterable[RouteSpec]) -> dict[str, Any]:
    """Say plainly what a plan does to traffic that is not ours.

    ``captures_all_ipv4`` means the plan is a full tunnel: every IPv4
    destination -- including a *different* VPN client's traffic -- is sent into
    the tunnel, except the ``/32`` bypass routes.  Nothing here is a claim that
    the change is safe for another VPN.
    """
    items = list(routes)
    tunnel_routes = [route for route in items if route.purpose != "bypass"]
    bypass_routes = [route for route in items if route.purpose == "bypass"]
    captures = covers_all_ipv4(tunnel_routes)
    return {
        "captures_all_ipv4": captures,
        "captures_ipv6": False,
        "default_route_replaced": captures,
        "tunnel_routes": [route.to_dict() for route in tunnel_routes],
        "bypass_routes": [route.to_dict() for route in bypass_routes],
        "detail": (
            "0.0.0.0/1 + 128.0.0.0/1 are more specific than 0.0.0.0/0: every IPv4 "
            "destination is redirected into the tunnel, and only the /32 bypass "
            "routes stay outside"
            if captures
            else "these routes do not cover the whole IPv4 space"
        ),
    }


@dataclass(frozen=True)
class DnsSpec:
    servers: tuple[str, ...] = ()
    interface: str = ""
    through_tunnel: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "servers": list(self.servers),
            "interface": self.interface,
            "through_tunnel": self.through_tunnel,
        }


@dataclass(frozen=True)
class TunnelSpec:
    name: str = ""
    address: str = ""
    prefix: int = 0
    mtu: int = 1280
    #: Optional IPv6 address on the tunnel adapter (empty = IPv4-only).
    ipv6: str = ""
    ipv6_prefix: int = 126

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "address": self.address,
            "prefix": self.prefix,
            "mtu": self.mtu,
            "ipv6": self.ipv6,
            "ipv6_prefix": self.ipv6_prefix,
        }


@dataclass(frozen=True)
class PlatformPlan:
    """What the adapter intends to change, inspectable before it happens."""

    mode: str = "proxy-only"
    tunnel: TunnelSpec | None = None
    routes: tuple[RouteSpec, ...] = ()
    dns: DnsSpec | None = None
    kill_switch: bool = False
    requires_elevation: bool = False
    notes: tuple[str, ...] = ()
    fail_closed: bool = True
    #: What these routes do to existing traffic (:func:`route_impact`).
    impact: dict[str, Any] | None = None
    #: Loopback port of the engine inbound; the TUN side forwards to it.
    proxy_port: int = 0
    #: ``host:port`` endpoints used to prove the data plane really carries
    #: traffic before ``CONNECTED`` is reported.  Empty means "no probe".
    probe_targets: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "proxy_port": self.proxy_port,
            "probe_targets": list(self.probe_targets),
            "tunnel": self.tunnel.to_dict() if self.tunnel else None,
            "routes": [item.to_dict() for item in self.routes],
            "dns": self.dns.to_dict() if self.dns else None,
            "kill_switch": self.kill_switch,
            "requires_elevation": self.requires_elevation,
            "notes": list(self.notes),
            "fail_closed": self.fail_closed,
            "impact": self.impact,
        }


class PlatformAdapter(ABC):
    """Platform integration surface used by :class:`~.engine.VPNEngine`."""

    name = "abstract"

    @abstractmethod
    def probe(self) -> PlatformCapabilities: ...

    @abstractmethod
    def plan(
        self,
        config: EngineConfig,
        *,
        mode: str = "proxy-only",
        probe_target: str = "",
        server_ip: str = "",
        gateway: str = "",
    ) -> PlatformPlan:
        """Describe the intended changes.

        ``server_ip`` is the endpoint the engine dials: an adapter that
        redirects traffic must keep it outside the tunnel, or the engine loops
        into its own tunnel.  ``gateway`` overrides the auto-detected next hop.
        """
        ...

    @abstractmethod
    def apply(self, plan: PlatformPlan, *, allow_system_changes: bool = False) -> dict[str, Any]: ...

    @abstractmethod
    def teardown(self) -> dict[str, Any]: ...

    def status(self) -> dict[str, Any]:
        return {"adapter": self.name, "active": False}

    def recover(self) -> list[dict[str, Any]]:
        """Restore anything a previous crashed run left behind."""
        return []

    # ------------------------------------------------------------- data plane
    def forwarder(self) -> Any:
        """The TUN forwarder this adapter owns, if any."""
        return None

    def forwarder_status(self) -> dict[str, Any]:
        forwarder = self.forwarder()
        if forwarder is None:
            return {}
        try:
            return forwarder.status().to_dict()
        except Exception:  # noqa: BLE001 - status must never raise
            return {}

    def forwarder_running(self) -> bool:
        forwarder = self.forwarder()
        if forwarder is None:
            return False
        try:
            return bool(forwarder.is_running())
        except Exception:  # noqa: BLE001
            return False

    def bypass_status(self) -> dict[str, Any]:
        """State of the route that keeps the engine's own hop outside the tunnel."""
        return {"supported": False, "ok": True, "detail": "this platform has no bypass route"}

    def bypass_endpoint(self, server_ip: str) -> dict[str, Any]:
        """Keep one more endpoint address outside the running tunnel.

        Used when the tunnel moves to another address without a reconnect: the
        engine dials a host that the full tunnel would otherwise capture.
        """
        return {"ok": False, "applied": False, "reason": "not supported"}

    def verify_data_plane(
        self, plan: PlatformPlan, *, timeout: float = 8.0
    ) -> dict[str, Any]:
        """Prove that packets really cross the TUN interface.

        ``verified=False`` is honest: it means the platform cannot run the probe
        in this build, not that traffic was observed.
        """
        return {
            "ok": True,
            "verified": False,
            "detail": "this platform does not implement an in-process data plane probe",
            "targets": list(plan.probe_targets),
        }


class LoopbackAdapter(PlatformAdapter):
    """Proxy-only adapter: the engine listens on loopback, nothing else changes.

    This is the honest mode for an unprivileged desktop run and for the Android
    build before the VpnService module is active.  It never claims to be a
    full-tunnel VPN.
    """

    name = "loopback"

    def __init__(self, *, platform_label: str = "loopback") -> None:
        self._platform = platform_label
        self._applied = False

    def probe(self) -> PlatformCapabilities:
        return PlatformCapabilities(
            platform=self._platform,
            tun=False,
            tun_reason="proxy-only mode: no system tunnel is created",
            route_control=False,
            dns_control=False,
            kill_switch=False,
            notes=(
                "applications must be pointed at the loopback proxy explicitly",
                "a tunnel failure cannot leak: no system route was redirected",
            ),
        )

    def plan(
        self,
        config: EngineConfig,
        *,
        mode: str = "proxy-only",
        probe_target: str = "",
        server_ip: str = "",
        gateway: str = "",
    ) -> PlatformPlan:
        if mode != "proxy-only":
            raise PlatformError(
                f"{mode!r} is not supported by the loopback adapter",
                kind="mode_unsupported",
                details={"supported": ["proxy-only"]},
            )
        return PlatformPlan(
            mode="proxy-only",
            proxy_port=config.inbound.port,
            notes=(f"proxy inbound {config.inbound.kind} on 127.0.0.1:{config.inbound.port}",),
        )

    def apply(self, plan: PlatformPlan, *, allow_system_changes: bool = False) -> dict[str, Any]:
        self._applied = True
        return {
            "mode": plan.mode,
            "applied": False,
            "system_changes": [],
            "reason": "proxy-only mode performs no system changes",
        }

    def teardown(self) -> dict[str, Any]:
        was = self._applied
        self._applied = False
        return {"mode": "proxy-only", "restored": was, "system_changes": []}

    def status(self) -> dict[str, Any]:
        return {"adapter": self.name, "active": self._applied, "mode": "proxy-only"}


def default_routes(gateway: str, *, interface: str = "", metric: int = 5) -> tuple[RouteSpec, ...]:
    """Half-default routes ``0.0.0.0/1`` + ``128.0.0.0/1``: a *full* tunnel.

    These two routes are **more specific** than ``0.0.0.0/0``, so the longest
    prefix match sends every IPv4 destination into the tunnel.  They do not
    "lose to" the default route: together they capture all of it.

    The original ``0.0.0.0/0`` row is left in place only so that deleting the
    two halves restores the machine without guessing; it is not used for
    forwarding while they exist.  Anything that must not enter the tunnel (the
    engine's own hop to the VPS, another VPN client, a LAN probe) needs an
    explicit more-specific route such as a ``/32`` bypass.
    """
    return (
        RouteSpec(destination="0.0.0.0", prefix=1, gateway=gateway, interface=interface, metric=metric),
        RouteSpec(destination="128.0.0.0", prefix=1, gateway=gateway, interface=interface, metric=metric),
    )


def bypass_route(
    server_ip: str,
    gateway: str,
    *,
    interface: str = "",
    metric: int = 1,
    interface_index: int = 0,
) -> RouteSpec | None:
    """Keep the engine's own hop reachable outside the tunnel (no routing loop).

    ``interface_index`` must be the *physical* adapter index; ``0`` makes the
    caller fall back to the tunnel index, which would route the engine into
    itself.  :mod:`~.bypass` fills it for every real path.
    """
    try:
        address = ipaddress.ip_address(str(server_ip).strip())
    except ValueError:
        return None
    if address.version != 4 or not gateway:
        return None
    return RouteSpec(
        destination=str(address),
        prefix=32,
        gateway=gateway,
        interface=interface,
        metric=metric,
        purpose="bypass",
        interface_index=int(interface_index),
    )


def parse_route_line(line: str) -> tuple[str, int] | None:
    """Parse ``0.0.0.0  0.0.0.0  192.168.1.1  192.168.1.20  25`` style output."""
    parts = [item for item in str(line or "").split() if item]
    if len(parts) < 3:
        return None
    destination = parts[0]
    mask = parts[1]
    try:
        prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen  # type: ignore[arg-type]
    except (ValueError, ipaddress.NetmaskValueError):
        return None
    return destination, prefix


class AdapterRegistry:
    """Resolve the adapter for a platform name without importing everything."""

    def __init__(self) -> None:
        self._factories: dict[str, Any] = {}

    def register(self, platform: str, factory: Any) -> None:
        self._factories[str(platform).lower()] = factory

    def create(self, platform: str, **kwargs: Any) -> PlatformAdapter:
        key = str(platform or "").lower()
        factory = self._factories.get(key)
        if factory is None:
            raise PlatformError(
                f"no platform adapter for {platform!r}", kind="adapter_missing"
            )
        adapter: PlatformAdapter = factory(**kwargs)
        return adapter

    def platforms(self) -> list[str]:
        return sorted(self._factories)


def default_registry() -> AdapterRegistry:
    """Registry with every adapter this build actually ships."""
    registry = AdapterRegistry()
    from .android import AndroidPlatformAdapter
    from .windows import WindowsPlatformAdapter

    registry.register("windows", WindowsPlatformAdapter)
    registry.register("android", AndroidPlatformAdapter)
    registry.register("linux", LoopbackAdapter)
    registry.register("darwin", LoopbackAdapter)
    registry.register("loopback", LoopbackAdapter)
    return registry


__all__ = [
    "AdapterRegistry",
    "DnsSpec",
    "LoopbackAdapter",
    "PlatformAdapter",
    "PlatformCapabilities",
    "PlatformPlan",
    "RouteSpec",
    "TUNNEL_MODES",
    "TunnelSpec",
    "bypass_route",
    "covers_all_ipv4",
    "default_registry",
    "default_routes",
    "longest_prefix_match",
    "parse_route_line",
    "route_impact",
]
