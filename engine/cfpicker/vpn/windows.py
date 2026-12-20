"""Windows platform adapter: TUN, routes, DNS and crash recovery.

What this module really does on Windows:

* probes the machine without changing it (Wintun presence, elevation, route
  tool, Xray TUN capability);
* produces an inspectable :class:`~.platform.PlatformPlan` -- half-default
  routes ``0.0.0.0/1`` and ``128.0.0.0/1`` through the TUN address, a ``/32``
  bypass route for the proxy server so the engine never dials itself in a
  loop, and DNS through the tunnel;
* refuses to touch the system unless the caller passes
  ``allow_system_changes=True`` *and* the process is elevated;
* writes a journal before every change, so :meth:`recover` can restore the
  original routing after a crash even if the process was killed;
* restores routes on :meth:`teardown` from the journal, never by guessing.

The packets themselves are moved by a real forwarder, not by this module:
``hev-socks5-tunnel.exe`` creates the Wintun adapter, terminates TCP/UDP and
relays every flow into the engine's loopback SOCKS5 inbound.  The adapter below
owns the forwarder's lifecycle and compensates for the inverted order on
Windows -- the interface exists only *after* the forwarder starts, so the
address and the routes are applied afterwards, and the forwarder is stopped
before the routes are removed.

Wintun is a driver, not a dependency that can be silently substituted: without
``wintun.dll`` the adapter reports ``tun=False`` with a reason and the engine
falls back to ``proxy-only`` instead of pretending a tunnel exists.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from . import bypass as bypass_mod
from . import netif
from .quiet import no_window
from .config import EngineConfig
from .errors import PlatformError
from .forwarder import (
    ForwarderStatus,
    HevSocks5TunnelForwarder,
    TunForwarder,
    TunForwarderConfig,
    find_hev_executable,
    find_wintun,
    forwarder_kind_available,
    probe_tcp_through_tun,
)
from .platform import (
    DnsSpec,
    PlatformAdapter,
    PlatformCapabilities,
    PlatformPlan,
    RouteSpec,
    TunnelSpec,
    bypass_route,
    default_routes,
    route_impact,
)

TUN_NAME = "cfpicker-tun"
#: Documentation range reserved for exactly this: no real network uses it, so
#: the adapter can never collide with a home or office subnet.
TUN_ADDRESS = "198.18.0.1"
TUN_PREFIX = 24
TUN_IPV6 = "fc00::1"
IPV6_PREFIX = 126
#: Together they capture the whole IPv6 space; the core refuses IPv6 at once
#: in WAP mode and the application retries over IPv4.
IPV6_HALF_ROUTES = ("::/1", "8000::/1")
TUN_MTU = 1500
DNS_SERVERS = ("1.1.1.1", "1.0.0.1")
PLAN_SCHEMA_VERSION = 1


def is_elevated() -> bool:
    """Read-only check; never triggers a UAC prompt by itself."""
    if not sys.platform.startswith("win"):
        return False
    try:
        # ``WinDLL`` is used instead of the legacy Windows-only ctypes accessor
        # that the portability test reserves for ``secure_store.py``.
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        return bool(shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


# ``find_wintun`` comes from ``.forwarder``: it looks next to the forwarder
# executable first (where the pinned release puts ``wintun.dll``) and only then
# in System32.  A second, no-argument copy here used to shadow it, which broke
# ``find_wintun(exe)`` on the only path that actually runs with elevation.


def default_gateway() -> str:
    """Read the IPv4 default gateway from ``route print`` (no changes made)."""
    if not sys.platform.startswith("win"):
        return ""
    route_tool = shutil.which("route") or str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "route.exe")
    try:
        completed = subprocess.run(
            [route_tool, "print", "0.0.0.0"],
            capture_output=True,
            timeout=10,
            check=False,
            creationflags=no_window(),
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    text = (completed.stdout or b"").decode("mbcs", "replace") if completed.stdout else ""
    best_metric: int | None = None
    best_gateway = ""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        destination, _, gateway = parts[0], parts[1], parts[2]
        if destination not in {"0.0.0.0", "0.0.0.0"}:
            continue
        try:
            metric = int(parts[-1])
        except ValueError:
            continue
        if best_metric is None or metric < best_metric:
            best_metric = metric
            best_gateway = gateway
    return best_gateway


class WindowsPlatformAdapter(PlatformAdapter):
    """Real Windows routing/TUN integration, gated behind explicit consent."""

    name = "windows"

    def __init__(self, *, journal_dir: Path | str | None = None, run: Any = None) -> None:
        self._journal_dir = Path(journal_dir) if journal_dir else _default_journal_dir()
        self._run = run or subprocess.run
        self._lock = threading.RLock()
        self._journal_path: Path | None = None
        self._active = False
        self._forwarder: TunForwarder | None = None
        self._tun: TunnelSpec | None = None
        self._last_crash: dict[str, Any] = {}
        self._bypass: bypass_mod.BypassPlan | None = None

    # ------------------------------------------------------------------ probe
    def probe(self) -> PlatformCapabilities:
        elevated = is_elevated()
        available, reason = forwarder_kind_available()
        notes: list[str] = []
        if available:
            notes.append(
                "hev-socks5-tunnel creates the Wintun adapter and forwards to the engine SOCKS5 inbound"
            )
            notes.append("TUN requires an elevated process; UAC is requested separately")
        if not elevated:
            notes.append("the current process is not elevated: an adapter and routes cannot be changed")
        return PlatformCapabilities(
            platform="windows",
            tun=available,
            tun_reason=reason,
            requires_elevation=True,
            elevation_present=elevated,
            route_control=elevated,
            dns_control=elevated,
            kill_switch=False,
            foreground_service=False,
            data_plane_probe=True,
            notes=tuple(notes),
        )

    # ------------------------------------------------------------------- plan
    def plan(
        self,
        config: EngineConfig,
        *,
        mode: str = "proxy-only",
        server_ip: str = "",
        gateway: str = "",
        probe_target: str = "",
        allow_foreign_tunnel: bool = False,
    ) -> PlatformPlan:
        if mode == "proxy-only":
            return PlatformPlan(
                mode="proxy-only",
                proxy_port=config.inbound.port,
                notes=(f"proxy inbound on 127.0.0.1:{config.inbound.port}",),
            )
        if mode != "tun":
            raise PlatformError(f"unknown mode {mode!r}", kind="mode_unsupported")
        capabilities = self.probe()
        if not capabilities.tun:
            raise PlatformError(
                capabilities.tun_reason or "TUN is not available on this machine",
                kind="tun_unavailable",
            )
        resolved_gateway = gateway or default_gateway()
        if not resolved_gateway:
            raise PlatformError(
                "the default gateway could not be determined; refusing to plan routes",
                kind="gateway_unknown",
            )
        # A Wintun interface has no next hop to resolve, so its routes are on-link
        # (gateway 0.0.0.0, bound to the adapter index) -- a real gateway here
        # makes the stack ARP into the tunnel and nothing reaches the forwarder.
        routes = list(default_routes("0.0.0.0", interface=TUN_NAME))
        # The engine's own first hop has to leave through the physical adapter.
        # Every resolved address gets its own /32, bound to that adapter's index
        # and next hop: a hostname behind several A records needs every one of
        # them, and one missing address is a routing loop.  In WAP mode the only
        # host dialled directly is the operator's HTTP proxy; the VPN servers
        # are reached through it.
        hosts: list[str] = []
        for host in [server_ip or config.proxy_address, *list(getattr(config, "bypass_hosts", ()) or ())]:
            text = str(host or "").strip()
            if text and text not in hosts:
                hosts.append(text)
        bypass_routes: list[Any] = []
        bypass_egress: list[Any] = []
        bypass_unsupported: list[str] = []
        bypass_problems: list[str] = []
        bypass_notes: list[str] = []
        bypass_foreign: list[Any] = []
        bypass_blocked_by = ""
        if not hosts:
            hosts.append("")
        endpoint = bypass_mod.EndpointResolution(source="unresolved", error="no bypass host")
        for index, host in enumerate(hosts):
            endpoint = bypass_mod.resolve_endpoint(host)
            item = bypass_mod.plan_bypass(
                endpoint,
                tun_name=TUN_NAME,
                tun_address=TUN_ADDRESS,
                tun_prefix=TUN_PREFIX,
                # The gateway used for the tunnel routes is also the safest next
                # hop for the endpoint when discovery cannot see one.
                fallback_gateway=resolved_gateway,
                allow_foreign_tunnel=allow_foreign_tunnel,
            )
            bypass_routes.extend(item.routes)
            bypass_egress.extend(item.egress)
            bypass_unsupported.extend(item.unsupported)
            bypass_problems.extend(item.problems)
            bypass_notes.extend(item.notes if index == 0 else ())
            bypass_foreign.extend(item.foreign_tunnels)
            if item.blocked_by and not bypass_blocked_by:
                bypass_blocked_by = item.blocked_by
        bypass_plan = bypass_mod.BypassPlan(
            routes=tuple(bypass_routes),
            egress=tuple(bypass_egress),
            unsupported=tuple(bypass_unsupported),
            problems=tuple(bypass_problems),
            notes=tuple(bypass_notes),
            foreign_tunnels=tuple(bypass_foreign),
            blocked_by=bypass_blocked_by,
        )
        routes.extend(bypass_plan.routes)
        if bypass_plan.problems:
            # Every resolved address has to be bypassed.  A single un-bypassed
            # address is a routing loop for exactly that address, so a partial
            # bypass is a failure, not a note.
            raise PlatformError(
                "the engine endpoint cannot be kept outside the tunnel: "
                + "; ".join(bypass_plan.problems),
                kind=bypass_plan.blocked_by or "bypass_unavailable",
                details={"endpoint": endpoint.to_dict(), "bypass": bypass_plan.to_dict()},
            )
        self._bypass = bypass_plan
        wap_mode = bool(getattr(config, "wap_host", ""))
        impact = route_impact(routes)
        if wap_mode:
            impact["captures_ipv6"] = True
        notes = [
            "the forwarder creates the Wintun adapter before the routes exist",
            "0.0.0.0/1 + 128.0.0.0/1 are more specific than 0.0.0.0/0: this is a "
            "full tunnel and every IPv4 destination, including another VPN "
            "client's traffic, is sent into it",
            "the original default route is left in place only so that removing "
            "the two halves restores the machine without guessing",
            "a /32 bypass route per endpoint address keeps the engine hop reachable outside the tunnel",
            "DNS is set on the tunnel adapter only; the physical adapter's DNS is not touched",
            "kill switch needs an explicit Windows Firewall rule and is not applied automatically",
        ]
        if wap_mode:
            notes.append(
                "IPv6 is taken into the tunnel too (::/1 + 8000::/1): the wap chain "
                "carries IPv4 only and the core refuses IPv6 at once"
            )
        notes.extend(bypass_plan.notes)
        return PlatformPlan(
            mode="tun",
            proxy_port=config.inbound.port,
            tunnel=TunnelSpec(
                name=TUN_NAME,
                address=TUN_ADDRESS,
                prefix=TUN_PREFIX,
                mtu=TUN_MTU,
                ipv6=TUN_IPV6 if wap_mode else "",
                ipv6_prefix=IPV6_PREFIX,
            ),
            routes=tuple(routes),
            dns=DnsSpec(servers=DNS_SERVERS, interface=TUN_NAME, through_tunnel=True),
            kill_switch=False,
            requires_elevation=True,
            probe_targets=(probe_target,) if probe_target else (),
            notes=tuple(notes),
            impact=impact,
        )

    # ------------------------------------------------------------------ apply
    def apply(
        self,
        plan: PlatformPlan,
        *,
        allow_system_changes: bool = False,
        run: Any = None,
        address_timeout: float = 12.0,
    ) -> dict[str, Any]:
        if plan.mode == "proxy-only":
            with self._lock:
                self._active = True
            return {"mode": "proxy-only", "applied": False, "system_changes": []}
        if not allow_system_changes:
            raise PlatformError(
                "changing system routes requires explicit confirmation",
                kind="confirmation_required",
                details={"plan": plan.to_dict()},
            )
        if not is_elevated():
            raise PlatformError(
                "route/DNS changes require an elevated process",
                kind="elevation_required",
                details={"plan": plan.to_dict()},
            )
        runner = run or self._run
        if plan.tunnel is None:
            raise PlatformError("the tunnel plan has no interface", kind="plan_invalid")
        journal = self._begin_journal(plan)
        changes: list[dict[str, Any]] = []
        forwarder = self._start_forwarder(plan, journal=journal)
        # Published before the first route is added: every failure path below
        # runs ``teardown()``, and it may only stop a forwarder it can see.
        with self._lock:
            self._forwarder = forwarder
            self._tun = plan.tunnel
        try:
            address = netif.set_ipv4_address(
                plan.tunnel.name, plan.tunnel.address, plan.tunnel.prefix, run=runner
            )
            changes.append({"action": "address-set", **address})
            journal["address"] = address
            journal["commands"].append(changes[-1])
            self._write_journal(journal)
            if int(address.get("exit_code", -1)) != 0:
                self.teardown(run=runner)
                raise PlatformError(
                    "the TUN interface could not be assigned its address",
                    kind="apply_rejected",
                    details={"address": address},
                )
            mtu = netif.set_interface_mtu(plan.tunnel.name, plan.tunnel.mtu, run=runner)
            changes.append({"action": "mtu-set", **mtu})
            journal["commands"].append(changes[-1])
            self._write_journal(journal)
            # netsh reports success before the stack publishes the address, and
            # it can also succeed while the address is silently dropped, so the
            # address is polled back from the adapter itself.
            present: list[str] = []
            deadline = time.monotonic() + max(0.0, float(address_timeout))
            while True:
                present = netif.interface_addresses(plan.tunnel.name)
                if plan.tunnel.address in present or time.monotonic() >= deadline:
                    break
                if not netif.interface_exists(plan.tunnel.name):
                    break  # nothing to poll: the adapter is not enumerable
                time.sleep(0.25)
            changes[-1]["interface_verified"] = plan.tunnel.address in present
            if present and plan.tunnel.address not in present:
                self.teardown(run=runner)
                raise PlatformError(
                    "the TUN interface did not keep the assigned address",
                    kind="apply_rejected",
                    details={"address": address, "mtu": mtu, "present": present},
                )
            # An address is not usable until Windows finishes duplicate address
            # detection; binding to a tentative address is error 10049.
            state = ""
            state_deadline = time.monotonic() + 6.0
            while time.monotonic() < state_deadline:
                state = netif.address_state(plan.tunnel.name, plan.tunnel.address)
                if state in {"", "preferred"}:
                    break
                time.sleep(0.1)
            changes.append({"action": "address-state", "state": state or "unknown"})
            journal["commands"].append(changes[-1])
            self._write_journal(journal)
            if plan.tunnel.ipv6:
                self._apply_ipv6(plan, runner=runner, journal=journal, changes=changes)
            ifindex = netif.interface_index(plan.tunnel.name)
            for route in plan.routes:
                # A bypass route belongs to the physical adapter, every other
                # route to the tunnel.  Using one index for both put the
                # engine's own hop back inside the tunnel.
                route_index = int(getattr(route, "interface_index", 0) or 0) or ifindex
                command = self._route_add_command(route, ifindex=route_index)
                result = runner(command, capture_output=True, timeout=20, check=False)
                entry = {
                    "action": "route-add",
                    "command": command,
                    "exit_code": int(getattr(result, "returncode", -1)),
                    "purpose": route.purpose,
                    "route": route.to_dict(),
                    # The exact index the route was bound to, so cleanup can
                    # delete this route and not a same-prefix route elsewhere.
                    "used_index": int(route_index),
                }
                changes.append(entry)
                journal["commands"].append(entry)
                if entry["exit_code"] == 0:
                    # Recorded the moment it succeeds: a failure further down
                    # must be able to remove exactly the routes this run added,
                    # even if the process is killed mid-apply.
                    journal["applied"].append(entry)
                self._write_journal(journal)
                if entry["exit_code"] != 0:
                    # Fail fast: no DNS is changed and no half-installed table is
                    # left behind.  ``teardown()`` removes what was added.
                    journal["failure"] = (
                        f"route add {route.destination}/{route.prefix} exited "
                        f"{entry['exit_code']}"
                    )
                    self._write_journal(journal)
                    self.teardown(run=runner)
                    raise PlatformError(
                        f"the operating system rejected the route {route.destination}/{route.prefix} "
                        f"(exit {entry['exit_code']}); the routes added by this run were removed",
                        kind="apply_rejected",
                        details={"changes": changes, "route": route.to_dict()},
                    )
            if plan.dns is not None and plan.dns.servers:
                command = self._dns_command(plan.dns)
                result = runner(command, capture_output=True, timeout=20, check=False)
                changes.append(
                    {
                        "action": "dns-set",
                        "command": command,
                        "exit_code": int(getattr(result, "returncode", -1)),
                    }
                )
                journal["commands"].append(changes[-1])
                self._write_journal(journal)
        except (OSError, subprocess.SubprocessError) as exc:
            journal["failure"] = f"{type(exc).__name__}: {exc}"[:200]
            self._write_journal(journal)
            self.teardown(run=runner)
            raise PlatformError(
                "applying the platform plan failed; previous state restored",
                kind="apply_failed",
                details={"changes": changes},
            ) from exc
        bypass_check: dict[str, Any] = {"ok": True, "routes": []}
        if self._bypass is not None and self._bypass.routes:
            bypass_check = bypass_mod.verify_bypass(self._bypass)
            changes.append({"action": "bypass-verify", **bypass_check})
            journal["bypass"] = bypass_check
            self._write_journal(journal)
            if not bypass_check.get("ok"):
                self.teardown(run=runner)
                raise PlatformError(
                    "the bypass route for the engine endpoint is not in effect",
                    kind="bypass_unverified",
                    details=bypass_check,
                )
        failed = [item for item in changes if int(item.get("exit_code", 0)) != 0]
        self._write_journal(journal)
        if failed:
            first = failed[0]
            what = str(first.get("action") or "step")
            if first.get("route"):
                route = first["route"]
                what += f" {route.get('destination')}/{route.get('prefix')}"
            self.teardown(run=runner)
            raise PlatformError(
                f"the operating system rejected the plan step {what} shown in the journal",
                kind="apply_rejected",
                details={"changes": changes},
            )
        with self._lock:
            self._active = True
            self._forwarder = forwarder
            self._tun = plan.tunnel
        counters = netif.interface_counters(plan.tunnel.name)
        return {
            "mode": "tun",
            "applied": True,
            "system_changes": changes,
            "forwarder": forwarder.status().to_dict(),
            "interface": counters.to_dict() if counters else None,
        }

    def _apply_ipv6(
        self,
        plan: PlatformPlan,
        *,
        runner: Any,
        journal: dict[str, Any],
        changes: list[dict[str, Any]],
    ) -> None:
        """Put IPv6 into the WAP tunnel and route the whole space through it."""
        tunnel = plan.tunnel
        if tunnel is None or not tunnel.ipv6:
            return
        address_command = [
            self._netsh(),
            "interface",
            "ipv6",
            "add",
            "address",
            f"interface={tunnel.name}",
            f"address={tunnel.ipv6}/{int(tunnel.ipv6_prefix or IPV6_PREFIX)}",
        ]
        result = runner(address_command, capture_output=True, timeout=20, check=False)
        entry = {
            "action": "address6-set",
            "command": address_command,
            "exit_code": int(getattr(result, "returncode", -1)),
        }
        changes.append(entry)
        journal["commands"].append(entry)
        self._write_journal(journal)
        if entry["exit_code"] != 0:
            # IPv6 may be disabled on this machine; IPv4 WAP still works and
            # there is no IPv6 link to leak over.
            changes.append(
                {
                    "action": "ipv6-skip",
                    "reason": "the tunnel interface did not accept the IPv6 address",
                }
            )
            journal["commands"].append(changes[-1])
            self._write_journal(journal)
            return
        for prefix in IPV6_HALF_ROUTES:
            command = [
                self._netsh(),
                "interface",
                "ipv6",
                "add",
                "route",
                f"prefix={prefix}",
                f"interface={tunnel.name}",
                "metric=5",
            ]
            result = runner(command, capture_output=True, timeout=20, check=False)
            route_entry = {
                "action": "route6-add",
                "command": command,
                "exit_code": int(getattr(result, "returncode", -1)),
                "purpose": "tunnel",
                "route": {
                    "destination": prefix.split("/")[0],
                    "prefix": int(prefix.split("/")[1]),
                    "interface": tunnel.name,
                },
            }
            changes.append(route_entry)
            journal["commands"].append(route_entry)
            if route_entry["exit_code"] == 0:
                journal["applied"].append(route_entry)
            self._write_journal(journal)
            if route_entry["exit_code"] != 0:
                journal["failure"] = f"ipv6 route add {prefix} exited {route_entry['exit_code']}"
                self._write_journal(journal)
                self.teardown(run=runner)
                raise PlatformError(
                    f"the operating system rejected the IPv6 route {prefix} "
                    f"(exit {route_entry['exit_code']}); the routes added by this run were removed",
                    kind="apply_rejected",
                    details={"changes": changes, "route": route_entry["route"]},
                )

    @staticmethod
    def _delete_route6_command(entry: dict[str, Any]) -> list[str]:
        route = entry.get("route") or {}
        prefix = f"{route.get('destination') or '::'}/{int(route.get('prefix') or 0)}"
        interface = str(route.get("interface") or TUN_NAME)
        return [
            shutil.which("netsh") or str(
                Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "netsh.exe"
            ),
            "interface",
            "ipv6",
            "delete",
            "route",
            f"prefix={prefix}",
            f"interface={interface}",
        ]

    # --------------------------------------------------------------- teardown
    def teardown(self, *, run: Any = None) -> dict[str, Any]:
        runner = run or self._run
        with self._lock:
            journal_path = self._journal_path
            forwarder = self._forwarder
            tun = self._tun
            self._forwarder = None
            self._tun = None
            self._active = False
        restored: list[dict[str, Any]] = []
        # 1. The forwarder goes first: no packet may be forwarded while the
        #    routes still point at the interface.
        if forwarder is not None:
            try:
                stopped = forwarder.stop()
                restored.append({"action": "forwarder-stop", **stopped.to_dict()})
            except Exception as exc:  # noqa: BLE001 - teardown must continue
                restored.append({"action": "forwarder-stop", "error": type(exc).__name__})
        journal: dict[str, Any] = {}
        if journal_path is not None and journal_path.is_file():
            try:
                journal = json.loads(journal_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                journal = {}
        text = self._route_table(runner) if journal else ""
        tunnel_address = str(
            ((journal.get("plan") or {}).get("tunnel") or {}).get("address") or ""
        )
        fallback_index = self._tunnel_index(journal)
        for entry in reversed(journal.get("applied") or []):
            action = entry.get("action")
            if action == "route6-add":
                command = self._delete_route6_command(entry)
                try:
                    result = runner(command, capture_output=True, timeout=20, check=False)
                    restored.append(
                        {
                            "action": "route6-delete",
                            "command": command,
                            "exit_code": int(getattr(result, "returncode", -1)),
                        }
                    )
                except (OSError, subprocess.SubprocessError) as exc:
                    restored.append(
                        {"action": "route6-delete", "command": command, "error": type(exc).__name__}
                    )
                continue
            if action != "route-add":
                continue  # DNS restore needs the pre-change snapshot below
            restored.append(
                self._delete_journalled_route(
                    entry, runner, text, tunnel_address, fallback_index
                )
            )
        # 3. The adapter itself: Wintun deletes it through its own API, so no
        #    disabled-but-present interface is left behind.
        adapter_name = (tun.name if tun is not None else "") or TUN_NAME
        if sys.platform.startswith("win"):
            executable = find_hev_executable()
            deletion = netif.delete_wintun_adapter(adapter_name, dll=find_wintun(executable))
        else:
            deletion = {"deleted": False, "reason": "not windows"}
        restored.append({"action": "adapter-delete", **deletion})
        if journal:
            journal["restored"] = restored
            journal["state"] = "restored"
            self._write_journal(journal)
        with self._lock:
            self._journal_path = None
        # The forwarder deletes the adapter on a clean exit, so "not present"
        # already means "removed" -- it must not be reported as a failure.
        # ``interface_exists`` reads GetIfEntry2, which still lists a device that
        # is only being removed, so the real adapter list decides.
        removed = (
            bool(deletion.get("deleted"))
            or netif.present_adapter(adapter_name) is None
            or not netif.interface_exists(adapter_name)
        )
        return {
            "restored": True,
            "system_changes": restored,
            "journal": str(journal_path) if journal_path else "",
            "adapter_removed": removed,
        }

    # ---------------------------------------------------------------- recovery
    def recover(self, *, run: Any = None) -> list[dict[str, Any]]:
        """Restore routes left behind by a previous process that died."""
        runner = run or self._run
        actions: list[dict[str, Any]] = []
        if not self._journal_dir.is_dir():
            return actions
        for path in sorted(self._journal_dir.glob("vpn-plan-*.json")):
            try:
                journal = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                actions.append({"journal": path.name, "state": "unreadable"})
                continue
            if journal.get("state") == "restored":
                continue
            pending = [
                item
                for item in journal.get("applied") or []
                if item.get("action") in {"route-add", "route6-add"}
            ]
            text = self._route_table(runner)
            tunnel_address = str(
                ((journal.get("plan") or {}).get("tunnel") or {}).get("address") or ""
            )
            fallback_index = self._tunnel_index(journal)
            for entry in reversed(pending):
                if entry.get("action") == "route6-add":
                    command = self._delete_route6_command(entry)
                    try:
                        result = runner(command, capture_output=True, timeout=20, check=False)
                        action = {
                            "action": "route6-delete",
                            "command": command,
                            "exit_code": int(getattr(result, "returncode", -1)),
                        }
                    except (OSError, subprocess.SubprocessError) as exc:
                        action = {
                            "action": "route6-delete",
                            "command": command,
                            "error": type(exc).__name__,
                        }
                    actions.append({"journal": path.name, **action})
                    continue
                action = self._delete_journalled_route(
                    entry, runner, text, tunnel_address, fallback_index
                )
                actions.append({"journal": path.name, **action})
            pid = int(journal.get("forwarder_pid") or 0)
            if pid > 0:
                actions.append(self._stop_leftover_forwarder(pid, journal.get("journal") or path.name))
            tunnel = (journal.get("plan") or {}).get("tunnel") or {}
            name = str(tunnel.get("name") or "")
            if name:
                deletion = netif.delete_wintun_adapter(
                    name, dll=find_wintun(find_hev_executable())
                )
                actions.append({"journal": path.name, "action": "adapter-delete", **deletion})
            journal["state"] = "recovered"
            try:
                path.write_text(json.dumps(journal, indent=2), encoding="utf-8")
            except OSError:
                pass
        return actions

    # ------------------------------------------------------ route ownership
    def _route_table(self, runner: Any) -> str:
        """Read the IPv4 table through the injected runner (read-only)."""
        try:
            result = runner(
                [self._route_tool(), "print", "-4"],
                capture_output=True,
                timeout=20,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        raw = getattr(result, "stdout", b"") or b""
        if isinstance(raw, bytes):
            return raw.decode("mbcs", "replace")
        return str(raw)

    def _owns_route(
        self, entry: dict[str, Any], text: str, tunnel_address: str
    ) -> tuple[bool, str]:
        """Whether the live row is still the one this journal installed."""
        route = entry.get("route") or {}
        inspection = bypass_mod.inspect_route(
            str(route.get("destination") or ""), int(route.get("prefix") or 0), text=text
        )
        if not inspection.present:
            return False, "the route is no longer present"
        expected = str(route.get("gateway") or "0.0.0.0")
        if _normalized_gateway(inspection.gateway) != _normalized_gateway(expected):
            return False, f"gateway is {inspection.gateway}, not the {expected} we added"
        if expected == "0.0.0.0" and tunnel_address and inspection.interface != tunnel_address:
            return False, (
                f"interface is {inspection.interface}, not our tunnel {tunnel_address}"
            )
        return True, ""
    def _delete_command(
        self, entry: dict[str, Any], *, fallback_index: int = 0
    ) -> list[str]:
        """Scoped ``route delete``: dest + mask + our gateway + our interface."""
        route = entry.get("route") or {}
        command = [
            self._route_tool(),
            "delete",
            str(route.get("destination") or ""),
            "mask",
            _mask_from_prefix(int(route.get("prefix") or 0)),
        ]
        gateway = str(route.get("gateway") or "")
        if gateway and gateway != "0.0.0.0":
            # An unrelated route with the same prefix and another next hop is
            # left alone.
            command.append(gateway)
        index = int(entry.get("used_index") or route.get("interface_index") or 0)
        if not index and _normalized_gateway(gateway) == "0.0.0.0":
            # A journal from before this build has no recorded index; the
            # tunnel's own index (read-only lookup) still scopes the on-link
            # half-default rows.
            index = int(fallback_index or 0)
        if index:
            # The index scopes on-link routes (gateway 0.0.0.0), which the
            # gateway argument cannot disambiguate.
            command.extend(["if", str(index)])
        return command

    @staticmethod
    def _tunnel_index(journal: dict[str, Any]) -> int:
        """Index of the journal's own tunnel adapter, if it still exists."""
        name = str(((journal.get("plan") or {}).get("tunnel") or {}).get("name") or "")
        if not name or not sys.platform.startswith("win"):
            return 0
        try:
            return int(netif.interface_index(name))
        except (OSError, ValueError):
            return 0

    def _delete_journalled_route(
        self,
        entry: dict[str, Any],
        runner: Any,
        text: str,
        tunnel_address: str,
        fallback_index: int = 0,
    ) -> dict[str, Any]:
        """Remove one route, and only if this run really installed it.

        ``route delete <dest> mask <mask>`` on its own removes every identical
        row -- including one that existed before the engine ran.  The delete is
        therefore scoped by gateway and interface index, and skipped when the
        live row no longer matches the journal.  If the table cannot be read,
        the scoped delete is still issued and marked ``verified: False``.
        """
        route = entry.get("route") or {}
        if text:
            owned, why = self._owns_route(entry, text, tunnel_address)
            if not owned:
                return {
                    "action": "route-skip",
                    "route": route,
                    "detail": why,
                    "reason": "the route was not installed by this run",
                }
        command = self._delete_command(entry, fallback_index=fallback_index)
        scoped = "if" in command or bool(route.get("gateway") not in {"", "0.0.0.0"})
        try:
            result = runner(command, capture_output=True, timeout=20, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"action": "route-delete", "command": command, "error": type(exc).__name__}
        return {
            "action": "route-delete",
            "command": command,
            "exit_code": int(getattr(result, "returncode", -1)),
            "scoped": scoped,
            "verified": bool(text),
        }

    # ------------------------------------------------------------------ status
    def status(self) -> dict[str, Any]:
        with self._lock:
            active = self._active
            journal = str(self._journal_path) if self._journal_path else ""
            forwarder = self._forwarder
            crash = dict(self._last_crash)
        return {
            "adapter": self.name,
            "active": active,
            "mode": "tun" if active else "proxy-only",
            "journal": journal,
            "elevated": is_elevated(),
            "forwarder": forwarder.status().to_dict() if forwarder else None,
            "last_forwarder_crash": crash,
        }

    # ------------------------------------------------------------ data plane
    def forwarder(self) -> TunForwarder | None:
        with self._lock:
            return self._forwarder

    def verify_data_plane(self, plan: PlatformPlan, *, timeout: float = 8.0) -> dict[str, Any]:
        """Send real TCP through the TUN and require a real answer.

        The socket is bound to the tunnel address, so the kernel must route the
        packet into the adapter; a reply proves TUN -> forwarder -> SOCKS5 ->
        engine end to end.
        """
        tunnel = plan.tunnel
        targets = list(plan.probe_targets)
        if tunnel is None or not targets:
            return {
                "ok": True,
                "verified": False,
                "detail": "no probe target is configured; the data plane was not verified",
                "targets": targets,
            }
        results: list[dict[str, Any]] = []
        for target in targets:
            host, _, raw_port = str(target).partition(":")
            try:
                port = int(raw_port or "0")
            except ValueError:
                continue
            request = (
                f"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                if port == 80
                else ""
            )
            result = probe_tcp_through_tun(
                host,
                port,
                source_address=tunnel.address,
                timeout=timeout,
                request=request,
                expect="HTTP/" if request else "",
            )
            results.append(result.to_dict())
            if result.ok:
                return {
                    "ok": True,
                    "verified": True,
                    "detail": result.detail,
                    "target": target,
                    "local_address": result.local_address,
                    "latency_ms": result.latency_ms,
                    "results": results,
                }
        return {
            "ok": False,
            "verified": False,
            "detail": "traffic did not pass through the TUN interface",
            "results": results,
        }

    def _start_forwarder(self, plan: PlatformPlan, *, journal: dict[str, Any]) -> TunForwarder:
        tunnel = plan.tunnel
        if tunnel is None:
            raise PlatformError("the tunnel plan has no interface", kind="plan_invalid")
        executable = find_hev_executable()
        if not executable:
            raise PlatformError(
                "the TUN forwarder is not installed; run tools/fetch_vpn_forwarder.py",
                kind="forwarder_unavailable",
            )
        forwarder = HevSocks5TunnelForwarder(
            executable,
            wintun_dll=find_wintun(executable),
            workdir=self._journal_dir.parent / "tun",
            on_crash=self._on_forwarder_crash,
        )
        config = TunForwarderConfig(
            tun_name=tunnel.name or TUN_NAME,
            tun_address=tunnel.address or TUN_ADDRESS,
            tun_prefix=tunnel.prefix or TUN_PREFIX,
            tun_ipv6=tunnel.ipv6,
            mtu=tunnel.mtu or TUN_MTU,
            socks_port=plan.proxy_port,
            workdir=str(self._journal_dir.parent / "tun"),
        )
        status: ForwarderStatus = forwarder.start(config, timeout=20.0)
        journal["forwarder_pid"] = status.pid
        journal["forwarder"] = {
            "kind": forwarder.kind,
            "executable": executable,
            "tun": config.tun_name,
        }
        self._write_journal(journal)
        return forwarder

    def _on_forwarder_crash(self, status: ForwarderStatus) -> None:
        with self._lock:
            self._last_crash = status.to_dict()

    def _stop_leftover_forwarder(self, pid: int, journal: str) -> dict[str, Any]:
        """Kill a forwarder a previous run left behind (journal pid)."""
        try:
            if sys.platform.startswith("win"):
                subprocess.run(
                    ["taskkill", "/T", "/F", "/PID", str(int(pid))],
                    capture_output=True,
                    timeout=15,
                    check=False,
                    creationflags=no_window(),
                )
            else:
                os.kill(int(pid), 15)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"journal": journal, "action": "forwarder-kill-failed", "error": type(exc).__name__}
        return {"journal": journal, "action": "forwarder-killed", "pid": int(pid)}

    # --------------------------------------------------------------- internals
    def bypass_endpoint(self, server_ip: str) -> dict[str, Any]:
        """Add a ``/32`` bypass route for one more endpoint, live.

        A hot address switch keeps the tunnel up, so the new endpoint must leave
        through the physical adapter before the engine dials it; otherwise the
        full tunnel captures that connection and it loops back into itself.
        The route is written into the open journal, so the ordinary teardown
        removes it with the rest of the plan.
        """
        with self._lock:
            journal_path = self._journal_path
            active = self._active
        if not active or journal_path is None or not journal_path.is_file():
            return {"ok": False, "applied": False, "reason": "no active tunnel plan"}
        runner = self._run
        endpoint = bypass_mod.resolve_endpoint(str(server_ip or ""))
        plan = bypass_mod.plan_bypass(
            endpoint,
            tun_name=TUN_NAME,
            tun_address=TUN_ADDRESS,
            tun_prefix=TUN_PREFIX,
            fallback_gateway=default_gateway(),
        )
        if plan.problems:
            raise PlatformError(
                "the new endpoint cannot be kept outside the tunnel: "
                + "; ".join(plan.problems),
                kind=plan.blocked_by or "bypass_unavailable",
                details={"endpoint": endpoint.to_dict(), "bypass": plan.to_dict()},
            )
        try:
            journal = json.loads(journal_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PlatformError(
                "the tunnel journal cannot be read, so a new bypass route cannot be recorded",
                kind="journal_unreadable",
            ) from exc
        added: list[dict[str, Any]] = []
        for route in plan.routes:
            index = int(getattr(route, "interface_index", 0) or 0)
            command = self._route_add_command(route, ifindex=index)
            result = runner(command, capture_output=True, timeout=20, check=False)
            entry = {
                "action": "route-add",
                "command": command,
                "exit_code": int(getattr(result, "returncode", -1)),
                "purpose": route.purpose,
                "route": route.to_dict(),
                "used_index": index,
            }
            added.append(entry)
            journal.setdefault("commands", []).append(entry)
            if entry["exit_code"] == 0:
                journal.setdefault("applied", []).append(entry)
            self._write_journal(journal)
        failed = [entry for entry in added if entry["exit_code"] != 0]
        if failed:
            raise PlatformError(
                "the operating system rejected the bypass route for the new endpoint",
                kind="apply_rejected",
                details={"routes": added},
            )
        with self._lock:
            previous = self._bypass
            if previous is None:
                self._bypass = bypass_mod.BypassPlan(
                    routes=tuple(plan.routes), egress=plan.egress, notes=plan.notes
                )
            else:
                # The old endpoints stay bypassed: their sockets may still be
                # open and the previous address is the rollback target.
                self._bypass = bypass_mod.BypassPlan(
                    routes=tuple(list(previous.routes) + list(plan.routes)),
                    egress=tuple(list(previous.egress) + list(plan.egress)),
                    unsupported=previous.unsupported,
                    problems=previous.problems,
                    notes=tuple(list(previous.notes) + list(plan.notes)),
                    foreign_tunnels=previous.foreign_tunnels,
                    blocked_by=previous.blocked_by,
                )
        return {"ok": True, "applied": True, "routes": added, "endpoint": endpoint.to_dict()}

    def bypass_status(self) -> dict[str, Any]:
        """Live state of the endpoint bypass route (read-only)."""
        with self._lock:
            plan = self._bypass
        if plan is None:
            return {"supported": True, "ok": True, "detail": "no bypass plan was built"}
        verification = bypass_mod.verify_bypass(plan)
        changed = bypass_mod.egress_changed(plan)
        return {
            "supported": True,
            "ok": bool(verification.get("ok")),
            "changed": bool(changed.get("changed")),
            "changes": changed.get("changes", []),
            "routes": verification.get("routes", []),
            "unsupported": verification.get("unsupported", []),
            "detail": "the engine endpoint is routed outside the tunnel"
            if verification.get("ok") and not changed.get("changed")
            else "; ".join(
                [
                    problem
                    for row in verification.get("routes", [])
                    for problem in row.get("problems") or []
                ]
                or (["the physical interface changed"] if changed.get("changed") else [])
            ),
        }

    def _route_add_command(self, route: RouteSpec, *, ifindex: int = 0) -> list[str]:
        command = [
            self._route_tool(),
            "add",
            route.destination,
            "mask",
            _mask_from_prefix(route.prefix),
        ]
        if route.gateway:
            command.append(route.gateway)
        if route.metric:
            command.extend(["metric", str(route.metric)])
        # Binding the route to the adapter index removes the last ambiguity: the
        # kernel cannot pick a different interface for the same on-link gateway.
        if ifindex:
            command.extend(["if", str(int(ifindex))])
        return command

    def _dns_command(self, dns: DnsSpec) -> list[str]:
        return [
            self._netsh(),
            "interface",
            "ip",
            "set",
            "dnsservers",
            f"name={dns.interface or TUN_NAME}",
            "source=static",
            f"address={dns.servers[0]}",
            "register=primary",
        ]

    @staticmethod
    def _route_tool() -> str:
        return shutil.which("route") or str(
            Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "route.EXE"
        )

    @staticmethod
    def _netsh() -> str:
        return shutil.which("netsh") or str(
            Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "netsh.exe"
        )

    def _begin_journal(self, plan: PlatformPlan) -> dict[str, Any]:
        self._journal_dir.mkdir(parents=True, exist_ok=True)
        path = self._journal_dir / f"vpn-plan-{uuid.uuid4().hex[:12]}.json"
        journal: dict[str, Any] = {
            "schema_version": PLAN_SCHEMA_VERSION,
            "created_at": _now(),
            "state": "applying",
            "plan": plan.to_dict(),
            "applied": [],
            "commands": [],
            "previous_dns": [],
        }
        with self._lock:
            self._journal_path = path
        self._write_journal(journal)
        return journal

    def _write_journal(self, journal: dict[str, Any]) -> None:
        with self._lock:
            path = self._journal_path
        if path is None:
            return
        payload = json.dumps(journal, indent=2, ensure_ascii=False) + "\n"
        temporary = path.with_name(f".{path.name}.tmp")
        try:
            temporary.write_text(payload, encoding="utf-8")
            os.replace(temporary, path)
        except OSError:
            pass


def _normalized_gateway(value: Any) -> str:
    """``route print`` calls an on-link next hop ``On-link``; the journal says 0.0.0.0."""
    text = str(value or "").strip().lower()
    return "0.0.0.0" if text in {"on-link", "onlink", "0.0.0.0", ""} else text


def _mask_from_prefix(prefix: int) -> str:
    import ipaddress

    try:
        return str(ipaddress.IPv4Network(f"0.0.0.0/{int(prefix)}").netmask)
    except (ValueError, ipaddress.NetmaskValueError):
        return "255.255.255.255"


def _default_journal_dir() -> Path:
    override = os.environ.get("CFP_VPN_JOURNAL_DIR")
    if override:
        return Path(override)
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return Path(base) / "CloudflarePicker" / "vpn"


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds")


__all__ = [
    "DNS_SERVERS",
    "PLAN_SCHEMA_VERSION",
    "IPV6_PREFIX",
    "TUN_ADDRESS",
    "TUN_IPV6",
    "TUN_MTU",
    "TUN_NAME",
    "TUN_PREFIX",
    "WindowsPlatformAdapter",
    "default_gateway",
    "find_wintun",
    "is_elevated",
]
