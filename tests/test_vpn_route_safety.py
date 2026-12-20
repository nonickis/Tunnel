"""Route safety audit: what the Windows VPN engine really does to routing.

The earlier report claimed the half-default routes ``0.0.0.0/1`` +
``128.0.0.0/1`` "lose to the default route by prefix length".  That is wrong:
the longest prefix wins, so the two halves *capture* every IPv4 destination.
The tests below pin the real semantics:

* priority (/0 < /1 < /32) and what the resulting plan captures;
* the third-party VPN guard (no full tunnel next to somebody else's tunnel);
* every endpoint address must be bypassed, or the plan is refused;
* cleanup is scoped to the routes this run installed (gateway + index), and
  skips a row that is not ours;
* a failing ``route add`` removes what was already applied, stops the
  forwarder and never gets as far as the DNS change.

Everything runs on fake runners and injected adapter data: no route, adapter,
DNS entry or process on this machine is changed.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from cfpicker.clients.store import ClientProfileStore
from cfpicker.vpn import bypass as bypass_mod
from cfpicker.vpn import windows as windows_mod
from cfpicker.vpn.config import EngineConfigBuilder, EngineSettings
from cfpicker.vpn.engine import VPNEngine
from cfpicker.vpn.errors import PlatformError
from cfpicker.vpn.platform import (
    DnsSpec,
    PlatformAdapter,
    PlatformCapabilities,
    PlatformPlan,
    RouteSpec,
    TunnelSpec,
    bypass_route,
    covers_all_ipv4,
    default_routes,
    longest_prefix_match,
    route_impact,
)
from cfpicker.vpn.windows import TUN_ADDRESS, TUN_NAME, WindowsPlatformAdapter

from test_vpn_engine import FakeRuntime, StubHealth, inbound_vless, make_profile

ENDPOINT = "203.0.113.10"


def table_for(tunnel_interface: str = TUN_ADDRESS) -> str:
    """A ``route print -4`` body with the half-default rows on one interface."""
    return f"""
          0.0.0.0          0.0.0.0      192.168.0.1     192.168.0.30     25
          0.0.0.0        128.0.0.0         On-link       {tunnel_interface}      5
        128.0.0.0        128.0.0.0         On-link       {tunnel_interface}      5
    {ENDPOINT}  255.255.255.255      192.168.0.1     192.168.0.30      1
"""


TABLE = table_for()


# --------------------------------------------------------------- route priority


def test_a_slash_one_route_beats_the_default_route():
    routes = list(default_routes("0.0.0.0", interface=TUN_NAME)) + [
        RouteSpec(destination="0.0.0.0", prefix=0, gateway="192.168.0.1", interface="Ethernet", metric=25)
    ]
    match = longest_prefix_match(routes, "8.8.8.8")
    assert match is not None and (match.destination, match.prefix) == ("0.0.0.0", 1)


def test_the_half_default_routes_capture_every_ipv4_destination():
    halves = default_routes("0.0.0.0", interface=TUN_NAME)
    assert covers_all_ipv4(halves)
    for destination in ("0.0.0.1", "8.8.8.8", "127.0.0.1", "192.168.0.30", "255.255.255.254"):
        assert longest_prefix_match(halves, destination) is not None


def test_one_half_alone_does_not_capture_the_other_half():
    first, second = default_routes("0.0.0.0", interface=TUN_NAME)
    # 0.0.0.0/1 is 0.0.0.0-127.255.255.255, 128.0.0.0/1 the upper half.
    assert not covers_all_ipv4([first])
    assert longest_prefix_match([first], "8.8.8.8") is first
    assert longest_prefix_match([first], "200.0.0.1") is None
    assert longest_prefix_match([first, second], "200.0.0.1") is second


def test_a_slash_32_bypass_beats_the_tunnel_for_the_endpoint_only():
    routes = list(default_routes("0.0.0.0", interface=TUN_NAME)) + [
        RouteSpec(
            destination=ENDPOINT,
            prefix=32,
            gateway="192.168.0.1",
            interface="Ethernet",
            purpose="bypass",
            interface_index=14,
        )
    ]
    endpoint = longest_prefix_match(routes, ENDPOINT)
    other = longest_prefix_match(routes, "8.8.8.8")
    assert endpoint is not None and endpoint.purpose == "bypass"
    assert other is not None and other.purpose == "tunnel"


def test_the_default_route_is_never_replaced_by_a_slash_zero():
    halves = default_routes("0.0.0.0", interface=TUN_NAME)
    assert all(route.prefix == 1 for route in halves)
    assert all(route.interface == TUN_NAME for route in halves)
    assert all(route.gateway == "0.0.0.0" for route in halves)


def test_route_impact_states_that_the_plan_is_a_full_tunnel():
    impact = route_impact(list(default_routes("0.0.0.0", interface=TUN_NAME)))
    assert impact["captures_all_ipv4"] is True
    assert impact["default_route_replaced"] is True
    assert impact["captures_ipv6"] is False
    assert "every IPv4 destination" in impact["detail"]

    bypass_only = route_impact(
        [RouteSpec(destination=ENDPOINT, prefix=32, gateway="192.168.0.1", purpose="bypass")]
    )
    assert bypass_only["captures_all_ipv4"] is False


def test_bypass_route_carries_the_physical_index_it_was_given():
    route = bypass_route(ENDPOINT, "192.168.0.1", interface="Ethernet", interface_index=14)
    assert route is not None
    assert route.interface_index == 14
    assert route.prefix == 32


# -------------------------------------------------------- third-party VPN guard

FOREIGN_ADAPTERS = [
    {
        "name": "cfpicker-tun",
        "index": 40,
        "description": "Wintun Userspace Tunnel",
        "oper_status": 1,
        "addresses": [TUN_ADDRESS],
    },
    {
        "name": "v2RayTun",
        "index": 23,
        "description": "Wintun Userspace Tunnel",
        "oper_status": 1,
        "addresses": ["172.18.0.1"],
    },
    {
        "name": "Ethernet",
        "index": 14,
        "description": "Intel(R) Ethernet Connection",
        "oper_status": 1,
        "addresses": ["192.168.0.30"],
    },
]

FOREIGN_TABLE = f"""
          0.0.0.0          0.0.0.0      192.168.0.1     192.168.0.30     25
          0.0.0.0        128.0.0.0         On-link        172.18.0.1      1
        128.0.0.0        128.0.0.0         On-link        172.18.0.1      1
"""


def test_a_foreign_tunnel_is_detected_from_its_default_routes():
    found = bypass_mod.foreign_tunnels(adapters=FOREIGN_ADAPTERS, text=FOREIGN_TABLE)
    assert [item.name for item in found] == ["v2RayTun"]
    assert found[0].default_routes == ("0.0.0.0/1", "128.0.0.0/1")
    assert found[0].interface_index == 23
    assert found[0].active


def test_a_physical_adapter_with_the_default_route_is_not_foreign():
    found = bypass_mod.foreign_tunnels(adapters=FOREIGN_ADAPTERS, text=FOREIGN_TABLE)
    assert [item.name for item in found] == ["v2RayTun"]
    assert all(item.name != "Ethernet" for item in found)


def split_table() -> str:
    """v2RayTun's real shape: a fragmented split, no /0 and no /1 row."""
    rows = [
        f"          {index}.0.0.0      255.0.0.0      172.16.0.2      172.16.0.1      0"
        for index in range(0, 128)
    ]
    rows.append("        128.0.0.0        192.0.0.0      172.16.0.2      172.16.0.1      0")
    rows.append("        192.0.0.0        192.0.0.0      172.16.0.2      172.16.0.1      0")
    rows.append("          0.0.0.0          0.0.0.0      192.168.0.1     192.168.0.30     25")
    return "\n".join(rows)


def test_a_tunnel_with_a_fragmented_split_and_no_default_row_is_detected():
    adapters = [
        {
            "name": "v2RayTun",
            "index": 13,
            "description": "sing-tun Tunnel",
            "oper_status": 1,
            "addresses": ["172.16.0.1"],
        },
        {
            "name": "Ethernet",
            "index": 14,
            "description": "Realtek PCIe GbE Family Controller",
            "oper_status": 1,
            "addresses": ["192.168.0.30"],
        },
    ]
    found = bypass_mod.foreign_tunnels(adapters=adapters, text=split_table())
    assert [item.name for item in found] == ["v2RayTun"]
    assert found[0].default_routes == ()
    assert found[0].covers_all_ipv4 is True
    assert found[0].route_count == 130


def test_our_own_tunnel_and_a_down_adapter_are_not_foreign():
    adapters = [
        FOREIGN_ADAPTERS[0],
        {
            "name": "hns",
            "index": 7,
            "description": "Hyper-V Virtual Ethernet Adapter",
            "oper_status": 2,
            "addresses": ["10.0.0.5"],
        },
    ]
    assert bypass_mod.foreign_tunnels(adapters=adapters, text=FOREIGN_TABLE) == ()


def test_a_physical_egress_is_refused_while_another_vpn_is_active():
    plan = bypass_mod.plan_bypass(
        bypass_mod.EndpointResolution(host=ENDPOINT, ipv4=(ENDPOINT,), source="literal"),
        tun_name=TUN_NAME,
        tun_address=TUN_ADDRESS,
        tun_prefix=24,
        adapters=FOREIGN_ADAPTERS,
        route_text=FOREIGN_TABLE,
        egress_resolver=_egress(),
    )
    assert not plan.ok
    assert plan.blocked_by == "third_party_vpn_active"
    assert not plan.routes, "nothing may be redirected next to somebody else's tunnel"
    assert plan.foreign_tunnels and plan.foreign_tunnels[0].name == "v2RayTun"


def test_the_guard_can_be_overridden_on_purpose():
    plan = bypass_mod.plan_bypass(
        bypass_mod.EndpointResolution(host=ENDPOINT, ipv4=(ENDPOINT,), source="literal"),
        tun_name=TUN_NAME,
        tun_address=TUN_ADDRESS,
        tun_prefix=24,
        adapters=FOREIGN_ADAPTERS,
        route_text=FOREIGN_TABLE,
        egress_resolver=_egress(),
        allow_foreign_tunnel=True,
    )
    assert plan.ok, plan.problems
    assert plan.blocked_by == ""


def _egress(
    index: int = 14,
    name: str = "Ethernet",
    local: str = "192.168.0.30",
    gateway: str = "192.168.0.1",
    source: str = "source-address",
):
    def resolver(address, **_kwargs):
        return bypass_mod.PhysicalEgress(
            address=address,
            local_address=local,
            interface_name=name,
            interface_index=index,
            gateway=gateway,
            source=source,
        )

    return resolver


# ------------------------------------------------------- every endpoint address

def _multi_address_plan(addresses, *, gateway="192.168.0.1"):
    return bypass_mod.plan_bypass(
        bypass_mod.EndpointResolution(host="vps.example.com", ipv4=tuple(addresses), source="dns"),
        tun_name=TUN_NAME,
        tun_address=TUN_ADDRESS,
        tun_prefix=24,
        egress_resolver=_egress(gateway=gateway),
    )


def test_every_ipv4_address_of_the_endpoint_is_bypassed():
    plan = _multi_address_plan([ENDPOINT, "203.0.113.11", "198.51.100.7"])
    assert plan.ok, plan.problems
    assert [route.destination for route in plan.routes] == [
        ENDPOINT,
        "203.0.113.11",
        "198.51.100.7",
    ]


def test_one_unbypassable_address_fails_the_whole_plan():
    plan = _multi_address_plan([ENDPOINT, "198.18.0.7"])
    assert not plan.ok, "a single un-bypassed address is a routing loop for it"
    assert [route.destination for route in plan.routes] == [ENDPOINT]
    assert any("inside the tunnel subnet" in problem for problem in plan.problems)


def test_a_bypass_gateway_inside_the_tunnel_subnet_is_refused():
    plan = _multi_address_plan([ENDPOINT], gateway="198.18.0.5")
    assert not plan.ok
    assert not plan.routes
    assert any("recursive" in problem for problem in plan.problems)


# ------------------------------------------------------- windows.plan behaviour

def _config(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "profiles")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    return EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version="26.11.9"
    )


def _patching(monkeypatch, *, ipv4, egress=None, foreign=(), gateway="192.168.1.1"):
    monkeypatch.setattr(windows_mod, "is_elevated", lambda: True)
    monkeypatch.setattr(
        WindowsPlatformAdapter,
        "probe",
        lambda self: PlatformCapabilities(
            platform="windows",
            tun=True,
            requires_elevation=True,
            elevation_present=True,
            route_control=True,
            dns_control=True,
        ),
    )
    monkeypatch.setattr(
        windows_mod.bypass_mod,
        "resolve_endpoint",
        lambda host, port=0, **_kw: bypass_mod.EndpointResolution(
            host=host, port=port, ipv4=tuple(ipv4), source="dns"
        ),
    )
    monkeypatch.setattr(
        windows_mod.bypass_mod,
        "find_egress",
        egress or (lambda address, **_kw: _egress()(address)),
    )
    monkeypatch.setattr(
        windows_mod.bypass_mod, "foreign_tunnels", lambda **_kw: tuple(foreign)
    )
    monkeypatch.setattr(windows_mod, "default_gateway", lambda: gateway)


def test_windows_plan_is_a_full_tunnel_with_a_bypass_per_address(tmp_path, monkeypatch):
    _patching(monkeypatch, ipv4=(ENDPOINT, "203.0.113.11"))
    adapter = WindowsPlatformAdapter(journal_dir=tmp_path / "journal")
    plan = adapter.plan(_config(tmp_path), mode="tun", server_ip="vps.example.com")

    routes = {(route.destination, route.prefix): route for route in plan.routes}
    assert ("0.0.0.0", 1) in routes and ("128.0.0.0", 1) in routes
    assert ("0.0.0.0", 0) not in routes
    assert ("203.0.113.10", 32) in routes and ("203.0.113.11", 32) in routes
    for address in (ENDPOINT, "203.0.113.11"):
        bypass = routes[(address, 32)]
        assert bypass.purpose == "bypass"
        assert bypass.gateway == "192.168.0.1"
        assert bypass.interface_index == 14
    for half in (("0.0.0.0", 1), ("128.0.0.0", 1)):
        assert routes[half].purpose == "tunnel"
        assert routes[half].interface == TUN_NAME
    assert plan.impact is not None and plan.impact["captures_all_ipv4"] is True
    assert any("full tunnel" in note for note in plan.notes)
    assert plan.dns is not None and plan.dns.interface == TUN_NAME


def _wap_config(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "profiles")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    return EngineConfigBuilder(
        EngineSettings(listen_port=0, wap_proxy="192.168.193.192:9201", wap_dns=("192.168.0.1",))
    ).build(profile, identity, xray_version="26.11.9", platform="windows")


def test_windows_wap_plan_bypasses_the_operator_proxy_and_captures_ipv6(tmp_path, monkeypatch):
    _patching(monkeypatch, ipv4=("192.168.193.192",))
    seen: list[str] = []

    def resolve(host, port=0, **_kw):
        seen.append(str(host))
        return bypass_mod.EndpointResolution(
            host=host, port=port, ipv4=("192.168.193.192",), source="dns"
        )

    monkeypatch.setattr(windows_mod.bypass_mod, "resolve_endpoint", resolve)
    adapter = WindowsPlatformAdapter(journal_dir=tmp_path / "journal")
    config = _wap_config(tmp_path)
    plan = adapter.plan(config, mode="tun", server_ip=config.bypass_hosts[0])
    assert seen == ["192.168.193.192"]
    routes = {(route.destination, route.prefix) for route in plan.routes}
    assert ("192.168.193.192", 32) in routes
    assert (config.proxy_address, 32) not in routes, "the VPN server is dialled through wap"
    assert plan.tunnel is not None and plan.tunnel.ipv6 == windows_mod.TUN_IPV6
    assert plan.impact is not None and plan.impact["captures_ipv6"] is True


def test_windows_plan_refuses_when_one_address_cannot_be_bypassed(tmp_path, monkeypatch):
    _patching(monkeypatch, ipv4=(ENDPOINT, "198.18.0.7"))
    adapter = WindowsPlatformAdapter(journal_dir=tmp_path / "journal")
    with pytest.raises(PlatformError) as excinfo:
        adapter.plan(_config(tmp_path), mode="tun", server_ip="vps.example.com")
    assert excinfo.value.kind == "bypass_unavailable"
    assert "198.18.0.7" in str(excinfo.value)


def test_windows_plan_refuses_next_to_a_third_party_vpn(tmp_path, monkeypatch):
    foreign = bypass_mod.ForeignTunnel(
        name="v2RayTun",
        interface_index=23,
        addresses=("172.18.0.1",),
        default_routes=("0.0.0.0/1", "128.0.0.0/1"),
        metric=1,
        up=True,
    )
    _patching(monkeypatch, ipv4=(ENDPOINT,), foreign=(foreign,))
    adapter = WindowsPlatformAdapter(journal_dir=tmp_path / "journal")
    with pytest.raises(PlatformError) as excinfo:
        adapter.plan(_config(tmp_path), mode="tun", server_ip="vps.example.com")
    assert excinfo.value.kind == "third_party_vpn_active"
    assert "v2RayTun" in str(excinfo.value)


def test_windows_plan_refuses_a_foreign_tunnel_egress_even_without_the_guard(tmp_path, monkeypatch):
    _patching(
        monkeypatch,
        ipv4=(ENDPOINT,),
        egress=lambda address, **_kw: _egress(
            name="v2RayTun", local="172.18.0.1", source="other-tunnel"
        )(address),
    )
    adapter = WindowsPlatformAdapter(journal_dir=tmp_path / "journal")
    with pytest.raises(PlatformError) as excinfo:
        adapter.plan(_config(tmp_path), mode="tun", server_ip="vps.example.com")
    assert excinfo.value.kind == "third_party_vpn_active"


# ------------------------------------------------------------------- cleanup

class RecordingRunner:
    """Records commands; returns a route table and a per-add exit code."""

    def __init__(self, *, table: str = "", fail_add: int | None = None) -> None:
        self.commands: list[list[str]] = []
        self.table = table
        self.fail_add = fail_add
        self.adds = 0

    def __call__(self, command, **_kwargs):
        command = list(command)
        self.commands.append(command)
        if len(command) > 1 and command[1] == "print":
            return SimpleNamespace(returncode=0, stdout=self.table.encode(), stderr=b"")
        code = 0
        if len(command) > 1 and command[1] == "add":
            self.adds += 1
            if self.fail_add is not None and self.adds == self.fail_add:
                code = 1
        return SimpleNamespace(returncode=code, stdout=b"", stderr=b"")

    def deletes(self) -> list[list[str]]:
        return [command for command in self.commands if "delete" in command]


def _applied_journal(
    path: Path, routes: list[tuple[dict, dict]], tunnel_address: str = TUN_ADDRESS
) -> Path:
    import json

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "state": "applying",
                "plan": {"tunnel": {"name": TUN_NAME, "address": tunnel_address}},
                "applied": [
                    {"action": "route-add", "route": route, **extra}
                    for route, extra in routes
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def _tunnel_route(prefix: int, destination: str = "0.0.0.0") -> dict:
    return {"destination": destination, "prefix": prefix, "gateway": "0.0.0.0", "interface": TUN_NAME}


def _bypass_route_() -> dict:
    return {
        "destination": ENDPOINT,
        "prefix": 32,
        "gateway": "192.168.0.1",
        "interface": "Ethernet",
        "interface_index": 14,
    }


def _teardown_adapter(tmp_path: Path, monkeypatch, runner) -> WindowsPlatformAdapter:
    monkeypatch.setattr(windows_mod.netif, "delete_wintun_adapter", lambda *a, **k: {"deleted": True})
    monkeypatch.setattr(windows_mod.netif, "interface_exists", lambda name: False)
    # The tunnel index a legacy journal has to recover by lookup.
    monkeypatch.setattr(windows_mod.netif, "interface_index", lambda name: 34)
    monkeypatch.setattr(windows_mod, "find_hev_executable", lambda: "")
    monkeypatch.setattr(windows_mod, "find_wintun", lambda *a, **k: None)
    return WindowsPlatformAdapter(journal_dir=tmp_path / "journal", run=runner)


def test_teardown_deletes_only_the_routes_it_installed(tmp_path, monkeypatch):
    runner = RecordingRunner(table=TABLE)
    journal = _applied_journal(
        tmp_path / "journal" / "vpn-plan-a.json",
        [
            (_tunnel_route(1), {"used_index": 34}),
            (_tunnel_route(1, "128.0.0.0"), {"used_index": 34}),
            (_bypass_route_(), {"used_index": 14}),
        ],
    )
    adapter = _teardown_adapter(tmp_path, monkeypatch, runner)
    adapter._journal_path = journal  # noqa: SLF001 - simulating an applied plan
    result = adapter.teardown(run=runner)

    deletes = runner.deletes()
    assert len(deletes) == 3
    for command in deletes:
        assert "if" in command, f"every delete is scoped to our interface: {command}"
    tunnel_deletes = [command for command in deletes if "128.0.0.0" in command]
    assert ["if", "34"] == tunnel_deletes[0][-2:]
    bypass_delete = next(command for command in deletes if ENDPOINT in command)
    assert "192.168.0.1" in bypass_delete and bypass_delete[-2:] == ["if", "14"]
    recorded = [
        action for action in result["system_changes"] if action["action"].startswith("route-")
    ]
    assert [action["action"] for action in recorded] == ["route-delete"] * 3


def test_teardown_leaves_a_same_prefix_route_that_is_not_ours(tmp_path, monkeypatch):
    # The /1 rows belong to another VPN (different interface), not to our tunnel.
    foreign_table = table_for("172.18.0.1")
    runner = RecordingRunner(table=foreign_table)
    journal = _applied_journal(
        tmp_path / "journal" / "vpn-plan-b.json",
        [(_tunnel_route(1), {"used_index": 34})],
    )
    adapter = _teardown_adapter(tmp_path, monkeypatch, runner)
    adapter._journal_path = journal  # noqa: SLF001
    result = adapter.teardown(run=runner)

    assert not runner.deletes()
    skipped = [action for action in result["system_changes"] if action["action"] == "route-skip"]
    assert skipped and "not our tunnel" in skipped[0]["detail"]


def test_teardown_skips_a_route_that_was_already_removed(tmp_path, monkeypatch):
    runner = RecordingRunner(table="")
    journal = _applied_journal(
        tmp_path / "journal" / "vpn-plan-c.json",
        [(_bypass_route_(), {"used_index": 14})],
    )
    adapter = _teardown_adapter(tmp_path, monkeypatch, runner)
    adapter._journal_path = journal  # noqa: SLF001
    result = adapter.teardown(run=runner)
    # No table to read means "unknown": the scoped delete is still issued.
    assert runner.deletes()
    assert any(action.get("verified") is False for action in result["system_changes"])


def test_recover_is_scoped_too(tmp_path, monkeypatch):
    runner = RecordingRunner(table=TABLE)
    journal_dir = tmp_path / "journal"
    journal = _applied_journal(
        journal_dir / "vpn-plan-legacy.json",
        [(_tunnel_route(1), {}), (_bypass_route_(), {"used_index": 14})],
    )
    monkeypatch.setattr(windows_mod.netif, "interface_index", lambda name: 34)
    adapter = WindowsPlatformAdapter(journal_dir=journal_dir, run=runner)
    actions = adapter.recover(run=runner)

    deletes = runner.deletes()
    assert len(deletes) == 2
    assert all("if" in command for command in deletes), deletes
    assert next(command for command in deletes if "128.0.0.0" in command)[-2:] == ["if", "34"]
    assert {action["action"] for action in actions} >= {"route-delete"}
    assert journal.exists()


def test_recover_does_not_touch_a_route_that_is_not_ours(tmp_path, monkeypatch):
    foreign_table = table_for("172.18.0.1")
    runner = RecordingRunner(table=foreign_table)
    journal_dir = tmp_path / "journal"
    _applied_journal(journal_dir / "vpn-plan-legacy.json", [(_tunnel_route(1), {})])
    adapter = WindowsPlatformAdapter(journal_dir=journal_dir, run=runner)
    actions = adapter.recover(run=runner)
    assert not runner.deletes()
    assert any(action["action"] == "route-skip" for action in actions)


# ------------------------------------------------------- apply is all-or-nothing

class FakeForwarder:
    kind = "fake"

    def __init__(self) -> None:
        self.stopped = False

    def stop(self):
        self.stopped = True
        return SimpleNamespace(to_dict=lambda: {"stopped": True})

    def status(self):
        return SimpleNamespace(to_dict=lambda: {"pid": 4242})

    def is_running(self) -> bool:
        return not self.stopped


def test_a_rejected_route_rolls_back_and_never_changes_dns(tmp_path, monkeypatch):
    runner = RecordingRunner(table="", fail_add=2)
    forwarder = FakeForwarder()
    adapter = _teardown_adapter(tmp_path, monkeypatch, runner)
    monkeypatch.setattr(windows_mod, "is_elevated", lambda: True)
    monkeypatch.setattr(
        windows_mod.netif, "set_ipv4_address", lambda *a, **k: {"applied": True, "exit_code": 0}
    )
    monkeypatch.setattr(
        windows_mod.netif, "set_interface_mtu", lambda *a, **k: {"applied": True, "exit_code": 0}
    )
    monkeypatch.setattr(windows_mod.netif, "interface_addresses", lambda name: [TUN_ADDRESS])
    monkeypatch.setattr(windows_mod.netif, "interface_index", lambda name: 34)
    monkeypatch.setattr(
        WindowsPlatformAdapter, "_start_forwarder", lambda self, plan, journal: forwarder
    )

    plan = PlatformPlan(
        mode="tun",
        proxy_port=1080,
        tunnel=TunnelSpec(name=TUN_NAME, address=TUN_ADDRESS, prefix=24, mtu=1500),
        routes=(
            RouteSpec(destination="0.0.0.0", prefix=1, gateway="0.0.0.0", interface=TUN_NAME),
            RouteSpec(destination="128.0.0.0", prefix=1, gateway="0.0.0.0", interface=TUN_NAME),
        ),
        dns=DnsSpec(servers=("1.1.1.1",), interface=TUN_NAME),
    )
    with pytest.raises(PlatformError) as excinfo:
        adapter.apply(plan, allow_system_changes=True, run=runner)
    assert excinfo.value.kind == "apply_rejected"

    assert runner.adds == 2
    deletes = runner.deletes()
    assert len(deletes) == 1, "the route that was added must be removed"
    assert deletes[0][:5] == [deletes[0][0], "delete", "0.0.0.0", "mask", "128.0.0.0"]
    assert not any("dnsservers" in " ".join(command) for command in runner.commands)
    assert forwarder.stopped, "the forwarder must not be left holding the adapter"
    assert adapter.forwarder() is None

    import json

    journals = list((tmp_path / "journal").glob("vpn-plan-*.json"))
    assert journals
    saved = json.loads(journals[0].read_text(encoding="utf-8"))
    assert saved["state"] == "restored"
    assert len(saved["applied"]) == 1
    assert "failure" in saved


def test_a_successful_apply_journals_every_route_with_its_index(tmp_path, monkeypatch):
    runner = RecordingRunner(table="")
    forwarder = FakeForwarder()
    adapter = _teardown_adapter(tmp_path, monkeypatch, runner)
    monkeypatch.setattr(windows_mod, "is_elevated", lambda: True)
    monkeypatch.setattr(
        windows_mod.netif, "set_ipv4_address", lambda *a, **k: {"applied": True, "exit_code": 0}
    )
    monkeypatch.setattr(
        windows_mod.netif, "set_interface_mtu", lambda *a, **k: {"applied": True, "exit_code": 0}
    )
    monkeypatch.setattr(windows_mod.netif, "interface_addresses", lambda name: [TUN_ADDRESS])
    monkeypatch.setattr(windows_mod.netif, "interface_index", lambda name: 34)
    monkeypatch.setattr(windows_mod.netif, "interface_counters", lambda name: None)
    monkeypatch.setattr(
        WindowsPlatformAdapter, "_start_forwarder", lambda self, plan, journal: forwarder
    )
    monkeypatch.setattr(
        windows_mod.bypass_mod, "verify_bypass", lambda plan, **kw: {"ok": True, "routes": []}
    )

    plan = PlatformPlan(
        mode="tun",
        proxy_port=1080,
        tunnel=TunnelSpec(name=TUN_NAME, address=TUN_ADDRESS, prefix=24, mtu=1500),
        routes=(
            RouteSpec(destination="0.0.0.0", prefix=1, gateway="0.0.0.0", interface=TUN_NAME),
            RouteSpec(
                destination=ENDPOINT,
                prefix=32,
                gateway="192.168.0.1",
                interface="Ethernet",
                purpose="bypass",
                interface_index=14,
            ),
        ),
    )
    result = adapter.apply(plan, allow_system_changes=True, run=runner)
    assert result["applied"] is True

    import json

    saved = json.loads(
        next((tmp_path / "journal").glob("vpn-plan-*.json")).read_text(encoding="utf-8")
    )
    assert saved["state"] == "applying"
    assert [entry["used_index"] for entry in saved["applied"]] == [34, 14]
    assert [entry["purpose"] for entry in saved["applied"]] == ["tunnel", "bypass"]


def test_windows_apply_adds_ipv6_routes_when_the_plan_carries_them(tmp_path, monkeypatch):
    runner = RecordingRunner(table="")
    forwarder = FakeForwarder()
    adapter = _teardown_adapter(tmp_path, monkeypatch, runner)
    monkeypatch.setattr(windows_mod, "is_elevated", lambda: True)
    monkeypatch.setattr(
        windows_mod.netif, "set_ipv4_address", lambda *a, **k: {"applied": True, "exit_code": 0}
    )
    monkeypatch.setattr(
        windows_mod.netif, "set_interface_mtu", lambda *a, **k: {"applied": True, "exit_code": 0}
    )
    monkeypatch.setattr(windows_mod.netif, "interface_addresses", lambda name: [TUN_ADDRESS])
    monkeypatch.setattr(windows_mod.netif, "interface_index", lambda name: 34)
    monkeypatch.setattr(windows_mod.netif, "interface_counters", lambda name: None)
    monkeypatch.setattr(
        WindowsPlatformAdapter, "_start_forwarder", lambda self, plan, journal: forwarder
    )
    monkeypatch.setattr(
        windows_mod.bypass_mod, "verify_bypass", lambda plan, **kw: {"ok": True, "routes": []}
    )
    plan = PlatformPlan(
        mode="tun",
        proxy_port=1080,
        tunnel=TunnelSpec(
            name=TUN_NAME,
            address=TUN_ADDRESS,
            prefix=24,
            mtu=1500,
            ipv6=windows_mod.TUN_IPV6,
        ),
        routes=(RouteSpec(destination="0.0.0.0", prefix=1, gateway="0.0.0.0", interface=TUN_NAME),),
    )
    result = adapter.apply(plan, allow_system_changes=True, run=runner)
    assert result["applied"] is True
    joined = [" ".join(command) for command in runner.commands]
    assert any("ipv6 add address" in line and "fc00::1/126" in line for line in joined)
    assert any("ipv6 add route" in line and "::/1" in line for line in joined)
    assert any("ipv6 add route" in line and "8000::/1" in line for line in joined)
    torn = adapter.teardown()
    assert any(item.get("action") == "route6-delete" for item in torn["system_changes"])
    assert adapter.forwarder() is None


# --------------------------------------------------------------- engine policy

class RefusingAdapter(PlatformAdapter):
    """Refuses full tunnel because another VPN is active; records applies."""

    name = "refusing"

    def __init__(self) -> None:
        self.applied: list[PlatformPlan] = []

    def probe(self) -> PlatformCapabilities:
        return PlatformCapabilities(platform="refusing", tun=True, route_control=True)

    def plan(
        self,
        config,
        *,
        mode="proxy-only",
        probe_target="",
        server_ip="",
        gateway="",
        allow_foreign_tunnel=False,
    ):
        if mode == "proxy-only":
            return PlatformPlan(mode="proxy-only", proxy_port=config.inbound.port)
        raise PlatformError("another VPN tunnel is active", kind="third_party_vpn_active")

    def apply(self, plan, *, allow_system_changes=False):
        self.applied.append(plan)
        return {"mode": plan.mode, "applied": plan.mode == "tun", "system_changes": []}

    def teardown(self):
        return {"restored": True, "system_changes": []}


def _engine(tmp_path: Path, adapter) -> VPNEngine:
    store = ClientProfileStore(tmp_path / "profiles")
    return VPNEngine(
        store,
        runtime_factory=FakeRuntime,
        adapter=adapter,
        health=StubHealth(),
        platform_name="refusing",
    )


def test_an_explicit_tun_request_is_not_silently_downgraded(tmp_path):
    adapter = RefusingAdapter()
    engine = _engine(tmp_path, adapter)
    config = _config(tmp_path)
    with pytest.raises(PlatformError) as excinfo:
        engine._apply_platform(config, "tun", True, explicit=True)  # noqa: SLF001
    assert excinfo.value.kind == "third_party_vpn_active"
    assert not adapter.applied, "a refused tunnel must not be applied at all"


def test_an_automatic_tun_choice_degrades_to_proxy_only(tmp_path):
    adapter = RefusingAdapter()
    engine = _engine(tmp_path, adapter)
    config = _config(tmp_path)
    plan = engine._apply_platform(config, "tun", True, explicit=False)  # noqa: SLF001
    assert plan.mode == "proxy-only"
    assert adapter.applied and adapter.applied[-1].mode == "proxy-only"