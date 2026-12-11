"""Endpoint bypass routing: the engine hop must never enter its own tunnel.

Every test here is a pure unit test: adapters and route tables are injected as
data, so the decision logic is exercised on any platform and nothing on the
machine is read or changed.  What it proves is the *plan*; what it cannot prove
is that Windows accepts the route -- that is the evening E2E.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from cfpicker.vpn import bypass
from cfpicker.vpn.platform import RouteSpec
from cfpicker.vpn.windows import WindowsPlatformAdapter

ADAPTERS = [
    {
        "name": "cfpicker-tun",
        "index": 40,
        "description": "Wintun Userspace Tunnel",
        "oper_status": 1,
        "addresses": ["198.18.0.1", "fe80::1"],
        "mtu": 65535,
    },
    {
        "name": "Ethernet",
        "index": 14,
        "description": "Intel(R) Ethernet Connection",
        "oper_status": 1,
        "addresses": ["192.168.0.30"],
        "mtu": 1500,
    },
]

ROUTE_PRINT = """
===========================================================================
Interface List
 14...00 11 22 33 44 55 ......Intel(R) Ethernet Connection
 40...........................Wintun Userspace Tunnel
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.0.1     192.168.0.30     25
    172.67.151.22  255.255.255.255      192.168.0.1     192.168.0.30      1
        198.18.0.0    255.255.255.0         On-link        198.18.0.1    281
===========================================================================
"""


def egress(index=14, name="Ethernet", local="192.168.0.30", gateway="192.168.0.1", source="source-address"):
    def resolver(address, **_kwargs):
        return bypass.PhysicalEgress(
            address=address,
            local_address=local,
            interface_name=name,
            interface_index=index,
            gateway=gateway,
            source=source,
        )

    return resolver


def literal(address="172.67.151.22", port=2053) -> bypass.EndpointResolution:
    return bypass.resolve_endpoint(address, port)


# ------------------------------------------------------------------ resolution


def test_a_literal_endpoint_is_not_resolved_through_dns():
    resolution = literal()
    assert resolution.resolved and resolution.source == "literal"
    assert resolution.ipv4 == ("172.67.151.22",)


def test_every_resolved_address_gets_its_own_route():
    resolution = bypass.EndpointResolution(
        host="vps.example.com", port=443, ipv4=("192.0.2.10", "192.0.2.11"), source="dns"
    )
    plan = bypass.plan_bypass(
        resolution,
        tun_name="cfpicker-tun",
        tun_address="198.18.0.1",
        tun_prefix=24,
        egress_resolver=egress(),
    )
    assert plan.ok, plan.problems
    assert [route.destination for route in plan.routes] == ["192.0.2.10", "192.0.2.11"]
    assert all(route.prefix == 32 for route in plan.routes)


def test_an_ipv6_only_endpoint_is_reported_instead_of_silently_ignored():
    resolution = bypass.EndpointResolution(host="v6.example.com", ipv6=("2001:db8::1",), source="dns")
    plan = bypass.plan_bypass(resolution, tun_name="cfpicker-tun", egress_resolver=egress())
    assert plan.unsupported == ("2001:db8::1",)
    assert any("IPv6" in note for note in plan.notes)
    assert not plan.routes


# -------------------------------------------------------------- recursion guard


def test_an_endpoint_inside_the_tunnel_subnet_is_refused():
    resolution = bypass.EndpointResolution(host="10.0.0.1", ipv4=("198.18.0.5",), source="literal")
    plan = bypass.plan_bypass(
        resolution,
        tun_name="cfpicker-tun",
        tun_address="198.18.0.1",
        tun_prefix=24,
        egress_resolver=egress(),
    )
    assert not plan.ok
    assert not plan.routes
    assert "inside the tunnel subnet" in plan.problems[0]


def test_an_egress_that_is_the_tunnel_adapter_is_refused():
    plan = bypass.plan_bypass(
        literal(),
        tun_name="cfpicker-tun",
        tun_address="198.18.0.1",
        egress_resolver=egress(name="cfpicker-tun", index=40, local="198.18.0.1", gateway="0.0.0.0"),
    )
    assert not plan.ok
    assert not plan.routes
    assert "recursive route" in plan.problems[0]


def test_a_missing_gateway_is_a_problem_unless_the_caller_supplies_one():
    broken = bypass.plan_bypass(
        literal(), tun_name="cfpicker-tun", egress_resolver=egress(gateway="")
    )
    assert not broken.ok
    assert "no next hop" in broken.problems[0]

    fixed = bypass.plan_bypass(
        literal(),
        tun_name="cfpicker-tun",
        egress_resolver=egress(gateway="", index=0),
        fallback_gateway="192.168.0.1",
        fallback_interface="Ethernet",
        fallback_interface_index=14,
    )
    assert fixed.ok, fixed.problems
    assert fixed.routes[0].gateway == "192.168.0.1"
    assert fixed.routes[0].interface_index == 14


def test_chaining_through_a_second_vpn_tunnel_is_refused_unless_explicit():
    chained = bypass.plan_bypass(
        literal(),
        tun_name="cfpicker-tun",
        egress_resolver=egress(name="v2RayTun", index=23, local="172.18.0.1", source="other-tunnel"),
    )
    assert not chained.ok
    assert chained.blocked_by == "third_party_vpn_active"
    assert not chained.routes, "the endpoint must not be routed into another VPN"

    allowed = bypass.plan_bypass(
        literal(),
        tun_name="cfpicker-tun",
        egress_resolver=egress(name="v2RayTun", index=23, local="172.18.0.1", source="other-tunnel"),
        allow_foreign_tunnel=True,
    )
    assert allowed.ok, allowed.problems
    assert any("chained" in note for note in allowed.notes)


# ------------------------------------------------------------------- inspection


def test_route_inspection_reads_the_installed_row():
    row = bypass.inspect_route("172.67.151.22", 32, text=ROUTE_PRINT)
    assert row.present
    assert row.gateway == "192.168.0.1"
    assert row.interface == "192.168.0.30"


def test_verify_bypass_accepts_a_route_bound_to_the_physical_interface():
    resolution = literal()
    plan = bypass.plan_bypass(resolution, tun_name="cfpicker-tun", egress_resolver=egress())
    result = bypass.verify_bypass(plan, text=ROUTE_PRINT)
    assert result["ok"], result


def test_verify_bypass_rejects_a_route_that_points_at_the_tunnel():
    resolution = literal()
    plan = bypass.plan_bypass(resolution, tun_name="cfpicker-tun", egress_resolver=egress())
    wrong = ROUTE_PRINT.replace(
        "    172.67.151.22  255.255.255.255      192.168.0.1     192.168.0.30      1",
        "    172.67.151.22  255.255.255.255         On-link        198.18.0.1      1",
    )
    result = bypass.verify_bypass(plan, text=wrong)
    assert not result["ok"]
    assert any("interface" in problem for problem in result["routes"][0]["problems"])


def test_a_reconnected_interface_is_detected(monkeypatch):
    resolution = literal()
    plan = bypass.plan_bypass(resolution, tun_name="cfpicker-tun", egress_resolver=egress())
    monkeypatch.setattr(
        bypass, "find_egress", egress(index=15, local="10.0.0.5", gateway="10.0.0.1")
    )
    changed = bypass.egress_changed(plan)
    assert changed["changed"]
    assert changed["changes"][0]["address"] == "172.67.151.22"


# ------------------------------------------------------------ command generation


def test_the_bypass_route_is_bound_to_its_own_interface():
    adapter = WindowsPlatformAdapter(journal_dir=Path("unused"))
    route = RouteSpec(
        destination="172.67.151.22",
        prefix=32,
        gateway="192.168.0.1",
        interface="Ethernet",
        metric=1,
        purpose="bypass",
        interface_index=14,
    )
    command = adapter._route_add_command(route, ifindex=14)  # noqa: SLF001 - unit seam
    assert command[-2:] == ["if", "14"]
    assert "192.168.0.1" in command


def test_teardown_deletes_the_bypass_route_scoped_to_its_gateway(tmp_path: Path, monkeypatch):
    from cfpicker.vpn import windows as windows_mod

    monkeypatch.setattr(windows_mod.netif, "delete_wintun_adapter", lambda *a, **k: {"deleted": True})
    monkeypatch.setattr(windows_mod, "find_hev_executable", lambda: "")
    monkeypatch.setattr(windows_mod, "find_wintun", lambda *a, **k: None)

    commands: list[list[str]] = []

    def runner(command, **_kwargs):
        commands.append(list(command))

        class Result:
            returncode = 0

        return Result()

    journal_path = tmp_path / "journal" / "vpn-plan-test.json"
    journal_path.parent.mkdir(parents=True)
    journal_path.write_text(
        json.dumps(
            {
                "state": "applying",
                "plan": {"tunnel": {"name": "cfpicker-tun"}},
                "applied": [
                    {
                        "action": "route-add",
                        "route": {
                            "destination": "172.67.151.22",
                            "prefix": 32,
                            "gateway": "192.168.0.1",
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    adapter = WindowsPlatformAdapter(journal_dir=journal_path.parent, run=runner)
    adapter._journal_path = journal_path  # noqa: SLF001 - simulating an applied plan
    adapter.teardown(run=runner)
    deletes = [command for command in commands if "delete" in command]
    assert deletes, commands
    assert "192.168.0.1" in deletes[0], deletes[0]
