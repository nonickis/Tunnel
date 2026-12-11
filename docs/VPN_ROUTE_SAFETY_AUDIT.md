# Windows VPN route safety audit

Task №21.12.14.1, after №21.12.14. Scope: the IPv4 route that the Windows VPN
engine and the TUN data plane install, and what those routes do to traffic that
is not ours.

Method: reading the code, plus read-only reads of this machine
(`route print -4`, `GetAdaptersAddresses`) and unit tests on fake route
backends. **No route, adapter, DNS entry, firewall rule or process was changed
for this audit; no real TUN was started; v2RayTun was not touched.**

---

## 1. The claim that was wrong

The earlier report said the half-default routes "lose to the existing default
route by prefix length". That is **false**.

Windows selects a route by longest prefix first, then by metric. So:

| Candidate | Prefix | Wins against `0.0.0.0/0`? |
| --- | --- | --- |
| `0.0.0.0/0` (the original default route) | 0 | — |
| `0.0.0.0/1` (0.0.0.0 – 127.255.255.255) | 1 | **yes**, more specific |
| `128.0.0.0/1` (128.0.0.0 – 255.255.255.255) | 1 | **yes**, more specific |
| `<endpoint>/32` (bypass) | 32 | yes, beats both `/1` rows |

The two halves together cover every IPv4 destination. While they exist, the
`0.0.0.0/0` row is still in the table but is never selected: **this is a full
tunnel, not a safer default**. The only things that stay outside are routes that
are *more* specific than the halves — the `/32` bypass for the engine endpoint,
on-link subnets the stack already has, `127.0.0.0/8`, and IPv6 (which has no
route from this build at all, see §10).

Pinned by `tests/test_vpn_route_safety.py`:
`test_a_slash_one_route_beats_the_default_route`,
`test_the_half_default_routes_capture_every_ipv4_destination`,
`test_one_half_alone_does_not_capture_the_other_half`,
`test_a_slash_32_bypass_beats_the_tunnel_for_the_endpoint_only`.

Corrections applied to the docs: `docs/VPN_EVENING_TEST_RUNBOOK.md` §5/§6 and
`docs/VPN_ENGINE.md` §8.

## 2. Every place this build creates a route (Windows)

| # | Site | Real command / API | Destination | Interface | Effect on traffic |
| --- | --- | --- | --- | --- | --- |
| 1 | `windows.py::WindowsPlatformAdapter.apply` | `route.exe add 0.0.0.0 mask 128.0.0.0 0.0.0.0 metric 5 if <tun>` | `0.0.0.0/1` | `cfpicker-tun` (Wintun), on-link | **captures all of 0.0.0.0–127.255.255.255** |
| 2 | same | `route.exe add 128.0.0.0 mask 128.0.0.0 0.0.0.0 metric 5 if <tun>` | `128.0.0.0/1` | `cfpicker-tun`, on-link | **captures all of 128.0.0.0–255.255.255.255** |
| 3 | same | `route.exe add <ip> mask 255.255.255.255 <physical gw> metric 1 if <physical>` | one `/32` per resolved IPv4 endpoint address | the physical NIC | captures only the VPS address, **outside** the tunnel |
| 4 | `netif.set_ipv4_address` | `CreateUnicastIpAddressEntry` on the Wintun LUID (netsh fallback) | the adapter address `198.18.0.1/24` | `cfpicker-tun` | not a route; affects only the tunnel adapter |
| 5 | `netif.set_interface_mtu` | `netsh interface ipv4 set subinterface interface=cfpicker-tun mtu=1500` | — | `cfpicker-tun` | MTU on the tunnel adapter only |
| 6 | `windows.py::_dns_command` | `netsh interface ip set dnsservers name=cfpicker-tun source=static address=1.1.1.1` | — | `cfpicker-tun` | DNS **of the tunnel adapter only**; the physical adapter's DNS is untouched |
| 7 | `android.py` + `CfpickerVpnService.java` | `VpnService.Builder.addRoute` | `/1` halves | `tun0` | Android only, not part of the Windows path |

There is **no** `New-NetRoute`, no `netsh interface ipv4 add route`, and no
write to `0.0.0.0/0` anywhere in the engine. The default route is never edited
in place; the halves are added next to it.

## 3. What Wintun itself creates

Wintun is a driver, not a routing component: it creates the adapter, and
`hev-socks5-tunnel` owns it. **Wintun installs no route.** The engine assigns
`198.18.0.1/24`, sets the MTU and adds the routes above bound to the adapter's
index. The address is written through the IP Helper API instead of `netsh`
because `netsh name=cfpicker-tun` can silently fail when a stale adapter with
the same name exists (see `netif.set_ipv4_address`).

## 4. What is removed on disconnect and after a crash

`teardown()` reads the journal, deletes the routes it recorded, then deletes the
adapter, and it stops the forwarder **before** the routes go away, so no packet
is forwarded into a routing hole. `recover()` does the same for journals left by
a process that died, and also kills the journal's forwarder PID and prunes the
adapter.

Defects found by this audit and fixed:

| # | Defect | Consequence | Fix |
| --- | --- | --- | --- |
| D1 | The report claimed `/1` loses to `/0` | A false "safe for other VPNs" statement | corrected in code docstrings, runbook, `VPN_ENGINE.md`, and pinned by tests |
| D2 | `recover()` deleted with `route delete <dest> mask <mask>` only | could delete a **user's or another VPN's** route with the same prefix | scoped delete (gateway + `if <index>`) and an ownership check against the live table |
| D3 | Tunnel-route deletes in `teardown()` were unscoped (gateway `0.0.0.0` was skipped) | same-prefix row of another adapter could be removed | the index used at add time is journalled as `used_index` and passed to `route delete ... if <index>` |
| D4 | `journal["applied"]` was written only after a *fully* successful apply | any failure mid-apply restored **nothing**: `/1` rows stayed on a dead adapter → all IPv4 blackholed | each successful `route add` is journalled immediately; a rejected add tears down at once; DNS is applied only after every route succeeded |
| D5 | The forwarder was published only on success | a failure during `apply` left `hev` running and holding the adapter | it is published right after `start()`, so teardown stops it |
| D6 | Legacy journals have no `used_index` | on-link deletes could not be scoped | the tunnel's own index is looked up (read-only) before deleting; a row whose gateway/interface no longer matches the journal is skipped |
| D7 | One of several VPS IPv4 addresses failing to bypass only produced a note | a routing loop for that one address while the tunnel ran | any problem fails the plan (`bypass_unavailable`) |
| D8 | No guard against a third-party VPN | our `/1` rows (metric 5) would lose to v2RayTun's metric-0 split while the engine reported `CONNECTED` on a tunnel carrying nothing — or override it | `PlatformError(kind="third_party_vpn_active")`, no route installed |
| D9 | An explicit `mode="tun"` was silently downgraded to `proxy-only` when the plan was refused | "connected" reported for a tunnel that was never installed | a refused **explicit** request now raises; only an auto-selected mode degrades |

Pinned by `test_teardown_deletes_only_the_routes_it_installed`,
`test_teardown_leaves_a_same_prefix_route_that_is_not_ours`,
`test_teardown_skips_a_route_that_was_already_removed`,
`test_recover_is_scoped_too`, `test_recover_does_not_touch_a_route_that_is_not_ours`,
`test_a_rejected_route_rolls_back_and_never_changes_dns`,
`test_a_successful_apply_journals_every_route_with_its_index`,
`test_an_explicit_tun_request_is_not_silently_downgraded`.

## 5. Bypass correctness (the VPS stays on the physical NIC)

`bypass.plan_bypass` refuses to build a `/32` unless:

* the address resolved (literal or DNS, **every** A record gets its own route);
* the address is not inside the tunnel subnet (`198.18.0.0/24`);
* an egress adapter and its **index** were found, and it is not the tunnel;
* a next hop exists and is not inside the tunnel subnet;
* the next hop is on-link for the source address (checked read-only; unknown is
  reported as a note, not silently assumed).

After `apply()`, `verify_bypass()` reads the live table and requires the
installed row to have the planned gateway **and** the physical interface; a
mismatch raises `bypass_unverified` and tears the tunnel down.
`bypass_status()` re-checks and reports `changed` when the physical interface
was reconnected (new gateway/index/address).

## 6. Recursion: Xray → VPS never enters our own TUN

Two independent mechanisms:

1. the `/32` bypass is more specific than the `/1` rows, so the kernel sends
   the endpoint out of the physical NIC even while the tunnel owns everything
   else;
2. the plan refuses to run at all if the computed egress is the tunnel adapter,
   the gateway is inside the tunnel subnet, or the endpoint address is inside it.

`test_a_slash_32_bypass_beats_the_tunnel_for_the_endpoint_only` pins (1);
`test_an_endpoint_inside_the_tunnel_subnet_is_refused`,
`test_an_egress_that_is_the_tunnel_adapter_is_refused` and
`test_a_bypass_gateway_inside_the_tunnel_subnet_is_refused` pin (2).

## 7. Third-party VPN guard — and why prefix matching was not enough

Read-only check on this machine while writing this audit:

```
v2RayTun   index 13   "sing-tun Tunnel"   up   172.16.0.1   88 IPv4 routes
Ethernet   index 14   "Realtek PCIe GbE"   up   192.168.0.30 0.0.0.0/0 metric 25
```

v2RayTun installs **no** `0.0.0.0/0` and **no** `/1` row — it installs 88
fragmented rows (`0.0.0.0/8`, `1.0.0.0/16`, …) with the real next hop
`172.16.0.2` and metric 0. A guard that only looked for `/0`/`/1` would have
missed the live VPN on the very machine the evening test will run on.

`bypass.foreign_tunnels()` therefore flags an adapter when it is tunnel-named
(`cfpicker`, `wintun`, `tun`, `tap`, `vpn`, `socks`, `wireguard`, `tailscale`,
`zerotier`, `openvpn`, `clash`, `sing-tun`) and is up or owns default-ish
routes, and it reports whether that adapter's routes cover the whole IPv4 space
and how many rows it owns. A physical adapter with its own `0.0.0.0/0` is
**not** flagged (pinned by
`test_a_physical_adapter_with_the_default_route_is_not_foreign`).

Result with v2RayTun running today:

```
['v2RayTun (up, 88 IPv4 routes)']
```

so `plan(mode="tun")` on this machine now fails with
`kind="third_party_vpn_active"` and installs nothing. That is the intended
behaviour, not a bug: the evening run requires v2RayTun to be disconnected
first, and the script never disconnects it.

## 8. Three modes

| Mode | Entry point | Routes / adapter / DNS changed |
| --- | --- | --- |
| Safe diagnostic | `tools/vpn_diagnostics.py --no-write`; `tools/vpn_engine_e2e.py --dry-run` | **none** — read-only table/adapter/DNS probes and the bypass plan |
| Test tunnel (explicit consent) | `tools/run_evening_vpn_e2e.ps1` / `connect(mode="tun", allow_system_changes=True)` | `cfpicker-tun` adapter, two `/1`, one `/32` per endpoint address, DNS on the tunnel adapter |
| Full VPN | the engine, same flags, real traffic | the same routes, with hev + Xray carrying the packets |

`--dry-run` prints the endpoint, the egress, every route that *would* be
created, the coverage impact and the foreign tunnels, and exits without the
first change.

## 9. Tests

| File | Tests | What it pins |
| --- | --- | --- |
| `tests/test_vpn_route_safety.py` | 29 | `/0` < `/1` < `/32` priority, full-tunnel coverage, third-party VPN detection (including the fragmented shape), per-address bypass, gateway-in-tunnel refusal, scoped cleanup and ownership skip, fail-fast apply with DNS untouched, explicit-mode refusal |
| `tests/test_vpn_bypass.py` | 12 | resolution, egress, plan, verify, chaining refusal, scoped teardown |
| `tests/test_vpn_lifecycle_stress.py` | 11 | ten cycles, crash fail-closed, mid-apply exception |
| `tests/test_vpn_diagnostics_report.py` | 6 | redaction and report shape |

Run:

```
.venv\Scripts\python.exe -m pytest tests\test_vpn_route_safety.py tests\test_vpn_bypass.py ^
    tests\test_vpn_engine.py tests\test_vpn_forwarder.py tests\test_vpn_lifecycle_stress.py ^
    tests\test_vpn_diagnostics_report.py -o addopts="" -q -p no:cacheprovider
```

All fake-backed: no route backend on this machine was exercised.

## 10. Can the evening E2E run safely with v2RayTun off and a hotspot?

**Yes, with the conditions below** — and it will now abort instead of guessing
when they are not met.

* v2RayTun disconnected (its adapter gone or down → the guard passes). If any
  tunnel adapter is still up, the run stops with `third_party_vpn` before the
  first change; the script does not disable it.
* an imported client profile, elevated PowerShell, `hev` + `wintun.dll` +
  `xray.exe` present;
* the pre-flight must show every endpoint IPv4 address bypassed on the physical
  NIC with its index, and a next hop that is not inside `198.18.0.0/24`.

Known limits, stated rather than hidden:

* **IPv6 is not tunneled and not bypassed.** This build adds no IPv6 route and
  no IPv6 `/128`. No recursion is possible, but if the hotspot provides IPv6,
  that traffic does not use the tunnel — a leak, not a loop. The report says
  `captures_ipv6: false`.
* While the tunnel is up, **all** IPv4 traffic is redirected, including LAN and
  any other VPN client's traffic; the local probe deliberately relies on that.
* No kill switch: if the forwarder dies, the routes are removed and traffic
  returns to the plain default route. The engine reports that state; it does not
  claim a firewall kill switch it does not have.
* Windows accepting `route delete ... if <index>` on a Wintun route, and
  `route add ... if <index>` with the physical index, is verified only by
  `route.exe` semantics and fake runners here — the evening run is the first
  real exercise of those exact commands.
* A route rejected by the OS mid-apply is tested with a fake runner only.

## 11. Not verified by this audit

* any real packet through Wintun → hev → Xray → VPS (needs the evening link);
* real `route add`/`route delete` acceptance on hardware (no route was changed);
* random Windows builds, VPN drivers other than `sing-tun`/`wintun`;
* Android (the `/1` halves there are the same semantics, but the platform has
  no forwarder and no device test).
