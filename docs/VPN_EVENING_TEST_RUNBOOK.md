# VPN evening test — Windows TUN E2E runbook

This is the evening procedure for the real Windows data plane: the engine, a real
client profile, Wintun, hev-socks5-tunnel, Xray and the user's evening network
(mobile hotspot). Everything here was written against the code as it is now; the
parts marked **not yet verified** could not be tested on this machine because
v2RayTun owns the network and a real TUN E2E needs the evening link.

---

## 1. Prerequisites

| Requirement | How it is checked |
| --- | --- |
| Windows 10/11, x64 | `tools/run_evening_vpn_e2e.ps1` step 1 |
| Elevated PowerShell (Wintun needs admin) | `is_elevated()` in the driver |
| `xray.exe` (XTLS Xray-core) | `find_xray()`; pass `-Xray C:\path\xray.exe` if it is not on `PATH` |
| `hev-socks5-tunnel.exe` + `wintun.dll` | `.cache\vpn-forwarder\win64\hev-socks5-tunnel\` next to the forwarder |
| A client profile imported in the picker | `ClientProfileStore` (`%LOCALAPPDATA%\...\client-profiles`, or `CFP_CLIENT_PROFILES_DIR`) |
| The evening network (mobile hotspot), **not** the v2RayTun link | manual: the user switches the adapter before the run |
| Python venv | `.venv\Scripts\python.exe` |

There is no need to edit any source file: the profile is chosen by id or is the
first installed one, and the endpoint is read from the profile.

## 2. Order of execution

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\run_evening_vpn_e2e.ps1
```

Optional parameters:

```
-ProfileId <id>        # pick a profile instead of the first one
-ExternalHost cloudflare.com -ExternalPort 80
-Xray C:\path\xray.exe
-SkipDiagnostics       # skip the read-only pre-flight collector
-DryRun                # pre-flight only: print the routes that would be created, change nothing
-CleanupOnly           # only roll back a journalled run and remove the test adapter
```

The wrapper runs 16 steps:

1. administrator rights;
2. `xray.exe`, `hev-socks5-tunnel.exe`, `wintun.dll`;
3. read-only pre-flight diagnostics (`tools/vpn_diagnostics.py --no-write`);
4. endpoint DNS/literal resolution and TCP reachability on the profile port;
5. physical egress: which adapter and next hop reach the endpoint;
6. bypass plan: the endpoint must stay **outside** the tunnel;
7. profile/secrets presence (never printed);
8. engine start (`connect(mode="tun", allow_system_changes=True)`);
9. TUN present, address and MTU;
10. TCP, UDP and DNS payloads through the tunnel against a local probe endpoint;
11. external IP through the tunnel (`cloudflare.com/cdn-cgi/trace`);
12. fault: the forwarder is stopped — the engine must fail closed;
13. reconnect;
14. ten connect/disconnect cycles;
15. cleanup verification (adapter, bypass route, processes);
16. JSON + Markdown report in `artifacts\vpn-evening\`.

If steps 4–7 fail, the driver exits with code **2 before any system change** and
prints the reason. Exit codes: `0` pass, `1` a check failed, `2` aborted.

## 3. What the user must do

- Switch the machine to the evening network (hotspot) and make sure v2RayTun is
  **disconnected** — not reconfigured, not uninstalled.
- Import/refresh the client profile in the picker if none is installed (the run
  aborts with "no client profile is installed").
- Run the command in an elevated PowerShell.
- Keep the machine awake for the ~2–4 minutes of the run.
- After the run, read `artifacts\vpn-evening\vpn-evening-<stamp>.md`.

## 4. What the script does automatically

- Journals every route and adapter action (`artifacts\vpn-e2e-journal\vpn-plan-*.json`)
  before applying it, so an interrupted run can be rolled back.
- Creates the `cfpicker-tun` Wintun adapter, its IPv4 address, the two `/1`
  tunnel routes (which capture **all** IPv4 traffic) and one `/32` bypass route
  per resolved endpoint address.
- Runs the real data-plane verification the engine performs on `connect`
  (TCP from the tunnel address through hev → Xray SOCKS).
- Injects the forwarder failure, waits for fail-closed, reconnects, runs ten
  cycles.
- Removes the adapter, the routes and the forwarder/Xray processes it started.
- Writes the JSON and Markdown reports, including the fail-closed timings.

## 5. System changes made (and nothing else)

| Change | Rollback |
| --- | --- |
| `cfpicker-tun` Wintun adapter (+ IPv4 `198.18.0.1/24`, MTU) | adapter deleted in `teardown()`; stale device pruned on the next run |
| `0.0.0.0/1` and `128.0.0.0/1` via the tunnel — **this captures all IPv4 traffic** | journalled `route delete <dest> mask <mask> if <tunnel index>`; the row is skipped when its gateway/interface is no longer ours |
| one `/32` endpoint route per resolved IPv4 address via the physical adapter | journalled `route delete <ip> mask 255.255.255.255 <physical gateway> if <physical index>` |
| DNS servers on the `cfpicker-tun` adapter only | the adapter is deleted with the tunnel; the physical adapter's DNS is never touched |
| `xray.exe`, `hev-socks5-tunnel.exe` child processes | stopped in `teardown()`/`shutdown()`; PIDs compared with the pre-run list |

## 6. What is forbidden (and enforced by design)

- No in-place change to the default route: the adapter never edits `0.0.0.0/0`.
  It adds `0.0.0.0/1` + `128.0.0.0/1`, which are **more specific** than the
  default route and therefore win the longest-prefix match. This run is a full
  tunnel: while it is up, every IPv4 destination goes into it. The `0.0.0.0/0`
  row is left untouched only so the machine still routes after the halves are
  deleted.
- No change to the host DNS: `plan.dns` is set on the `cfpicker-tun` adapter
  only (`netsh ... name=cfpicker-tun`), never on the physical adapter.
- A third-party VPN is a hard stop: if another tunnel adapter is up or holds a
  `0.0.0.0/0`/`/1` route, the pre-flight fails with `third_party_vpn` before the
  first change. This script never disables, reconfigures or removes it.
- No firewall rules.
- No touching of v2RayTun: its adapters, routes and processes are only read; a
  plan refuses an endpoint that would resolve into our own subnet.
- No changes on the production VPS, no SQLite/subscription/UUID/token edits.
- No `git reset/checkout/clean`, no commit, no push.

## 6.1 Three modes, and what each one changes

| Mode | How to run it | Routes / adapters / DNS changed |
| --- | --- | --- |
| Safe diagnostic | `tools/vpn_diagnostics.py --no-write`, or the driver with `-DryRun` | none — read-only (`route print`, adapter list, DNS probes, bypass plan) |
| Test tunnel (explicit consent) | the evening script, which asks for an elevated shell and passes `allow_system_changes=True` | `cfpicker-tun` + the two `/1` routes + `/32` bypass per endpoint address + DNS on the tunnel adapter |
| Full VPN | the engine with `connect(mode="tun", allow_system_changes=True)` | the same as the test tunnel, with the forwarder and Xray actually carrying traffic |

A request for `mode="tun"` is never silently downgraded to `proxy-only`: if
routing cannot be installed (another VPN, no bypass, no next hop) the call
fails. Only an *auto-selected* mode degrades, and it reports `proxy-only` in
its status.

## 6.2 Third-party VPN guard

`plan()` reads the adapter list and the IPv4 table (read-only) and refuses when
another tunnel is active: an adapter that is up, or that owns a `0.0.0.0/0` or
`/1` route, and is not ours. The plan then reports
`PlatformError(kind="third_party_vpn_active")` and **no** route, so the
half-default routes can never fight an existing VPN or silently lose to its
lower metric while the engine reports `CONNECTED`.

Overriding the guard is an explicit, separate decision (`allow_foreign_tunnel=True`
on the plan) and is never the default.

## 7. How to tell it succeeded

In `artifacts\vpn-evening\vpn-evening-<stamp>.md`:

- `tcp_through_tun`, `udp_through_tun`, `dns_through_tun` — `PASS` means real
  payloads crossed the tunnel to the probe endpoint.
- `external_ip` — `PASS` with the VPS's address, not the home/hotspot address.
- `bypass_route` — the endpoint `/32` is on the physical adapter, not the tunnel.
- `fail_closed_state`, `fail_closed_tun`, `fail_closed_bypass` — after the
  forwarder died the engine left `CONNECTED` and removed the routes/adapter.
- `reconnect` and `ten_cycles` (`10/10`).
- `cleanup_tun`, `cleanup_bypass`, `cleanup_processes`.

A green `tun_present` alone is **not** a pass: the interface existing proves
nothing about traffic, which is why every check above is separate.

## 8. Cleanup

Normal run: cleanup is automatic (step 15).

After a crash, Ctrl+C or a hard kill:

```
powershell -NoProfile -ExecutionPolicy Bypass -File tools\run_evening_vpn_e2e.ps1 -CleanupOnly
```

That reads the journal, deletes the routes it recorded (scoped to their
gateway), tears the adapter down and prints what it recovered. If the journal is
gone, the manual equivalents are:

```
route delete 0.0.0.0 mask 1 198.18.0.1
route delete 128.0.0.0 mask 1 198.18.0.1
route delete <endpoint> mask 255.255.255.255 <physical-gateway>
```

and removing the `cfpicker-tun` adapter in Device Manager (View → Show hidden
devices). Do **not** remove any other adapter: v2RayTun's adapter is not ours.

## 9. Recovery after a failure

| Symptom | Meaning | Action |
| --- | --- | --- |
| exit `2`, "no physical interface reaches the endpoint" | the hotspot has no usable route/gateway | reconnect the hotspot, rerun |
| exit `2`, "inside the tunnel subnet" | the endpoint resolves into the tunnel range | check the profile address; do not force it |
| exit `2`, check `third_party_vpn` ("another VPN tunnel is active") | v2RayTun (or another client) is still connected | disconnect it, rerun; the script never does this itself |
| `fail_closed_*` FAIL | the engine did not tear down after the forwarder died | stop here, keep the journal, report — this is a blocker for the evening |
| `ten_cycles` FAIL | lifecycle leak | `-CleanupOnly`, rerun once, report if it repeats |
| `cleanup_processes` FAIL | a child survived | kill the named PIDs (`taskkill //F //PID <pid>`), then `-CleanupOnly` |

## 10. Honest status of the checks

Verified on this machine (v2RayTun running, no real TUN tunnel):

- the bypass decision: `resolve_endpoint`, `find_egress`, `plan_bypass`,
  `inspect_route`, `verify_bypass`, `egress_changed` on the live route table;
- `tools/vpn_diagnostics.py --no-write` (read-only, redaction, 44 route rows);
- the route-safety suite (`tests/test_vpn_route_safety.py`): `/0` < `/1` < `/32`
  priority, full-tunnel capture, third-party VPN guard, scoped cleanup;
- the bypass and lifecycle suites on fakes (see `docs/VPN_ROUTE_SAFETY_AUDIT.md`).

Not verified here (needs the evening link):

- any real packet through Wintun → hev → Xray → VPS;
- fail-closed with a real forwarder process;
- the ten real cycles and the real cleanup;
- xray/hev versions actually installed on the evening machine.

Mock-only coverage never counts as a working tunnel: the fake-based tests prove
the engine's bookkeeping, not the data path.
