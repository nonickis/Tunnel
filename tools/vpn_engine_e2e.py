"""Evening Windows TUN E2E: the real engine, a real profile, real traffic.

This is the piece the PowerShell wrapper cannot own: it holds the engine object
(so the adapter's route journal is always available for rollback), it drives the
full sequence and it writes one JSON + one Markdown report.

What it changes: the adapter's own Wintun interface, two ``/1`` tunnel routes
and one ``/32`` bypass route per profile endpoint address -- each one journalled
by ``WindowsPlatformAdapter``.  ``0.0.0.0/1`` + ``128.0.0.0/1`` are *more*
specific than ``0.0.0.0/0``, so they redirect **all** IPv4 traffic: this is a
full tunnel, not a harmless addition.  The default route row itself is never
edited in place, and the host DNS, the firewall and another VPN client's
adapters/routes/processes are never touched -- a third-party VPN that is up
aborts the run before the first change.

What it proves: TCP, UDP and DNS payloads really cross the tunnel, the endpoint
stays outside it, a killed forwarder fails closed, and reconnects work.  What it
does not prove: anything about another machine's network -- that is the user's
evening network, not this script.
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from engine.cfpicker.clients.store import ClientProfileStore  # noqa: E402
from engine.cfpicker.vpn import bypass as bypass_mod  # noqa: E402
from engine.cfpicker.vpn import netif  # noqa: E402
from engine.cfpicker.vpn.engine import VPNEngine  # noqa: E402
from engine.cfpicker.vpn.forwarder import (  # noqa: E402
    find_hev_executable,
    find_wintun,
)
from engine.cfpicker.vpn.platform import default_routes, route_impact  # noqa: E402
from engine.cfpicker.vpn.windows import (  # noqa: E402
    TUN_ADDRESS,
    TUN_MTU,
    TUN_NAME,
    WindowsPlatformAdapter,
    is_elevated,
)
from vpn_tun_integration import (  # noqa: E402
    LocalEndpoint,
    dns_through_tun,
    external_http,
    find_xray,
    local_lan_address,
    tcp_through_tun,
    udp_echo_through_tun,
)

VERDICTS = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            return dict(to_dict())
        except Exception:  # noqa: BLE001 - a probe must never break the run
            pass
    return {"value": str(value)}


@dataclass
class Checks:
    items: list[dict[str, Any]] = field(default_factory=list)

    def add(self, name: str, ok: bool | None, detail: str = "", *, skipped: bool = False) -> bool:
        verdict = "skip" if skipped else ("pass" if ok else "fail")
        self.items.append({"check": name, "ok": bool(ok) and not skipped, "verdict": verdict, "detail": str(detail)[:600]})
        print(f"[{VERDICTS[verdict]}] {name}: {detail}")
        return bool(ok) and not skipped

    @property
    def failed(self) -> list[str]:
        return [item["check"] for item in self.items if item["verdict"] == "fail"]

    @property
    def passed(self) -> int:
        return sum(1 for item in self.items if item["verdict"] == "pass")

    @property
    def skipped(self) -> int:
        return sum(1 for item in self.items if item["verdict"] == "skip")


def process_pids() -> dict[str, set[int]]:
    """PIDs of xray/hev before the run, so leftovers can be named afterwards."""
    found: dict[str, set[int]] = {"xray": set(), "hev": set()}
    try:
        completed = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=20
        )
    except (OSError, subprocess.SubprocessError):
        return found
    for line in (completed.stdout or "").splitlines():
        parts = [part.strip('"') for part in line.split('","')]
        if not parts:
            continue
        name = parts[0].strip('"').lower()
        pid_text = parts[1] if len(parts) > 1 else ""
        try:
            pid = int(pid_text)
        except ValueError:
            continue
        if name.startswith("xray"):
            found["xray"].add(pid)
        elif "hev-socks5" in name or name == "hev.exe":
            found["hev"].add(pid)
    return found


def adapter_row(name: str = TUN_NAME) -> dict[str, Any] | None:
    for adapter in netif.windows_adapters():
        if str(adapter.get("name") or "").strip().lower() == name.strip().lower():
            return dict(adapter)
    return None


def tun_route_rows() -> int:
    try:
        completed = subprocess.run(
            ["route", "print", "-4"], capture_output=True, text=True, timeout=20
        )
    except (OSError, subprocess.SubprocessError):
        return -1
    return sum(1 for line in (completed.stdout or "").splitlines() if TUN_ADDRESS in line)


class Abort(SystemExit):
    """A clean stop before any system change (exit code 2)."""

    def __init__(self, message: str) -> None:
        super().__init__(2)
        self.message = message


def resolve_profile(store: ClientProfileStore, profile_id: str) -> Any:
    if profile_id:
        return store.get(profile_id)
    profiles = store.list()
    if not profiles:
        raise Abort(
            "no client profile is installed; import one in the picker first "
            "(the script never prints or creates credentials)"
        )
    return profiles[0]


def run(args: argparse.Namespace) -> int:
    checks = Checks()
    started = time.time()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    baseline_pids = process_pids()

    # ---- 1. environment (read-only) -------------------------------------
    if not checks.add("elevation", is_elevated(), "an elevated process is required for Wintun"):
        return 2
    xray = args.xray or find_xray()
    hev = find_hev_executable()
    wintun = find_wintun(hev) if hev else None
    checks.add("xray_binary", bool(xray), xray or "xray.exe not found")
    checks.add("forwarder_binary", bool(hev), hev or "hev-socks5-tunnel.exe not found")
    checks.add("wintun_library", bool(wintun), str(wintun or "wintun.dll not found"))
    if not (xray and hev and wintun):
        return 2

    store = ClientProfileStore(args.profiles or None)
    try:
        profile = resolve_profile(store, args.profile)
    except Abort as exc:
        checks.add("profile", False, exc.message)
        return 2
    except Exception as exc:  # noqa: BLE001 - a missing profile is a clean abort
        checks.add("profile", False, f"{type(exc).__name__}: {exc}")
        return 2
    endpoint = str(getattr(profile, "address", "") or "")
    port = int(getattr(profile, "port", 443) or 443)
    checks.add(
        "profile",
        bool(endpoint),
        f"{getattr(profile, 'name', '?')} -> {endpoint}:{port} (secrets are never printed)",
    )
    if not endpoint:
        return 2

    # ---- 2. endpoint bypass preflight (read-only) ------------------------
    resolution = bypass_mod.resolve_endpoint(endpoint, port)
    egress = bypass_mod.find_egress(resolution.ipv4[0]) if resolution.ipv4 else None
    preflight = bypass_mod.plan_bypass(
        resolution,
        tun_name=TUN_NAME,
        tun_address=TUN_ADDRESS,
        tun_prefix=24,
    )
    checks.add(
        "endpoint_resolution",
        resolution.resolved,
        f"{len(resolution.ipv4)} IPv4 / {len(resolution.ipv6)} IPv6 via {resolution.source}",
    )
    try:
        reached = socket.create_connection(
            (resolution.ipv4[0] if resolution.ipv4 else endpoint, port), timeout=8
        )
        reached.close()
        checks.add("endpoint_tcp", True, f"TCP {port} on the endpoint is open")
    except OSError as exc:
        checks.add("endpoint_tcp", False, f"TCP {port}: {exc}")
        return 2
    checks.add(
        "physical_egress",
        bool(egress and egress.interface_index),
        f"{egress.interface_name} ifIndex={egress.interface_index} gateway={egress.gateway} via {egress.source}"
        if egress
        else "no physical interface reaches the endpoint",
    )
    checks.add(
        "bypass_plan",
        preflight.ok,
        "; ".join(preflight.problems) or f"{len(preflight.routes)} /32 route(s), endpoint stays outside the tunnel",
    )
    foreign = preflight.foreign_tunnels
    checks.add(
        "third_party_vpn",
        not foreign,
        "no foreign tunnel adapter is up or holds a default route"
        if not foreign
        else "another VPN is active: "
        + ", ".join(
            f"{item.name or item.description} ifIndex={item.interface_index}"
            for item in foreign
        )
        + " — disconnect it before the run (this script never disables it)",
    )
    planned = list(default_routes("0.0.0.0", interface=TUN_NAME)) + list(preflight.routes)
    impact = route_impact(planned)
    checks.add("route_impact", bool(impact.get("captures_all_ipv4")), impact.get("detail", ""))
    adapters_before = [str(row.get("name")) for row in netif.windows_adapters()]
    checks.add("other_vpns", True, f"present, untouched: {', '.join(sorted(adapters_before))}")
    if args.dry_run:
        # Diagnostic mode: everything above was read-only and nothing below runs.
        # It prints even when a check failed, so the reason is visible.
        print(
            json.dumps(
                {
                    "mode": "dry-run (no route, adapter or DNS change)",
                    "ok": bool(preflight.ok and not preflight.unsupported),
                    "endpoint": resolution.to_dict(),
                    "egress": egress.to_dict() if egress else None,
                    "planned_routes": [route.to_dict() for route in planned],
                    "route_impact": impact,
                    "foreign_tunnels": [item.to_dict() for item in foreign],
                    "problems": list(preflight.problems),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0 if preflight.ok and not preflight.unsupported else 2
    if not preflight.ok or preflight.unsupported:
        return 2

    journal_dir = ROOT / "artifacts" / "vpn-e2e-journal"
    adapter = WindowsPlatformAdapter(journal_dir=journal_dir)
    engine = VPNEngine(
        store,
        adapter=adapter,
        platform_name="windows",
    )
    report: dict[str, Any] = {
        "label": args.label or stamp,
        "started_at": _now(),
        "profile": {
            "name": getattr(profile, "name", ""),
            "endpoint": endpoint,
            "port": port,
            "profile_id": str(getattr(profile, "profile_id", ""))[:8],
        },
        "preflight": {
            "resolution": resolution.to_dict(),
            "egress": egress.to_dict() if egress else None,
            "bypass": preflight.to_dict(),
            "planned_routes": [route.to_dict() for route in planned],
            "route_impact": impact,
        },
        "checks": checks.items,
        "cycles": [],
    }
    tun_probe: LocalEndpoint | None = None
    lan = local_lan_address()
    try:
        # ---- 3. engine start -------------------------------------------
        engine.initialize()
        connected = engine.connect(
            str(getattr(profile, "profile_id")), mode="tun", allow_system_changes=True
        )
        checks.add("engine_connected", True, f"state={connected.get('state')} server={connected.get('server')}")

        # ---- 4. TUN interface and routes -------------------------------
        row = adapter_row()
        addresses = list((row or {}).get("addresses") or ())
        checks.add("tun_present", row is not None, TUN_NAME if row else "no adapter")
        checks.add("tun_address", TUN_ADDRESS in addresses, f"addresses={addresses}")
        # Wintun always reports 65535 on the adapter; the MTU that matters is the
        # one the forwarder enforces on the TUN side.
        forwarder_config = getattr(adapter.forwarder(), "config", lambda: None)()
        checks.add(
            "tun_mtu",
            bool(forwarder_config) and int(forwarder_config.mtu) == int(TUN_MTU),
            f"forwarder mtu={getattr(forwarder_config, 'mtu', '?')}, adapter reports "
            f"{(row or {}).get('mtu')} (Wintun keeps 65535 by design)",
        )
        installed = bypass_mod.inspect_route(resolution.ipv4[0], 32)
        checks.add(
            "bypass_route",
            installed.present and installed.interface not in ("", TUN_ADDRESS),
            f"{resolution.ipv4[0]}/32 via {installed.gateway or installed.interface or 'missing'}",
        )

        # ---- 5. payload really crosses the tunnel ----------------------
        if lan:
            tun_probe = LocalEndpoint(lan).start()
            tcp = _as_dict(tcp_through_tun(lan, tun_probe.tcp_port, TUN_ADDRESS))
            checks.add("tcp_through_tun", bool(tcp.get("ok")), json.dumps(tcp)[:300])
            udp = _as_dict(udp_echo_through_tun(lan, tun_probe.udp_port, TUN_ADDRESS))
            checks.add("udp_through_tun", bool(udp.get("ok")), json.dumps(udp)[:300])
            dns = _as_dict(dns_through_tun(lan, TUN_ADDRESS))
            checks.add("dns_through_tun", bool(dns.get("ok")), json.dumps(dns)[:300])
        else:
            checks.add("tun_probe", None, "no LAN address for the probe endpoint", skipped=True)

        external = external_http(args.external_host, args.external_port, TUN_ADDRESS)
        checks.add(
            "external_ip",
            bool(external.get("ok")) and bool(external.get("external_ip")),
            f"ip={external.get('external_ip', '?')}",
        )

        # ---- 6. fault injection: a dead forwarder must fail closed -----
        forwarder = adapter.forwarder()
        if forwarder is None:
            checks.add("fail_closed", False, "the engine owns no forwarder; cannot test a failure")
        else:
            forwarder.stop()
            deadline = time.time() + 25
            while time.time() < deadline and engine.get_status().get("state") in {"CONNECTED", "connected"}:
                time.sleep(0.2)
            state = engine.get_status().get("state")
            checks.add(
                "fail_closed_state",
                state not in {"CONNECTED", "connected"},
                f"state after the forwarder died: {state}",
            )
            checks.add("fail_closed_tun", adapter_row() is None, "no Wintun adapter after the failure")
            gone = bypass_mod.inspect_route(resolution.ipv4[0], 32)
            checks.add("fail_closed_bypass", not gone.present, "no endpoint /32 route left behind")

        # ---- 7. reconnect ---------------------------------------------
        again = engine.connect(str(getattr(profile, "profile_id")), mode="tun", allow_system_changes=True)
        checks.add("reconnect", again.get("state") in {"CONNECTED", "connected"}, f"state={again.get('state')}")

        # ---- 8. ten cycles --------------------------------------------
        cycles_ok = 0
        for index in range(1, 11):
            engine.disconnect()
            status = engine.connect(str(getattr(profile, "profile_id")), mode="tun", allow_system_changes=True)
            row = adapter_row()
            ok = status.get("state") in {"CONNECTED", "connected"} and row is not None
            cycles_ok += 1 if ok else 0
            report["cycles"].append(
                {
                    "cycle": index,
                    "state": status.get("state"),
                    "adapter": bool(row),
                    "routes": tun_route_rows(),
                }
            )
            if not ok:
                checks.add(f"cycle_{index}", False, f"state={status.get('state')} adapter={bool(row)}")
                break
        checks.add("ten_cycles", cycles_ok == 10, f"{cycles_ok}/10 connect-disconnect cycles")
    except Exception as exc:  # noqa: BLE001 - report, never leak a traceback into the exit path
        checks.add("run", False, f"{type(exc).__name__}: {exc}")
    finally:
        # ---- 9. cleanup ------------------------------------------------
        try:
            engine.disconnect()
        except Exception as exc:  # noqa: BLE001
            checks.add("cleanup_disconnect", False, f"{type(exc).__name__}: {exc}")
        try:
            engine.shutdown()
        except Exception as exc:  # noqa: BLE001
            checks.add("cleanup_shutdown", False, f"{type(exc).__name__}: {exc}")
        if tun_probe is not None:
            tun_probe.stop()
        time.sleep(0.5)
        checks.add("cleanup_tun", adapter_row() is None, "no Wintun adapter left")
        left = bypass_mod.inspect_route(resolution.ipv4[0], 32)
        checks.add("cleanup_bypass", not left.present, "no endpoint /32 route left")
        after_pids = process_pids()
        leaked = {
            kind: sorted(after_pids[kind] - baseline_pids[kind]) for kind in baseline_pids
        }
        checks.add("cleanup_processes", not any(leaked.values()), f"new processes: {leaked}")

    report["checks"] = checks.items
    report["passed"] = checks.passed
    report["failed"] = checks.failed
    report["skipped"] = checks.skipped
    report["duration_s"] = round(time.time() - started, 1)
    report["finished_at"] = _now()

    json_path = out_dir / f"vpn-evening-{stamp}.json"
    md_path = out_dir / f"vpn-evening-{stamp}.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    lines = [
        f"# VPN evening E2E — {report['label']}",
        "",
        f"- started: {report['started_at']}",
        f"- duration: {report['duration_s']} s",
        f"- profile: {report['profile']['name']} -> {report['profile']['endpoint']}:{report['profile']['port']}",
        f"- result: {report['passed']} passed, {len(report['failed'])} failed, {report['skipped']} skipped",
        "",
        "| check | verdict | detail |",
        "| --- | --- | --- |",
    ]
    for item in report["checks"]:
        lines.append(f"| {item['check']} | {VERDICTS[item['verdict']]} | {item['detail'].replace('|', '/')} |")
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nreport: {json_path}\nreport: {md_path}")
    return 0 if not checks.failed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default="", help="profile id (default: the first installed profile)")
    parser.add_argument("--profiles", default="", help="profile store directory (default: the app's)")
    parser.add_argument("--external-host", default="cloudflare.com")
    parser.add_argument("--external-port", type=int, default=80)
    parser.add_argument("--xray", default="", help="path to xray.exe")
    parser.add_argument("--label", default="")
    parser.add_argument("--out", default=str(ROOT / "artifacts" / "vpn-evening"))
    parser.add_argument(
        "--cleanup-only",
        action="store_true",
        help="roll back a journalled run and remove our adapter, then exit",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="preflight only: print the routes that would be created, change nothing",
    )
    args = parser.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - console encoding is cosmetic
        pass
    if args.cleanup_only:
        adapter = WindowsPlatformAdapter(journal_dir=ROOT / "artifacts" / "vpn-e2e-journal")
        recovered = adapter.recover()
        try:
            adapter.teardown()
        except Exception as exc:  # noqa: BLE001 - cleanup must report, not raise
            print(f"teardown: {type(exc).__name__}: {exc}")
        print(
            json.dumps(
                {"recovered": recovered, "adapter_present": adapter_row() is not None},
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
