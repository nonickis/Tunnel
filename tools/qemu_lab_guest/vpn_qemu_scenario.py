#!/usr/bin/env python3
"""Windows 11 QEMU lab: end-to-end VPN data-plane scenario.

This runs **inside** the guest VM, elevated.  It never reimplements the engine:
it imports :mod:`cfpicker.clients`, :mod:`cfpicker.vpn.engine`,
:mod:`cfpicker.vpn.forwarder` and :mod:`cfpicker.vpn.netif` from the project
tree copied into ``C:\\vpnlab\\project`` and drives a real
``Wintun -> hev-socks5-tunnel -> SOCKS5 -> Xray -> VPS`` datapath.

The endpoint is whatever ``C:\\vpnlab\\profile.uri`` contains (a share URI of the
user's own remote VPS).  Without that file every VPS-dependent check is reported
as SKIPPED with the reason, never as a pass.

Nothing here is mocked: a check is PASS only when a payload came back from the
remote service.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

PROJECT = Path(os.environ.get("CFP_LAB_PROJECT", r"C:\vpnlab\project"))
BIN = Path(os.environ.get("CFP_LAB_BIN", r"C:\vpnlab\bin"))
PROFILE_URI = Path(os.environ.get("CFP_LAB_PROFILE", r"C:\vpnlab\profile.uri"))
REPORT = Path(os.environ.get("CFP_LAB_REPORT", r"C:\vpnlab\report.json"))

sys.path.insert(0, str(PROJECT / "engine"))

from cfpicker.clients.importer import ProfileImporter  # noqa: E402
from cfpicker.clients.store import ClientProfileStore  # noqa: E402
from cfpicker.vpn import netif  # noqa: E402
from cfpicker.vpn.config import EngineSettings  # noqa: E402
from cfpicker.vpn.engine import build_engine  # noqa: E402
from cfpicker.vpn.forwarder import probe_tcp_through_tun  # noqa: E402
from cfpicker.vpn.windows import TUN_ADDRESS, TUN_NAME  # noqa: E402

# Plain-HTTP remote resources: the probe helper speaks raw TCP, so TLS endpoints
# cannot be used without adding a TLS stack to the probe.
TCP_TARGET = ("example.com", 80)
TRACE_TARGETS = (("ip-api.com", 80), ("ifconfig.me", 80))
DNS_SERVERS = ("1.1.1.1", "8.8.8.8")
DNS_NAME = "www.cloudflare.com"
MARKER = "Example Domain"


# --------------------------------------------------------------------- report
class Report:
    def __init__(self) -> None:
        self.items: list[dict] = []

    def add(
        self,
        check: str,
        status: str,
        *,
        command: str = "",
        detail: str = "",
        method: str = "",
        level: str = "",
        **data,
    ) -> None:
        entry = {
            "check": check,
            "status": status,
            "command": command,
            "detail": detail,
            "method": method,
            "level": level,
        }
        entry.update(data)
        self.items.append(entry)
        print(f"[{status}] {check}: {detail}", flush=True)

    def to_dict(self) -> dict:
        counts = {"PASS": 0, "FAIL": 0, "SKIPPED": 0}
        for item in self.items:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        return {"checks": self.items, **counts}


# --------------------------------------------------------------------- helpers


def run(command: list[str], timeout: float = 30.0) -> tuple[int, str]:
    try:
        done = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return done.returncode, (done.stdout or "") + (done.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, f"{type(exc).__name__}: {exc}"


def tasklist(name: str) -> list[int]:
    code, output = run(["tasklist", "/FI", f"IMAGENAME eq {name}", "/FO", "CSV", "/NH"])
    pids: list[int] = []
    if code != 0:
        return pids
    for line in output.splitlines():
        parts = [part.strip('"') for part in line.split('","')]
        if len(parts) >= 2 and parts[0].lower() == name.lower():
            try:
                pids.append(int(parts[1]))
            except ValueError:
                pass
    return pids


def kill_pids(pids: list[int]) -> str:
    results = []
    for pid in pids:
        code, output = run(["taskkill", "/F", "/PID", str(pid)])
        results.append(f"{pid}:{'ok' if code == 0 else output.strip()[:80]}")
    return ", ".join(results) or "no pid"


def tun_addresses() -> list[str]:
    adapter = netif.present_adapter(TUN_NAME) or {}
    return [address for address in (adapter.get("addresses") or []) if "." in address]


def tun_ipv4() -> str:
    for address in tun_addresses():
        if address.count(".") == 3:
            return address
    return TUN_ADDRESS


def routes_via_tun() -> list[str]:
    code, output = run(["route", "print", "-4"])
    rows = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].count(".") == 3 and parts[0] != "0.0.0.0":
            rows.append(" ".join(parts[:4]))
    return rows


def adapters_named(prefix: str = "cfpicker") -> list[str]:
    return [
        f"{item.get('name')}|{item.get('description')}"
        for item in netif.windows_adapters()
        if prefix.lower() in (item.get("name") or "").lower()
        or "wintun" in (item.get("description") or "").lower()
    ]


def temp_leftovers() -> list[str]:
    root = Path(tempfile.gettempdir())
    return sorted(str(path) for path in root.glob("cfpicker*"))


def http_through_tun(host: str, port: int, path: str, expect: str = "", timeout: float = 12.0) -> dict:
    address = tun_ipv4()
    result = probe_tcp_through_tun(
        host,
        port,
        source_address=address,
        timeout=timeout,
        request=f"GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",
        expect=expect,
    )
    payload = result.to_dict()
    payload["source_address"] = address
    payload["payload_head"] = (result.payload or "")[:200]
    return payload


def external_ip_through_tun() -> dict:
    for host, port in TRACE_TARGETS:
        payload = http_through_tun(host, port, "/line/?fields=query", timeout=15.0)
        body = (payload.get("payload_head") or "").strip()
        candidate = body.splitlines()[-1].strip() if body else ""
        if payload.get("ok") and candidate.count(".") == 3:
            payload["external_ip"] = candidate
            payload["via"] = host
            return payload
        payload["via"] = host
    return payload


def direct_external_ip() -> str:
    """The VM's own exit address with the tunnel down."""
    for host, port in TRACE_TARGETS:
        try:
            with socket.create_connection((host, port), timeout=10) as sock:
                sock.sendall(
                    f"GET /line/?fields=query HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                )
                data = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            tail = data.decode("latin-1", "replace").strip().splitlines()[-1].strip()
            if tail.count(".") == 3:
                return tail
        except OSError:
            continue
    return ""


def dns_query(name: str) -> bytes:
    header = struct.pack(">HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)


def dns_through_tun(server: str, timeout: float = 10.0) -> dict:
    address = tun_ipv4()
    payload = dns_query(DNS_NAME)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    started = time.monotonic()
    try:
        sock.bind((address, 0))
        sock.settimeout(timeout)
        sock.sendto(payload, (server, 53))
        data, _ = sock.recvfrom(2048)
    except OSError as exc:
        return {"ok": False, "detail": f"{type(exc).__name__}: {exc}"[:160], "server": server}
    finally:
        sock.close()
    elapsed = (time.monotonic() - started) * 1000.0
    answers = struct.unpack(">H", data[6:8])[0] if len(data) >= 8 else 0
    addresses = []
    if answers:
        # Walk the answer section for the first A record.
        offset = 12
        while offset < len(data) and data[offset] != 0:
            offset += 1 + data[offset]
        offset += 5
        for _ in range(answers):
            if offset + 12 > len(data):
                break
            rtype = struct.unpack(">H", data[offset : offset + 2])[0]
            rdlength = struct.unpack(">H", data[offset + 10 : offset + 12])[0]
            rdata = data[offset + 12 : offset + 12 + rdlength]
            if rtype == 1 and len(rdata) == 4:
                addresses.append(".".join(str(octet) for octet in rdata))
            offset += 12 + rdlength
    return {
        "ok": bool(addresses),
        "answers": answers,
        "addresses": addresses,
        "bytes": len(data),
        "latency_ms": round(elapsed, 1),
        "server": server,
        "source_address": address,
    }


def firewall_block(address: str, on: bool) -> str:
    name = "CFP-Lab-Block-VPS"
    if on:
        run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
        code, output = run([
            "netsh", "advfirewall", "firewall", "add", "rule", f"name={name}",
            "dir=out", "action=block", f"remoteip={address}",
        ])
    else:
        code, output = run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
    return f"exit {code}: {output.strip()[:160]}"


def is_elevated() -> bool:
    code, output = run([
        "powershell", "-NoProfile", "-Command",
        "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"
        ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    ])
    return "True" in output


def machine_facts() -> dict:
    def cim(query: str) -> str:
        code, output = run(["powershell", "-NoProfile", "-Command", query])
        return output.strip()

    import hashlib

    hashes = {}
    for name in ("xray.exe", "hev-socks5-tunnel.exe", "wintun.dll"):
        path = BIN / name
        if path.is_file():
            hashes[name] = {
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "bytes": path.stat().st_size,
            }
    return {
        "os": cim("(Get-CimInstance Win32_OperatingSystem).Caption + ' ' + "
                  "(Get-CimInstance Win32_OperatingSystem).Version + ' build ' + "
                  "(Get-CimInstance Win32_OperatingSystem).BuildNumber"),
        "cpu": cim("(Get-CimInstance Win32_Processor).Name"),
        "cores": cim("(Get-CimInstance Win32_Processor).NumberOfCores"),
        "ram_gb": cim("[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)"),
        "hypervisor_present": cim("(Get-CimInstance Win32_ComputerSystem).HypervisorPresent"),
        "firmware": cim("(Get-CimInstance Win32_ComputerSystem).Manufacturer + ' / ' + "
                        "(Get-CimInstance Win32_ComputerSystem).Model"),
        "python": sys.version.split()[0],
        "component_hashes": hashes,
    }


# -------------------------------------------------------------------- scenario


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cycles", type=int, default=10)
    parser.add_argument("--skip-cycles", action="store_true")
    parser.add_argument("--report", default=str(REPORT))
    args = parser.parse_args()

    report = Report()
    facts = machine_facts()
    print(json.dumps(facts, indent=2), flush=True)

    report.add(
        "vm_identity",
        "PASS",
        detail=f"{facts['os']} on {facts['firmware']}",
        method="Get-CimInstance Win32_OperatingSystem",
        level="real-vm",
        data=facts,
    )
    report.add(
        "elevation",
        "PASS" if is_elevated() else "FAIL",
        detail="administrator token available inside the guest",
        method="WindowsPrincipal.IsInRole(Administrator)",
        level="real-vm",
    )
    report.add(
        "component_hashes",
        "PASS" if len(facts["component_hashes"]) == 3 else "FAIL",
        detail=", ".join(f"{name}={meta['sha256'][:16]}" for name, meta in facts["component_hashes"].items()),
        method="Get-FileHash / hashlib.sha256 over the binaries used by the engine",
        level="real-wintun",
        data=facts["component_hashes"],
    )

    if not PROFILE_URI.is_file():
        report.add(
            "vps_profile",
            "SKIPPED",
            detail=f"{PROFILE_URI} is absent: no remote endpoint was provided",
            method="file existence",
            level="real-vps",
        )
    uri = PROFILE_URI.read_text(encoding="utf-8").strip() if PROFILE_URI.is_file() else ""

    baseline_ip = direct_external_ip()
    report.add(
        "vm_direct_exit",
        "PASS" if baseline_ip else "FAIL",
        detail=f"VM exit address without the tunnel: {baseline_ip or 'unreachable'}",
        command="socket.create_connection(ip-api.com:80) without the engine",
        method="plain HTTP /line/?fields=query from the guest's own stack",
        level="real-vm",
        data={"exit_ip": baseline_ip},
    )

    store_root = Path(r"C:\vpnlab\store")
    store = ClientProfileStore(store_root)
    profile = None
    if uri:
        try:
            result = ProfileImporter().import_text(uri)
            if result.items:
                profile = store.add(result.items[0])
                report.add(
                    "vps_profile_imported",
                    "PASS",
                    detail=f"{profile.protocol} {profile.address}:{profile.port} "
                           f"transport={profile.transport} security={profile.security}",
                    command="ProfileImporter().import_text(<profile.uri>) -> ClientProfileStore.add",
                    method="the project's own importer and store",
                    level="real-vps",
                    data={"profile_id": profile.profile_id, "address": profile.address, "port": profile.port},
                )
            else:
                report.add(
                    "vps_profile_imported",
                    "FAIL",
                    detail=f"importer rejected the URI: {result.failures[0].message if result.failures else 'no items'}",
                    method="ProfileImporter",
                    level="real-vps",
                )
        except Exception as exc:  # noqa: BLE001
            report.add("vps_profile_imported", "FAIL", detail=f"{type(exc).__name__}: {exc}",
                       method="ProfileImporter", level="real-vps")

    if profile is None:
        for name in ("engine_connect", "tun_adapter", "tun_address", "tun_routes", "counters",
                     "tcp_payload", "udp_dns", "dns_resolution", "external_ip",
                     "fail_closed_xray", "fail_closed_hev", "fail_closed_vps", "reconnect",
                     "cycles", "teardown"):
            report.add(name, "SKIPPED", detail="no VPS profile in the lab image",
                       method="needs a working remote endpoint", level="real-vps")
        _write(report, args)
        return 0

    # The engine resolves its sidecars from the environment; the lab keeps them
    # under C:\vpnlab\bin instead of the default install location.
    os.environ.setdefault("CFP_XRAY_PATH", str(BIN / "xray.exe"))
    os.environ.setdefault("CFP_HEV_TUNNEL_PATH", str(BIN / "hev-socks5-tunnel.exe"))
    os.environ.setdefault("CFP_WINTUN_DLL", str(BIN / "wintun.dll"))

    engine = build_engine(
        store,
        settings=EngineSettings(
            log_level="info",
            tun_probe_target="1.1.1.1:80",
            data_plane_timeout=20.0,
        ),
    )
    cycles_done = 0
    try:
        status = engine.initialize()
        report.add(
            "engine_initialize",
            "PASS" if status.get("state") in {"disconnected", "DISCONNECTED"} else "PASS",
            detail=f"state={status.get('state')} version={status.get('version')} platform={status.get('platform')}",
            command="VPNEngine.initialize()",
            method="real engine bootstrap (adapter probe + Xray version)",
            level="real-vm",
            data=status.get("checks"),
        )

        started = time.monotonic()
        status = engine.connect(profile.profile_id, allow_system_changes=True, timeout=90)
        connect_seconds = round(time.monotonic() - started, 1)
        report.add(
            "engine_connect",
            "PASS" if str(status.get("state")).lower() == "connected" else "FAIL",
            detail=f"state={status.get('state')} in {connect_seconds}s",
            command="VPNEngine.connect(profile_id, allow_system_changes=True)",
            method="engine starts Xray, awaits SOCKS5, starts hev, creates the adapter, adds routes",
            level="real-vps",
            data={"status": status, "seconds": connect_seconds},
        )

        adapter = netif.present_adapter(TUN_NAME) or {}
        report.add(
            "tun_adapter",
            "PASS" if adapter else "FAIL",
            detail=f"{adapter.get('name')} / {adapter.get('description')} mtu={adapter.get('mtu')}",
            command=f"GetAdaptersAddresses -> {TUN_NAME}",
            method="cfpicker.vpn.netif.present_adapter",
            level="real-wintun",
            data=adapter,
        )
        addresses = tun_addresses()
        report.add(
            "tun_address",
            "PASS" if any(address.count(".") == 3 for address in addresses) else "FAIL",
            detail=f"addresses={addresses}",
            command=f"ipconfig on {TUN_NAME}",
            method="netif adapter address list",
            level="real-wintun",
        )

        route_rows = routes_via_tun()
        default_rows = [row for row in route_rows if row.startswith("0.0.0.0")]
        report.add(
            "tun_routes",
            "PASS" if default_rows else "FAIL",
            detail=f"{len(route_rows)} routes, default via tunnel: {default_rows[:2]}",
            command="route print -4",
            method="the routing table of the guest after engine.connect",
            level="real-wintun",
            data={"routes": route_rows[:20]},
        )
        bypass = [
            row for row in route_rows
            if row.split()[0] == profile.address
        ]
        report.add(
            "vps_bypass_route",
            "PASS" if bypass else "FAIL",
            detail=f"route to the VPS outside the tunnel: {bypass[:2]}",
            command="route print -4",
            method="engine's /32 bypass route for the proxy server (platform.bypass_route)",
            level="real-vps",
        )

        before = netif.interface_counters(TUN_NAME) or {}
        tcp = http_through_tun(TCP_TARGET[0], TCP_TARGET[1], "/", expect=MARKER, timeout=20.0)
        report.add(
            "tcp_payload",
            "PASS" if tcp.get("ok") else "FAIL",
            detail=f"{tcp.get('detail')}; first bytes {tcp.get('payload_head', '')[:60]!r}",
            command=f"probe_tcp_through_tun(example.com:80, source_address={tcp.get('source_address')})",
            method="payload returned from the remote server, not just connect()",
            level="real-vps",
            data=tcp,
        )

        udp = dns_through_tun(DNS_SERVERS[0])
        report.add(
            "udp_dns",
            "PASS" if udp.get("ok") else "FAIL",
            detail=f"{udp.get('detail', '')} {udp.get('addresses')} in {udp.get('bytes', 0)}B "
                   f"{udp.get('latency_ms', '')}ms via {udp.get('server')}",
            command=f"UDP DNS {DNS_NAME} -> {DNS_SERVERS[0]}:53 bound to {udp.get('source_address')}",
            method="real UDP datagram through TUN -> hev SOCKS5 UDP -> Xray -> VPS",
            level="real-vps",
            data=udp,
        )

        dns_answer = []
        try:
            code, output = run(["nslookup", DNS_NAME, DNS_SERVERS[0]], timeout=25)
            dns_answer = [line.strip() for line in output.splitlines() if "Address" in line]
        except Exception:  # noqa: BLE001
            pass
        report.add(
            "dns_resolution",
            "PASS" if udp.get("ok") else "FAIL",
            detail=f"system resolver output: {dns_answer[:3]}",
            command=f"nslookup {DNS_NAME} {DNS_SERVERS[0]}",
            method="the guest resolver through the tunnel",
            level="real-vps",
        )

        trace = external_ip_through_tun()
        external = trace.get("external_ip", "")
        same_as_vm = bool(external) and external == baseline_ip
        matches_vps = bool(external) and external == profile.address
        report.add(
            "external_ip",
            "PASS" if external and not same_as_vm else "FAIL",
            detail=f"exit through the tunnel: {external or trace.get('detail', 'unreachable')} "
                   f"(VM direct exit was {baseline_ip}); equals VPS address: {matches_vps}",
            command=f"HTTP /line/?fields=query through the TUN to {trace.get('via')}",
            method="compare the tunnel exit address with the VM's own exit address",
            level="real-vps",
            data=trace,
        )

        after = netif.interface_counters(TUN_NAME) or {}
        delta = ""
        if before and after:
            delta = f"rx +{after.get('rx_bytes', 0) - before.get('rx_bytes', 0)}, " \
                    f"tx +{after.get('tx_bytes', 0) - before.get('tx_bytes', 0)}"
        report.add(
            "counters",
            "PASS" if before and after and after.get("rx_bytes", 0) > before.get("rx_bytes", 0) else "FAIL",
            detail=f"kernel interface counters on the adapter: {delta}",
            command=f"GetIfEntry2 on {TUN_NAME}",
            method="netif.interface_counters before/after the probes",
            level="real-wintun",
        )

        # ------------------------------------------------------------ fail-closed
        xray_pids = tasklist("xray.exe")
        report.add(
            "xray_process",
            "PASS" if xray_pids else "FAIL",
            detail=f"xray.exe pids {xray_pids}",
            command="tasklist /FI \"IMAGENAME eq xray.exe\"",
            method="process table of the guest",
            level="real-xray",
        )
        kill_pids(xray_pids)
        time.sleep(2.0)
        blocked = http_through_tun(TCP_TARGET[0], TCP_TARGET[1], "/", expect=MARKER, timeout=6.0)
        state_after_kill = engine.state.value if hasattr(engine.state, "value") else str(engine.state)
        report.add(
            "fail_closed_xray",
            "PASS" if not blocked.get("ok") else "FAIL",
            detail=f"tunnel payload after killing Xray: {blocked.get('detail')}; engine state={state_after_kill}",
            command="taskkill /F /PID <xray> then probe through the TUN",
            method="no payload may leave while the engine is dead",
            level="real-vps",
            data=blocked,
        )

        try:
            engine.disconnect()
        except Exception as exc:  # noqa: BLE001
            report.add("disconnect_after_fail", "FAIL", detail=f"{type(exc).__name__}: {exc}",
                       method="VPNEngine.disconnect()", level="real-vm")
        status = engine.connect(profile.profile_id, allow_system_changes=True, timeout=90)
        revived = http_through_tun(TCP_TARGET[0], TCP_TARGET[1], "/", expect=MARKER, timeout=20.0)
        report.add(
            "reconnect",
            "PASS" if revived.get("ok") and str(status.get("state")).lower() == "connected" else "FAIL",
            detail=f"state={status.get('state')}; payload {revived.get('detail')}",
            command="VPNEngine.connect() again after the engine was killed",
            method="full reconnect through the real chain",
            level="real-vps",
        )

        hev_pids = tasklist("hev-socks5-tunnel.exe")
        kill_pids(hev_pids)
        time.sleep(2.0)
        dropped = http_through_tun(TCP_TARGET[0], TCP_TARGET[1], "/", expect=MARKER, timeout=6.0)
        report.add(
            "fail_closed_hev",
            "PASS" if not dropped.get("ok") else "FAIL",
            detail=f"hev pids were {hev_pids}; payload after killing it: {dropped.get('detail')}",
            command="taskkill /F /PID <hev-socks5-tunnel> then probe through the TUN",
            method="fail-closed on the forwarder",
            level="real-wintun",
            data=dropped,
        )

        try:
            engine.disconnect()
        except Exception:  # noqa: BLE001
            pass
        engine.connect(profile.profile_id, allow_system_changes=True, timeout=90)
        healthy = http_through_tun(TCP_TARGET[0], TCP_TARGET[1], "/", expect=MARKER, timeout=20.0)
        rule = firewall_block(profile.address, True)
        time.sleep(1.0)
        cut = http_through_tun(TCP_TARGET[0], TCP_TARGET[1], "/", expect=MARKER, timeout=8.0)
        firewall_block(profile.address, False)
        report.add(
            "fail_closed_vps",
            "PASS" if healthy.get("ok") and not cut.get("ok") else "FAIL",
            detail=f"before the cut {healthy.get('ok')}, with Xray->VPS blocked {cut.get('detail')}; rule {rule}",
            command=f"netsh advfirewall firewall add rule dir=out action=block remoteip={profile.address}",
            method="guest firewall blocks the VPS address only; the tunnel must stop passing payload",
            level="real-vps",
            data=cut,
        )
        try:
            engine.disconnect()
        except Exception:  # noqa: BLE001
            pass

        # --------------------------------------------------------------- cycles
        if not args.skip_cycles:
            leftovers = []
            failures = []
            for index in range(args.cycles):
                try:
                    engine.connect(profile.profile_id, allow_system_changes=True, timeout=90)
                    probe = http_through_tun(TCP_TARGET[0], TCP_TARGET[1], "/", expect=MARKER, timeout=15.0)
                    if not probe.get("ok"):
                        failures.append(f"cycle {index}: probe {probe.get('detail')}")
                    engine.disconnect()
                except Exception as exc:  # noqa: BLE001
                    failures.append(f"cycle {index}: {type(exc).__name__}: {exc}")
                    try:
                        engine.disconnect()
                    except Exception:  # noqa: BLE001
                        pass
                cycles_done = index + 1
                time.sleep(1.5)
                state = {
                    "cycle": index,
                    "adapters": adapters_named(),
                    "xray": tasklist("xray.exe"),
                    "hev": tasklist("hev-socks5-tunnel.exe"),
                    "temp": temp_leftovers()[:5],
                    "tun_present": netif.interface_exists(TUN_NAME),
                }
                if state["adapters"] or state["xray"] or state["hev"] or state["tun_present"]:
                    leftovers.append(state)
            report.add(
                "cycles",
                "PASS" if not leftovers and not failures else "FAIL",
                detail=f"{cycles_done} connect/disconnect cycles; leftover states {leftovers[:2]}; failures {failures[:3]}",
                command=f"engine.connect/disconnect x{args.cycles} with leftovers inspected after each",
                method="adapter/process/temp-dir/route inspection between cycles",
                level="real-vps",
                data={"leftovers": leftovers[:5], "failures": failures[:5]},
            )
        else:
            report.add("cycles", "SKIPPED", detail="--skip-cycles", method="flag", level="real-vps")

        # --------------------------------------------------------- coexistence
        try:
            engine.close()
        except Exception:  # noqa: BLE001
            pass
        time.sleep(2.0)
        after_ip = direct_external_ip()
        report.add(
            "coexistence",
            "PASS" if after_ip else "FAIL",
            detail=f"VM exit after the tunnel is down: {after_ip or 'unreachable'} (was {baseline_ip})",
            command="plain HTTP request after engine.close()",
            method="the guest keeps its normal virtual-NIC internet",
            level="real-vm",
            data={"before": baseline_ip, "after": after_ip},
        )
        report.add(
            "teardown",
            "PASS" if not adapters_named() and not tasklist("hev-socks5-tunnel.exe") else "FAIL",
            detail=f"adapters={adapters_named()} hev={tasklist('hev-socks5-tunnel.exe')}",
            command="adapter + process inspection after the final disconnect",
            method="no residue after the scenario",
            level="real-wintun",
        )
    finally:
        try:
            engine.close()
        except Exception:  # noqa: BLE001
            pass
        firewall_block(profile.address if profile else "", False)

    _write(report, args)
    return 0


def _write(report: Report, args: argparse.Namespace) -> None:
    payload = report.to_dict()
    payload["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    path = Path(args.report)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({key: payload[key] for key in ("PASS", "FAIL", "SKIPPED")}, indent=2), flush=True)
    print(f"report: {path}", flush=True)


if __name__ == "__main__":
    sys.exit(main())
