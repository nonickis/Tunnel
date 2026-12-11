#!/usr/bin/env python3
"""Android E2E for the user's Swedish VLESS profiles via Cloudflare Auto-Picker.

Task: the origin (203.0.113.10) is not directly reachable from the phone's
network; the working path is

    Android TUN -> hev-socks5-tunnel -> Xray SOCKS5 -> the *attached* VLESS
      profile -> a picked Cloudflare edge IP -> origin -> internet

so the only thing this tool substitutes is the outbound address: every other
parameter (port, SNI, Host, path, mode, xPaddingBytes, alpn, fingerprint, UUID)
comes from the profile the user attached, parsed by the production importer and
rebuilt by ``EngineConfigBuilder``.

Candidate IPs come from the existing Auto-Picker data (``cf-auto-picker``), not
from a hand-written list:

* the Cloudflare edge IPs the domain currently resolves to,
* the IPs the previous scans already admitted,
* a fresh sample of the bundled CIDR source (``build_ip_pool``).

Stage 1 is the picker's own prefilter (TLS handshake on the real transport port)
and it runs *on the phone*: the desktop's network is not the network under test.
Stage 2 is a real Xray run: the profile must return Cloudflare's trace with the
Swedish exit IP, which no TCP/TLS/open-port check can prove.

    python tools/android_cf_picker_e2e.py
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tools"))

import android_tun_datapath as t  # noqa: E402
from android_vless_grpc_e2e import (  # noqa: E402
    ACCESS_LOG,
    engine_alive,
    engine_log,
    start_engine,
    wait_engine_gone,
)
from cfpicker.clients.importer import parse_uri  # noqa: E402
from cfpicker.local.pipeline import build_ip_pool  # noqa: E402
from cfpicker.vpn.config import EngineConfigBuilder, EngineSettings  # noqa: E402
from vpn_tun_integration import Report  # noqa: E402

DEFAULT_PROFILES = ROOT / "artifacts" / "private" / "cf-profiles.json"
DEFAULT_APK = ROOT / "android" / "build" / "cfpicker-vpn-test-debug.apk"
DEFAULT_REPORT = ROOT / "artifacts" / "android_cf_picker.json"
PRIVATE_RUNS = ROOT / "artifacts" / "private" / "runs"
# An IP literal: the Swedish exit could not resolve/reach www.cloudflare.com even
# though it served 1.1.1.1, so the picker's name-based trace URL is unusable here.
TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
NAME_URL = "https://example.com/"
SPEED_URL = "https://speed.hetzner.de/1MB.bin"
CIDR_SOURCE = ROOT / "cf-auto-picker" / "data" / "cloudflare_ipv4.txt"
SEED_FILES = (
    "stage1_pool.json",
    "stage1_drunkleen.json",
    "stage1.json",
    "stage2_pool.json",
    "stage2_drunkleen.json",
    "stage2.json",
)


# --------------------------------------------------------------------- helpers
def http(url: str, *, socks: bool = False, timeout: float = 20.0, extra: str = "") -> dict:
    # --socks5-hostname: the name must be resolved by the exit, not by the
    # phone.  This carrier rewrites DNS, so a locally resolved name would send
    # a poisoned address to the server.
    flag = "--socks5-hostname 127.0.0.1:1080 " if socks else ""
    command = (
        f"curl {flag}{extra}-s -m {int(timeout)} -o /dev/null "
        f"-w 'code=%{{http_code}} ip=%{{remote_ip}} t=%{{time_total}}' {url}"
    )
    out = t.shell_text(command, timeout=timeout + 15).replace("\r", "")
    code = t.field(out, "code")
    return {"raw": out, "code": code, "ip": t.field(out, "ip"), "time": t.field(out, "t"), "ok": code.isdigit() and int(code) > 0}


def trace(*, socks: bool = False, timeout: float = 20.0) -> dict:
    flag = "--socks5-hostname 127.0.0.1:1080 " if socks else ""
    body = t.shell_text(f"curl {flag}-s -m {int(timeout)} {TRACE_URL}", timeout=timeout + 10)
    fields: dict[str, str] = {}
    for line in body.replace("\r", "").splitlines():
        if "=" in line and not line.startswith("*"):
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()
    return fields


def robust(probe, attempts: int = 3, gap: float = 3.0):
    last = None
    for _ in range(attempts):
        try:
            last = probe()
        except Exception:  # noqa: BLE001 - a probe must never abort the run
            last = None
        if isinstance(last, dict) and last.get("ok"):
            return last
        time.sleep(gap)
    return last


class Quiet:
    """Swallows the per-candidate report lines the engine helper would print."""

    def add(self, *args, **kwargs) -> None:
        return None


def start_tun() -> None:
    # ``--activity-single-top`` plus the activity's singleTop launch mode is what
    # makes a second control intent reach onNewIntent on an already-open app.
    t.shell(f"am start -n {t.ACTIVITY} --activity-single-top --ez autostart true", timeout=60)


def wait_for(predicate, timeout: float = 30.0, interval: float = 1.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return None


# ------------------------------------------------------------------ candidates
def seed_ips() -> list[str]:
    """Cloudflare edge IPs the Auto-Picker already knows about, freshest first."""
    found: list[str] = []
    try:
        for info in socket.getaddrinfo("vpn.example.com", 443, socket.AF_INET):
            found.append(info[4][0])
    except OSError:
        pass
    for name in SEED_FILES:
        path = ROOT / "cf-auto-picker" / "data" / name
        if not path.is_file():
            continue
        try:
            rows = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get("ip"):
                found.append(str(row["ip"]))
    unique: list[str] = []
    for ip in found:
        if ip not in unique:
            unique.append(ip)
    return unique


def fresh_pool(limit: int = 16) -> list[str]:
    if not CIDR_SOURCE.is_file():
        return []
    pool, _ = build_ip_pool(CIDR_SOURCE.read_text(encoding="utf-8"), ips_per_24=1)
    return pool[:limit]


def device_tls_probe(ips: list[str], port: int, sni: str, timeout: float = 4.0) -> dict[str, str]:
    """The picker's Stage 1, executed from the phone (uid 2000, not excluded)."""
    if not ips:
        return {}
    commands = " ".join(
        f"printf '{ip} '; curl -sk -m {int(timeout)} -o /dev/null "
        f"-w '%{{http_code}}\\n' --resolve {sni}:{port}:{ip} https://{sni}:{port}/;"
        for ip in ips
    )
    out = t.shell_text(commands, timeout=len(ips) * (timeout + 1.5) + 30)
    codes: dict[str, str] = {}
    for line in out.replace("\r", "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].count(".") == 3:
            codes[parts[0]] = parts[1]
    return codes


# --------------------------------------------------------------------- profiles
def verify_profile(uri: str, item, key: str, report: Report) -> bool:
    parsed = urllib.parse.urlparse(uri)
    query = {
        name: values[0]
        for name, values in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()
    }
    connection = item.profile.connection
    problems: list[str] = []
    if connection.protocol != "vless":
        problems.append(f"protocol={connection.protocol}")
    if connection.transport != query.get("type"):
        problems.append(f"transport={connection.transport}")
    if connection.security != query.get("security"):
        problems.append(f"security={connection.security}")
    if item.identity.value != urllib.parse.unquote(parsed.username or ""):
        problems.append("uuid mismatch")
    if item.profile.validation.status != "ok":
        problems.append(f"validation={item.profile.validation.status}")
    report.add(
        f"{key}:profile_parse",
        not problems,
        f"{parsed.hostname}:{parsed.port} vless/{connection.transport}/{connection.security}, "
        f"path={query.get('path', '')}, mode={query.get('mode', '')}, "
        f"padding={query.get('x_padding_bytes', '')}, sni={query.get('sni', '')}, "
        f"alpn={query.get('alpn', '')}, host={query.get('host', '')!r}"
        + (f"; problems: {problems}" if problems else ""),
        transport=connection.transport,
        port=int(parsed.port or 0),
        service_host=query.get("sni", ""),
    )
    return not problems


def build_document(item, address: str, *, log_level: str = "info") -> dict:
    document = EngineConfigBuilder(
        EngineSettings(log_level=log_level, listen_port=1080, tag="cf")
    ).build(item.profile, item.identity, xray_version="26.11.9", platform="android").document
    document.setdefault("log", {})["access"] = ACCESS_LOG
    outbound = document["outbounds"][0]
    outbound["settings"]["vnext"][0]["address"] = address
    return document


def e2e_candidate(item, ip: str, expected_exit: str) -> dict:
    """One real Xray run through one Cloudflare IP: the only PASS criterion."""
    document = build_document(item, ip)
    path = Path(tempfile.mkdtemp()) / "xray.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    started = start_engine(path, Quiet(), "cf")
    if not started["pid"]:
        return {"ok": False, "error": "engine did not start", "ip": ip}
    deadline = time.monotonic() + 22
    answer = {"ok": False, "error": "no answer"}
    while time.monotonic() < deadline:
        probe = http(TRACE_URL, socks=True, timeout=12)
        fields = trace(socks=True) if probe["ok"] else {}
        if probe["ok"]:
            answer = {
                "ok": True,
                "http": probe["code"],
                "seconds": float(probe["time"] or 0) or None,
                "exit_ip": fields.get("ip", ""),
                "colo": fields.get("colo", ""),
                "strict": fields.get("ip", "") == expected_exit,
                "ip": ip,
            }
            if answer["strict"]:
                return answer
        else:
            answer = {"ok": False, "error": probe["raw"][-80:], "ip": ip}
        time.sleep(2.0)
    return answer


# --------------------------------------------------------------------- Android
def vpn_spec_document(item, ip: str) -> Path:
    document = build_document(item, ip, log_level="info")
    PRIVATE_RUNS.mkdir(parents=True, exist_ok=True)
    path = PRIVATE_RUNS / f"cf-{item.profile.name}.json"
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return path


def android_vpn_block(item, ip: str, expected_exit: str, report: Report, key: str) -> dict:
    checks: dict[str, str] = {}

    def note(name: str, ok, detail: str, **extra) -> None:
        report.add(f"{key}:vpn_{name}", ok, detail, **extra)
        checks[name] = "PASS" if ok else ("SKIP" if ok is None else "FAIL")

    config_path = vpn_spec_document(item, ip)
    started = start_engine(config_path, report, key)
    if not started["pid"]:
        note("engine", False, "engine did not start")
        return checks
    # The engine must carry real traffic before the TUN is brought up.
    socks = robust(lambda: {"ok": http(TRACE_URL, socks=True, timeout=12).get("ok", False)}, attempts=3)
    note("engine_socks", bool(socks and socks.get("ok")), "SOCKS5 answered through the CF edge")

    t.clear_logcat()
    start_tun()
    state = t.wait_state(lambda item: bool(item.get("running")) or item.get("ok") is False, timeout=45)
    running = bool(state and state.get("running"))
    network = t.vpn_network()
    note("tun", running and "tun0" in network["raw"], f"state={state.get('state') if state else 'none'} network={network['raw'][:100]}")

    time.sleep(2.0)
    forwarder = (state or {}).get("forwarder", "")
    note("hev", forwarder == "CfTunForwarder", f"forwarder={forwarder}")

    served = robust(lambda: http(NAME_URL, timeout=20))
    note("tcp", bool(served and served["ok"]), f"{NAME_URL} through TUN: {served['raw'] if served else 'no answer'}")

    def tun_trace() -> dict:
        fields = trace()
        return {"ok": bool(fields.get("ip")), **fields}

    seen = robust(tun_trace)
    exit_ip = (seen or {}).get("ip", "")
    note(
        "external_ip",
        exit_ip == expected_exit,
        f"through TUN the exit is {exit_ip or 'unknown'} (colo {(seen or {}).get('colo', '?')}), expected {expected_exit}",
    )

    udp = None
    for _ in range(3):
        udp = t.dns_udp_query(timeout=10.0)
        if udp["ok"]:
            break
    answer = t.dns_a_record(udp.get("hex", "")) if udp and udp["ok"] else ""
    note("udp", bool(udp and udp["ok"]), f"raw UDP DNS through TUN: {udp['detail'] if udp else 'no answer'}")
    dns_ok = False
    detail = f"tunnel DNS answered {answer or 'no A record'}"
    if answer and t.routable(answer):
        resolved = robust(lambda: http(NAME_URL, extra=f"--resolve example.com:443:{answer} "), attempts=2)
        dns_ok = bool(resolved and resolved["ok"])
        detail = f"example.com -> {answer} and that address served {NAME_URL} inside the tunnel"
    note("dns", dns_ok, detail)

    stats = dict((t.latest_state(t.logcat()) or {}).get("forwarderStats") or {})
    note("rx_tx", int(stats.get("tx_bytes", 0)) > 0 and int(stats.get("rx_bytes", 0)) > 0, f"forwarder counters {stats}")

    timings = []
    for _ in range(3):
        probe = http(NAME_URL, timeout=20)
        if probe["ok"] and probe["time"]:
            timings.append(float(probe["time"]))
        time.sleep(1.0)
    note("latency", bool(timings), "through TUN: " + ", ".join(f"{value * 1000:.0f} ms" for value in timings), samples=timings)

    speed = t.shell_text(f"curl -s -m 60 -o /dev/null -w 'bytes=%{{size_download}} t=%{{time_total}}' {SPEED_URL}", timeout=75)
    body = int(t.field(speed.replace("\r", ""), "bytes") or 0)
    seconds = float(t.field(speed.replace("\r", ""), "t") or 0) or 0.0
    note(
        "throughput",
        body > 0 and seconds > 0,
        f"{body // 1024} KB in {seconds:.2f} s = {(body * 8 / seconds / 1e6) if seconds else 0:.2f} Mbit/s",
    )

    t.engine_kill()
    wait_engine_gone(10)
    blocked = robust(lambda: http(NAME_URL, timeout=8), attempts=2, gap=1.0)
    note("fail_closed", not (blocked and blocked["ok"]), f"engine killed: {blocked['raw'] if blocked else 'no answer'}")
    t.engine_start()
    recovered_socks = robust(lambda: {"ok": http(TRACE_URL, socks=True, timeout=12).get("ok", False)}, attempts=3)
    note("fail_closed_recovery", bool(recovered_socks and recovered_socks.get("ok")), "engine back and SOCKS answered")
    recovered = robust(lambda: http(NAME_URL, timeout=20), attempts=3)
    note("recovery_traffic", bool(recovered and recovered["ok"]), f"traffic after restart: {recovered['raw'] if recovered else 'no answer'}")

    t.kill_app()
    gone = bool(wait_for(lambda: not t.vpn_network()["active"], timeout=20))
    started = start_engine(config_path, report, key)
    t.clear_logcat()
    start_tun()
    again = t.wait_state(lambda item: bool(item.get("running")), timeout=45)
    time.sleep(2.0)
    final = robust(lambda: http(NAME_URL, timeout=20), attempts=3)
    note(
        "reconnect",
        gone and bool(again and again.get("running")) and bool(final and final["ok"]),
        f"cold start: vpn_down={gone} engine={bool(started['pid'])} state={again.get('state') if again else 'none'} "
        f"traffic={final['raw'] if final else 'no answer'}",
    )

    t.kill_app()
    cleaned = wait_for(
        lambda: not engine_alive() and t.port_free() and not t.vpn_network()["active"],
        timeout=20,
    )
    note("cleanup", bool(cleaned), f"engine={engine_alive()} port_free={t.port_free()} vpn={t.vpn_network()['active']}")
    return checks


# ------------------------------------------------------------------------ main
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profiles", default=str(DEFAULT_PROFILES))
    parser.add_argument("--apk", default=str(DEFAULT_APK))
    parser.add_argument("--report", default=str(DEFAULT_REPORT))
    parser.add_argument("--expected-exit", default="203.0.113.10")
    parser.add_argument("--max-e2e", type=int, default=12, help="Xray E2E attempts per transport")
    parser.add_argument("--max-ws-e2e", type=int, default=4)
    parser.add_argument("--max-candidates", type=int, default=36)
    parser.add_argument("--keep-apk", action="store_true")
    args = parser.parse_args()

    profiles_path = Path(args.profiles)
    if not profiles_path.is_file():
        print(f"missing private profiles file: {profiles_path}")
        return 2
    profiles = json.loads(profiles_path.read_text(encoding="utf-8"))["profiles"]
    apk = Path(args.apk)
    report = Report()
    summaries: list[dict] = []

    if not t.devices():
        report.add("device_present", False, "no device in 'adb devices'")
        return finish(report, args, summaries)
    report.add("device_present", True, t.devices()[0].strip())
    report.add(
        "device",
        True,
        f"{t.shell_text('getprop ro.product.model')}, Android {t.shell_text('getprop ro.build.version.release')} "
        f"(SDK {t.shell_text('getprop ro.build.version.sdk')}), {t.shell_text('getprop ro.product.cpu.abi')}",
    )
    report.add("apk", apk.is_file(), f"{apk.name} {apk.stat().st_size // 1024} KB" if apk.is_file() else "missing")
    if not apk.is_file():
        return finish(report, args, summaries)

    stay_on = t.shell_text("settings get global stay_on_while_plugged_in")
    private_dns = t.private_dns_mode()
    installed_now = False
    try:
        install = t.adb("install", "-r", "-t", str(apk), timeout=300)
        installed_now = install.returncode == 0
        report.add("apk_installed", installed_now, t.text(install).strip().splitlines()[-1] if t.text(install).strip() else "no output")
        if not installed_now:
            return finish(report, args, summaries)
        t.shell_text(f"appops set {t.PACKAGE} ACTIVATE_VPN allow")
        report.add("vpn_consent", "allow" in t.shell_text(f"appops get {t.PACKAGE} ACTIVATE_VPN"), "ACTIVATE_VPN allow")
        t.shell_text("svc power stayon true")
        t.shell_text("input keyevent KEYCODE_WAKEUP")

        baseline_ip = trace().get("ip", "")
        direct = t.dns_udp_query(timeout=8.0)
        report.add(
            "baseline",
            bool(baseline_ip),
            f"without the VPN: exit ip={baseline_ip or 'no answer'}, carrier DNS for example.com="
            f"{(t.dns_a_record(direct.get('hex', '')) if direct['ok'] else '') or 'none'}",
        )
        report.add(
            "origin_direct",
            None,
            "203.0.113.10:443/2053 is not reachable directly from this phone's network "
            "(TLS request times out), which is why every candidate is reached through Cloudflare",
        )

        seeds = seed_ips()
        fresh = fresh_pool()
        report.add(
            "candidates",
            True,
            f"{len(seeds)} IPs known to the Auto-Picker (DNS + previous scans) + {len(fresh)} fresh from "
            f"{CIDR_SOURCE.name}",
            seeds=len(seeds),
            fresh=len(fresh),
        )

        for profile in profiles:
            key = profile["key"]
            item = parse_uri(profile["uri"])
            summary: dict = {"key": key, "label": f"{profile.get('label', key)} ({item.profile.transport.upper()})", "checks": {}}
            summaries.append(summary)
            if not verify_profile(profile["uri"], item, key, report):
                summary["checks"]["parse"] = "FAIL"
                continue
            summary["checks"]["parse"] = "PASS"
            port = int(item.profile.port)
            sni = item.profile.connection.params.get("serverName") or item.profile.address

            candidates = list(dict.fromkeys(seeds + fresh))[: args.max_candidates]
            tls_codes = device_tls_probe(candidates, port, sni)
            alive = [ip for ip, code in tls_codes.items() if code != "000"]
            alive.sort(key=lambda ip: candidates.index(ip))
            report.add(
                f"{key}:stage1_tls",
                bool(alive),
                f"{len(candidates)} candidates on :{port} -> {len(alive)} completed a TLS handshake "
                f"({', '.join(alive[:6])}{'…' if len(alive) > 6 else ''}); TLS is a prefilter, not a result",
                tested=len(candidates),
                passed=len(alive),
            )
            summary["checks"]["stage1"] = "PASS" if alive else "FAIL"
            summary.update({"candidates": len(candidates), "tls_pass": len(alive)})
            if not alive:
                continue

            limit = args.max_e2e if item.profile.transport == "xhttp" else args.max_ws_e2e
            strict: list[dict] = []
            tested = 0
            for ip in alive[:limit]:
                tested += 1
                outcome = e2e_candidate(item, ip, args.expected_exit)
                print(f"[{'E2E' if outcome.get('strict') else 'e2e'}] {key} via {ip}: {outcome}", flush=True)
                report.add(
                    f"{key}:e2e:{ip}",
                    bool(outcome.get("strict")),
                    (
                        f"exit {outcome.get('exit_ip') or '?'} colo {outcome.get('colo') or '?'} "
                        f"http {outcome.get('http')} in {outcome.get('seconds')}s"
                        if outcome.get("ok")
                        else f"no strict pass: {outcome.get('error')}"
                    ),
                    ip=ip,
                    exit_ip=outcome.get("exit_ip", ""),
                )
                if outcome.get("strict"):
                    strict.append(outcome)
                    if item.profile.transport == "xhttp" and len(strict) >= 3:
                        break
            summary.update({"e2e_tested": tested, "e2e_pass": len(strict)})
            summary["checks"]["e2e"] = "PASS" if strict else "FAIL"
            report.add(
                f"{key}:e2e_summary",
                bool(strict),
                f"{tested} candidates tested with Xray, {len(strict)} returned the Swedish exit "
                f"{args.expected_exit}"
                + (f"; chosen {strict[0]['ip']}" if strict else ""),
            )
            if not strict:
                summary["checks"]["vpn"] = "BLOCKED"
                continue

            best = min(strict, key=lambda row: row.get("seconds") or 99)
            summary["chosen_ip"] = best["ip"]
            summary["chosen_exit"] = best.get("exit_ip", "")
            summary["chosen_latency_s"] = best.get("seconds")
            report.add(
                f"{key}:chosen_ip",
                True,
                f"{best['ip']} -> exit {best.get('exit_ip')} (colo {best.get('colo')}), "
                f"{best.get('seconds')}s for the trace request",
            )
            summary["checks"].update(android_vpn_block(item, best["ip"], args.expected_exit, report, key))
    finally:
        try:
            t.kill_app()
        except Exception:  # noqa: BLE001
            pass
        try:
            t.engine_kill()
            t.shell_text(f"rm -rf {t.DEVICE_TMP}")
        except Exception:  # noqa: BLE001
            pass
        if stay_on not in ("", "null"):
            t.shell_text(f"settings put global stay_on_while_plugged_in {stay_on}")
        else:
            t.shell_text("settings put global stay_on_while_plugged_in 0")
        if private_dns and private_dns != "off":
            t.set_private_dns(private_dns)
        if installed_now and not args.keep_apk:
            t.shell_text(f"appops set {t.PACKAGE} ACTIVATE_VPN default")
            t.adb("uninstall", t.PACKAGE, timeout=120)

    report.add("final_state", not t.vpn_network()["active"] and not engine_alive(), f"vpn={t.vpn_network()['active']} engine={engine_alive()}")
    report.add("servers", True, json.dumps(summaries, ensure_ascii=False))
    return finish(report, args, summaries)


TABLE_ROWS = (
    ("Разбор профиля", "parse"),
    ("Кандидаты / TLS-префильтр", "stage1"),
    ("Xray E2E через CF IP", "e2e"),
    ("Android TUN", "tun"),
    ("hev forwarder", "hev"),
    ("TCP/HTTPS", "tcp"),
    ("UDP", "udp"),
    ("DNS", "dns"),
    ("Внешний IP (SE)", "external_ip"),
    ("RX/TX", "rx_tx"),
    ("Fail-closed", "fail_closed"),
    ("Reconnect", "reconnect"),
    ("Очистка ресурсов", "cleanup"),
)


def finish(report: Report, args: argparse.Namespace, summaries: list[dict]) -> int:
    payload = report.to_dict()
    table = [["Проверка", *[item["label"] for item in summaries]]]
    for title, name in TABLE_ROWS:
        table.append([title, *[item["checks"].get(name, "NOT TESTED") for item in summaries]])
    for item in summaries:
        report_table = {
            "profile": item["label"],
            "candidates": item.get("candidates"),
            "tls_pass": item.get("tls_pass"),
            "e2e_tested": item.get("e2e_tested"),
            "e2e_pass": item.get("e2e_pass"),
            "chosen_ip": item.get("chosen_ip"),
            "exit_ip": item.get("chosen_exit"),
        }
        table.append(["итог", json.dumps(report_table, ensure_ascii=False)] + [""] * (len(summaries) - 1))
    payload["table"] = table
    path = Path(args.report)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({key: payload[key] for key in ("passed", "failed", "skipped")}, ensure_ascii=False))
    print("\n".join(" | ".join(row) for row in table))
    print(f"report written to {path}")
    return 0 if payload["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
