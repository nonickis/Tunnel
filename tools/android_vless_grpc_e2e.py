#!/usr/bin/env python3
"""Android VLESS gRPC REALITY end-to-end test (task №21.12.14-A).

The datapath under test, with a real server on every hop:

    Android VpnService TUN (tun0)
      -> libhev-socks5-tunnel
      -> 127.0.0.1:1080 (Xray, on the device)
      -> VLESS outbound over gRPC + REALITY (TCP/443)
      -> Kazakhstan VPS
      -> the public internet

Why the engine runs inside the app: ``run-as`` starts a process in the
``runas_app`` SELinux domain, which has no network at all, and ``adb reverse``
forwards TCP only, so a host-side engine cannot carry UDP.  The app is excluded
from its own VPN (``addDisallowedApplication``), so the engine's dial to the VPS
is not captured and looped back into the tunnel.  The observer is ``adb shell``
(uid 2000): it is *not* excluded, so its packets really traverse the tunnel.

Why the activity is opened before every engine stage: a process created only by
an ``am broadcast`` receiver sits in Android's restricted background bucket,
where this ROM silently blackholes its sockets -- TCP connects hang with no
error even though the same connection works from the shell.  With the activity
in the foreground (and the VPN's foreground service afterwards) the engine has
normal network access, exactly like the real app.

Profiles come from a private file, never from this script: it holds the UUIDs.
Every parameter is rebuilt through the production code path
(``cfpicker.clients.importer`` + ``cfpicker.vpn.config.EngineConfigBuilder``)
and then compared against the raw URI, so the test exercises the app's own
configuration path instead of a hand-written config.

    python tools/android_vless_grpc_e2e.py
    python tools/android_vless_grpc_e2e.py --keep-apk --report artifacts/android_vless_grpc.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tools"))

import android_tun_datapath as t  # noqa: E402 - the adb primitives live there
from cfpicker.clients.importer import parse_uri  # noqa: E402
from cfpicker.vpn.config import EngineConfigBuilder, EngineSettings  # noqa: E402
from vpn_tun_integration import Report  # noqa: E402

DEFAULT_APK = ROOT / "android" / "build" / "cfpicker-vpn-test-debug.apk"
DEFAULT_SERVERS = ROOT / "artifacts" / "private" / "vless-servers.json"
DEFAULT_REPORT = ROOT / "artifacts" / "android_vless_grpc.json"
PRIVATE_RUNS = ROOT / "artifacts" / "private" / "runs"
ACCESS_LOG = f"/data/data/{t.PACKAGE}/files/engine/access.log"
TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
NAME_URL = "https://example.com/"
SPEED_URL = "https://speed.cloudflare.com/__down?bytes=2000000"
TABLE_ROWS = (
    ("Разбор gRPC REALITY", "profile_parse"),
    ("REALITY handshake", "reality_handshake"),
    ("VLESS authentication", "vless_auth"),
    ("Xray outbound", "xray_outbound"),
    ("Android TUN", "android_tun"),
    ("hev forwarder", "hev_forwarder"),
    ("TCP/HTTPS", "tcp_https"),
    ("UDP", "udp"),
    ("DNS", "dns"),
    ("Внешний IP", "external_ip"),
    ("RX/TX", "rx_tx"),
    ("Reconnect", "reconnect"),
    ("Fail-closed", "fail_closed"),
    ("Очистка ресурсов", "cleanup"),
)


# --------------------------------------------------------------------- helpers
def sleep(seconds: float) -> None:
    time.sleep(seconds)


def http(url: str, *, socks: bool = False, timeout: float = 20.0, extra: str = "") -> dict:
    """One real HTTP request from the device shell, with its status and timing."""
    flag = "--socks5 127.0.0.1:1080 " if socks else ""
    command = (
        f"curl {flag}{extra}-s -m {int(timeout)} -o /dev/null "
        f"-w 'code=%{{http_code}} ip=%{{remote_ip}} t=%{{time_total}}' {url}"
    )
    out = t.shell_text(command, timeout=timeout + 15).replace("\r", "")
    code = t.field(out, "code")
    return {
        "raw": out,
        "code": code,
        "ip": t.field(out, "ip"),
        "time": t.field(out, "t"),
        "ok": code.isdigit() and int(code) > 0,
    }


def trace(*, socks: bool = False, timeout: float = 20.0) -> dict:
    """Cloudflare's trace endpoint: the exit IP and the Cloudflare colo serving it."""
    flag = "--socks5 127.0.0.1:1080 " if socks else ""
    body = t.shell_text(f"curl {flag}-s -m {int(timeout)} {TRACE_URL}", timeout=timeout + 10)
    fields: dict[str, str] = {}
    for line in body.replace("\r", "").splitlines():
        if "=" in line and not line.startswith("*"):
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()
    return fields


def robust(probe, attempts: int = 3, gap: float = 3.0):
    """Mobile networks drop single requests; retry before calling it a failure."""
    last = None
    for _ in range(attempts):
        try:
            last = probe()
        except (OSError, subprocess.SubprocessError):
            last = None
        if isinstance(last, dict) and last.get("ok"):
            return last
        sleep(gap)
    return last


def wait_for(predicate, timeout: float = 30.0, interval: float = 1.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        sleep(interval)
    return None


def engine_pid() -> str:
    listing = t.shell_text("ps -A -o PID,NAME | grep libxray")
    for line in listing.replace("\r", "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "libxray.so":
            return parts[0]
    return ""


def engine_alive() -> bool:
    return bool(engine_pid())


def wait_engine_gone(timeout: float = 15.0) -> bool:
    return bool(wait_for(lambda: not engine_alive(), timeout=timeout))


def engine_log(limit: int = 20000) -> str:
    return t.shell_text(f"run-as {t.PACKAGE} cat files/engine/xray.log 2>/dev/null")[-limit:]


def access_log(limit: int = 2000) -> str:
    return t.shell_text(f"run-as {t.PACKAGE} cat files/engine/access.log 2>/dev/null")[-limit:]


def clear_engine_logs() -> None:
    t.shell_text(f"run-as {t.PACKAGE} sh -c 'rm -f files/engine/xray.log files/engine/access.log'")


def xray_version() -> str:
    match = re.search(r"Xray (\d+\.\d+\.\d+)", engine_log())
    return match.group(1) if match else ""


def start_engine(config: Path, report: Report, prefix: str) -> dict:
    """Stop the app, reopen it in the foreground, install the config, start Xray."""
    t.kill_app()
    wait_engine_gone(15)
    wait_for(t.port_free, timeout=15)
    t.shell(f"am start -n {t.ACTIVITY}", timeout=30)
    sleep(2.0)  # the activity must be the resumed app, not a background receiver
    t.run_as("mkdir -p files/engine")
    pushed = t.install_into_app(config, t.ENGINE_CONFIG, timeout=90)
    clear_engine_logs()
    started = t.engine_start() if pushed else {"ok": False, "detail": "config push failed"}
    sleep(1.5)
    return {"pushed": pushed, "started": started, "pid": engine_pid()}


def wait_socks(timeout: float = 30.0) -> dict:
    """Wait for the engine's SOCKS5 inbound to answer through the real server."""

    def probe() -> dict:
        answer = http(TRACE_URL, socks=True, timeout=12)
        answer["trace"] = trace(socks=True) if answer["ok"] else {}
        return answer

    deadline = time.monotonic() + timeout
    last = {"ok": False, "raw": "no answer"}
    while time.monotonic() < deadline:
        last = probe()
        if last["ok"]:
            return last
        sleep(3.0)
    return last


# --------------------------------------------------------------- per-server run
def check_profile(uri: str, item, report: Report, key: str) -> bool:
    """Verify that the URI parsed into exactly the connection it describes."""
    parsed = urllib.parse.urlparse(uri)
    query = {
        name: values[0]
        for name, values in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()
    }
    connection = item.profile.connection
    identity_matches = item.identity.value == urllib.parse.unquote(parsed.username or "")
    problems = []
    if connection.protocol != "vless":
        problems.append(f"protocol={connection.protocol}")
    if connection.transport != "grpc":
        problems.append(f"transport={connection.transport}")
    if connection.security != "reality":
        problems.append(f"security={connection.security}")
    if item.profile.address != parsed.hostname:
        problems.append(f"address={item.profile.address}")
    if int(item.profile.port) != int(parsed.port or 0):
        problems.append(f"port={item.profile.port}")
    if not identity_matches:
        problems.append("uuid does not match the URI userinfo")
    if item.profile.flow != query.get("flow", ""):
        problems.append(f"flow={item.profile.flow!r}")
    if item.profile.validation.status != "ok":
        problems.append(f"validation={item.profile.validation.status}")
    report.add(
        f"{key}:profile_parse",
        not problems,
        (
            f"{parsed.hostname}:{parsed.port} vless/grpc/reality, uuid present, "
            f"flow={query.get('flow', '')!r}, validation={item.profile.validation.status}"
            + (f"; problems: {problems}" if problems else "")
        ),
        server=key,
        host=parsed.hostname,
        port=int(parsed.port or 0),
        service=query.get("serviceName", ""),
        sni=query.get("sni", ""),
        fingerprint=query.get("fp", ""),
        short_id=query.get("sid", ""),
        alpn_hint=query.get("support-x25519mlkem768", ""),
        unknown_params=sorted(item.profile.metadata.get("uri_params", {})),
    )
    return not problems


def build_config(uri: str, item, key: str, report: Report | None) -> dict | None:
    """Build the Xray document through the production builder and check fidelity."""
    parsed = urllib.parse.urlparse(uri)
    query = {
        name: values[0]
        for name, values in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()
    }
    try:
        config = EngineConfigBuilder(
            EngineSettings(log_level="info", listen_port=1080, tag=key)
        ).build(item.profile, item.identity, xray_version=xray_version() or "26.11.9", platform="android")
    except Exception as exc:  # noqa: BLE001 - the report must name the builder refusal
        if report is not None:
            report.add(f"{key}:config_build", False, f"{type(exc).__name__}: {exc}")
        return None

    document = config.document
    outbound = document["outbounds"][0]
    stream = outbound["streamSettings"]
    grpc = stream.get("grpcSettings", {})
    reality = stream.get("realitySettings", {})
    user = outbound["settings"]["vnext"][0]["users"][0]
    expected = {
        "network": "grpc",
        "security": "reality",
        "address": parsed.hostname,
        "port": int(parsed.port or 0),
        "uuid": urllib.parse.unquote(parsed.username or ""),
        "encryption": query.get("encryption", ""),
        "serviceName": query.get("serviceName", ""),
        "authority": query.get("authority", ""),
        "serverName": query.get("sni", ""),
        "publicKey": query.get("pbk", ""),
        "shortId": query.get("sid", ""),
        "fingerprint": query.get("fp", ""),
        "spiderX": query.get("spx", ""),
    }
    actual = {
        "network": stream.get("network"),
        "security": stream.get("security"),
        "address": outbound["settings"]["vnext"][0].get("address"),
        "port": int(outbound["settings"]["vnext"][0].get("port") or 0),
        "uuid": user.get("id"),
        "encryption": user.get("encryption"),
        "serviceName": grpc.get("serviceName"),
        "authority": grpc.get("authority", ""),
        "serverName": reality.get("serverName"),
        "publicKey": reality.get("publicKey"),
        "shortId": reality.get("shortId"),
        "fingerprint": reality.get("fingerprint"),
        "spiderX": reality.get("spiderX", ""),
    }
    lost = sorted(name for name, value in expected.items() if actual.get(name) != value)
    if report is not None:
        report.add(
            f"{key}:config_build",
            not lost,
            (
                f"vless/grpc/reality -> {parsed.hostname}:{parsed.port}, serviceName={expected['serviceName']}, "
                f"sni={expected['serverName']}, fp={expected['fingerprint']}, sid={expected['shortId']}, "
                f"authority={expected['authority']!r}, spiderX={expected['spiderX']}, uuid/encryption carried"
                + (f"; changed or lost: {lost}" if lost else "")
            ),
            server=key,
            features=list(config.features),
            outbound_tag=config.outbound_tags[0],
            uri_param_not_in_core=(
                "support-x25519mlkem768 is a client hint (the panel's PQ capability flag); "
                "the Xray core negotiates X25519MLKEM768 by itself, so it has no config field"
                if query.get("support-x25519mlkem768")
                else ""
            ),
        )
    if lost:
        return None
    return document


def run_server(server: dict, apk_sha: str, report: Report, baseline: dict) -> dict:
    key = server["key"]
    uri = server["uri"]
    host = urllib.parse.urlparse(uri).hostname or ""
    label = f"{server.get('label', key)} ({host})"
    summary: dict = {"key": key, "label": label, "checks": {}}

    def note(name: str, ok, detail: str, **extra) -> None:
        report.add(f"{key}:{name}", ok, detail, server=key, **extra)
        summary["checks"][name] = "PASS" if ok else ("SKIP" if ok is None else "FAIL")

    item = parse_uri(uri)
    if not check_profile(uri, item, report, key):
        summary["checks"]["profile_parse"] = "FAIL"
        return summary
    summary["checks"]["profile_parse"] = "PASS"

    document = build_config(uri, item, key, report)
    summary["checks"]["config_build"] = "PASS" if document else "FAIL"
    if document is None:
        return summary

    # ``show`` is a REALITY diagnostic switch: it prints the negotiated key
    # exchange, which is evidence, and changes no connection parameter.
    document.setdefault("log", {})["access"] = ACCESS_LOG
    document["outbounds"][0]["streamSettings"]["realitySettings"]["show"] = True
    PRIVATE_RUNS.mkdir(parents=True, exist_ok=True)
    config_path = PRIVATE_RUNS / f"{key}.json"
    config_path.write_text(json.dumps(document, indent=2), encoding="utf-8")

    started = start_engine(config_path, report, key)
    note(
        "engine_start",
        bool(started["pushed"] and started["started"]["ok"] and started["pid"]),
        f"config pushed={started['pushed']}, broadcast={started['started']['ok']}, pid={started['pid'] or 'none'}",
    )
    if not started["pid"]:
        note("reality_handshake", False, "no engine process, see xray.log")
        return summary

    socks = wait_socks()
    log = engine_log()
    reality_line = next((line for line in log.splitlines() if "REALITY localAddr" in line), "")
    version = xray_version()
    note(
        "reality_handshake",
        bool(socks["ok"]),
        (
            f"TLS 1.3 REALITY to {item.profile.address}:{item.profile.port} completed; "
            f"{reality_line.split('REALITY localAddr: ', 1)[-1] if reality_line else 'no show line'}; Xray {version}"
        ),
        server_ip=item.profile.address,
    )
    note(
        "vless_auth",
        bool(socks["ok"]),
        (
            f"uuid accepted: {socks.get('trace', {}).get('ip')} answered HTTP {socks.get('code')} over the VLESS session"
            if socks["ok"]
            else f"no VLESS session ({socks['raw']}); {log[-400:]}"
        ),
    )
    if not socks["ok"]:
        note("xray_outbound", False, "the outbound never carried a request")
        return summary

    exited = socks.get("trace", {})
    note(
        "xray_outbound",
        bool(exited.get("ip")),
        (
            f"access log: {access_log().splitlines()[-1] if access_log() else 'empty'}; "
            f"exit ip={exited.get('ip')} colo={exited.get('colo')} warp={exited.get('warp')}"
        ),
    )
    socks_ip = exited.get("ip", "")
    note(
        "socks_exit_ip",
        socks_ip == item.profile.address,
        f"exit {socks_ip or 'unknown'} vs server {item.profile.address} (Cloudflare colo {exited.get('colo', '?')})",
    )
    summary["socks"] = {"exit_ip": socks_ip, "colo": exited.get("colo", ""), "http": socks.get("code")}

    # ---------------------------------------------------------------- through TUN
    t.clear_logcat()
    t.start_vpn()
    state = t.wait_state(lambda seen: bool(seen.get("running")) or seen.get("ok") is False, timeout=45)
    running = bool(state and state.get("running"))
    network = t.vpn_network()
    note(
        "android_tun",
        running and "tun0" in network["raw"],
        f"state={state.get('state') if state else 'none'} fd={state.get('fd') if state else '?'} "
        f"network={network['raw'][:120] or 'n/a'}",
        vpn_state=state or {},
    )
    if not running:
        note("hev_forwarder", False, "the VpnService did not reach a running tunnel")
        return summary

    sleep(2.0)  # the first packet after establishment waits for the route
    forwarder = (state or {}).get("forwarder", "")
    stats0 = dict((state or {}).get("forwarderStats") or {})
    note(
        "hev_forwarder",
        forwarder == "CfTunForwarder",
        f"forwarder={forwarder} initial stats={stats0}",
        forwarder=forwarder,
    )

    served = robust(lambda: http(NAME_URL, timeout=20))
    note(
        "tcp_https",
        bool(served and served["ok"] and 200 <= int(served["code"]) < 400),
        f"{NAME_URL} through TUN: {served['raw'] if served else 'no answer'}",
        timing=served.get("time") if served else "",
    )
    def tun_probe() -> dict:
        fields = trace()
        return {"ok": bool(fields.get("ip")), **fields}

    tun_trace = robust(tun_probe)
    tun_ip = (tun_trace or {}).get("ip", "")
    note(
        "external_ip",
        bool(tun_ip) and tun_ip == item.profile.address,
        f"through TUN: {tun_ip or 'no answer'} (colo {(tun_trace or {}).get('colo', '?')}), "
        f"server={item.profile.address}, direct baseline={baseline.get('ip', '')}",
    )
    summary["tun"] = {"exit_ip": tun_ip, "colo": (tun_trace or {}).get("colo", "")}

    udp = None
    for _ in range(3):
        udp = t.dns_udp_query(timeout=10.0)
        if udp["ok"]:
            break
    answer = t.dns_a_record(udp.get("hex", "")) if udp and udp["ok"] else ""
    note(
        "udp",
        bool(udp and udp["ok"]),
        f"raw UDP DNS query through TUN: {udp['detail'] if udp else 'no answer'}",
    )
    carrier = baseline.get("dns", "")
    dns_ok = False
    detail = f"the tunnel's DNS answered {answer or 'no A record'}"
    if answer and t.routable(answer):
        dns_ok = True
        resolved = robust(
            lambda: http(NAME_URL, extra=f"--resolve example.com:443:{answer} "),
            attempts=2,
        )
        dns_ok = bool(resolved and resolved["ok"])
        detail = (
            f"example.com -> {answer} from the tunnel's UDP DNS, and that address served "
            f"{NAME_URL} inside the tunnel: {resolved['raw'] if resolved else 'no answer'}"
        )
        if carrier:
            detail += f" (without the tunnel the same query answered {carrier})"
    note("dns", dns_ok, detail)
    summary["dns"] = {"answer": answer, "carrier_answer": carrier, "udp_hex": (udp or {}).get("hex", "")[:80]}

    latest = t.latest_state(t.logcat()) or {}
    stats = dict(latest.get("forwarderStats") or {})
    note(
        "rx_tx",
        int(stats.get("tx_bytes", 0)) > 0 and int(stats.get("rx_bytes", 0)) > 0,
        f"forwarder counters {stats}",
        stats=stats,
    )

    timings = []
    for _ in range(3):
        probe = http(NAME_URL, timeout=20)
        if probe["ok"] and probe["time"]:
            timings.append(float(probe["time"]))
        sleep(1.0)
    note(
        "latency",
        bool(timings),
        f"{NAME_URL} through TUN: " + ", ".join(f"{value * 1000:.0f} ms" for value in timings),
        samples=timings,
    )

    speed = t.shell_text(
        f"curl -s -m 60 -o /dev/null -w 'bytes=%{{size_download}} t=%{{time_total}}' {SPEED_URL}",
        timeout=75,
    ).replace("\r", "")
    downloaded = int(t.field(speed, "bytes") or 0)
    seconds = float(t.field(speed, "t") or 0) or 0.0
    note(
        "throughput",
        downloaded > 0 and seconds > 0,
        f"{downloaded // 1024} KB in {seconds:.2f} s = "
        f"{(downloaded * 8 / seconds / 1e6) if seconds else 0:.2f} Mbit/s through TUN",
    )

    # ------------------------------------------------------------- fail closed
    t.engine_kill()
    wait_engine_gone(10)
    blocked = robust(lambda: http(NAME_URL, timeout=8), attempts=2, gap=1.0)
    note(
        "fail_closed",
        not (blocked and blocked["ok"]),
        f"engine killed while the tunnel stayed up: {blocked['raw'] if blocked else 'no answer'}",
    )
    still = t.latest_state(t.logcat()) or {}
    note(
        "fail_closed_service_stays",
        bool(still.get("running")),
        f"service state after the engine died: running={still.get('running')} state={still.get('state')}",
    )

    t.engine_start()
    recovered_socks = wait_socks(timeout=30)
    note("engine_restart", bool(recovered_socks["ok"]), f"engine back: {recovered_socks['raw']}")
    recovered = robust(lambda: http(NAME_URL, timeout=20), attempts=3)
    note(
        "fail_closed_recovery",
        bool(recovered and recovered["ok"]),
        f"traffic after restart: {recovered['raw'] if recovered else 'no answer'}",
    )

    # ------------------------------------------------------- crash + reconnect
    t.kill_app()
    gone = bool(wait_for(lambda: not t.vpn_network()["active"], timeout=20))
    note("app_killed_vpn_down", gone, f"VPN network active={t.vpn_network()['active']} after force-stop")
    started = start_engine(config_path, report, key)
    back = wait_socks(timeout=30)
    t.clear_logcat()
    t.start_vpn()
    again = t.wait_state(lambda item: bool(item.get("running")), timeout=45)
    sleep(2.0)
    final = robust(lambda: http(NAME_URL, timeout=20), attempts=3)
    note(
        "reconnect",
        bool(back["ok"] and again and again.get("running") and final and final["ok"]),
        f"cold start: engine={back['ok']} state={again.get('state') if again else 'none'} "
        f"traffic={final['raw'] if final else 'no answer'}",
    )

    # --------------------------------------------------------------- teardown
    t.kill_app()
    cleaned = wait_for(
        lambda: not engine_alive() and t.port_free() and not t.vpn_network()["active"],
        timeout=20,
    )
    note(
        "cleanup",
        bool(cleaned),
        f"engine={engine_alive()} port1080_free={t.port_free()} vpn_active={t.vpn_network()['active']}",
    )
    summary["apk_sha256"] = apk_sha
    return summary


# ------------------------------------------------------------------------ main
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--servers", default=str(DEFAULT_SERVERS))
    parser.add_argument("--apk", default=str(DEFAULT_APK))
    parser.add_argument("--report", default=str(DEFAULT_REPORT))
    parser.add_argument("--keep-apk", action="store_true")
    args = parser.parse_args()

    servers_file = Path(args.servers)
    if not servers_file.is_file():
        print(f"missing private server file: {servers_file}")
        return 2
    servers = json.loads(servers_file.read_text(encoding="utf-8"))["servers"]
    if len(servers) < 2:
        print("two servers are required")
        return 2

    apk = Path(args.apk)
    report = Report()
    online = t.devices()
    report.add("device_present", bool(online), online[0].strip() if online else "no device in 'adb devices'")
    if not online or not apk.is_file():
        report.add("apk", apk.is_file(), f"{apk} exists={apk.is_file()}")
        return finish(report, args)

    apk_sha = hashlib.sha256(apk.read_bytes()).hexdigest()
    report.add(
        "apk",
        True,
        f"{apk.name} {apk.stat().st_size // 1024} KB sha256={apk_sha[:16]}… built {time.strftime('%Y-%m-%d %H:%M', time.localtime(apk.stat().st_mtime))}",
    )
    report.add(
        "device",
        True,
        f"{t.shell_text('getprop ro.product.model')}, Android {t.shell_text('getprop ro.build.version.release')} "
        f"(SDK {t.shell_text('getprop ro.build.version.sdk')}), {t.shell_text('getprop ro.product.cpu.abi')}, "
        f"build {t.shell_text('getprop ro.build.display.id')}",
    )

    stay_on = t.shell_text("settings get global stay_on_while_plugged_in")
    private_dns = t.private_dns_mode()
    installed_now = False
    summaries: list[dict] = []
    try:
        install = t.adb("install", "-r", "-t", str(apk), timeout=300)
        installed_now = install.returncode == 0
        report.add("apk_installed", installed_now, t.text(install).strip().splitlines()[-1] if t.text(install).strip() else "no output")
        if not installed_now:
            return finish(report, args)
        t.shell_text(f"appops set {t.PACKAGE} ACTIVATE_VPN allow")
        granted = t.shell_text(f"appops get {t.PACKAGE} ACTIVATE_VPN")
        report.add("vpn_consent", "allow" in granted, granted[:120])
        t.shell_text("svc power stayon true")
        t.shell_text("input keyevent KEYCODE_WAKEUP")

        baseline = trace()
        baseline_ip = baseline.get("ip", "")
        direct = t.dns_udp_query(timeout=8.0)
        direct_answer = t.dns_a_record(direct.get("hex", "")) if direct["ok"] else ""
        report.add(
            "baseline",
            bool(baseline_ip),
            f"without the VPN: exit ip={baseline_ip or 'no answer'} colo={baseline.get('colo', '?')}; "
            f"carrier DNS answer for example.com={direct_answer or 'none'}",
        )

        for server in servers:
            summary = run_server(server, apk_sha, report, {"ip": baseline_ip, "dns": direct_answer})
            summaries.append(summary)

        # Switching: server 1 -> stop -> server 2 -> stop -> server 1 again.
        first = servers[0]
        item = parse_uri(first["uri"])
        document = build_config(first["uri"], item, first["key"], None)
        switch_ok = False
        if document:
            document.setdefault("log", {})["access"] = ACCESS_LOG
            PRIVATE_RUNS.mkdir(parents=True, exist_ok=True)
            path = PRIVATE_RUNS / f"{first['key']}.json"
            path.write_text(json.dumps(document, indent=2), encoding="utf-8")
            started = start_engine(path, report, first["key"])
            back = wait_socks(timeout=30)
            switch_ok = bool(started["pid"] and back["ok"] and back.get("trace", {}).get("ip") == item.profile.address)
            report.add(
                "switch_back_to_s1",
                switch_ok,
                f"after s1 -> s2 -> s1: pid={started['pid'] or 'none'} exit={back.get('trace', {}).get('ip')} "
                f"expected={item.profile.address}",
            )
            t.kill_app()
            wait_for(lambda: not engine_alive() and t.port_free(), timeout=20)
        report.add(
            "switch_sequence",
            switch_ok,
            "Сервер 1 -> стоп -> Сервер 2 -> стоп -> Сервер 1: final run used server 1's own outbound and exit IP",
        )
    finally:
        try:
            t.kill_app()
        except Exception:  # noqa: BLE001 - cleanup must continue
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
        t.adb("forward", "--remove", "tcp:11080")
        if installed_now and not args.keep_apk:
            t.shell_text(f"appops set {t.PACKAGE} ACTIVATE_VPN default")
            t.adb("uninstall", t.PACKAGE, timeout=120)

    report.add(
        "final_state",
        not t.vpn_network()["active"] and not engine_alive(),
        f"vpn_active={t.vpn_network()['active']} engine={engine_alive()} port1080_free={t.port_free()}",
    )
    report.add("servers", True, json.dumps(summaries, ensure_ascii=False))
    table = build_table(summaries)
    report.add("table", True, json.dumps(table, ensure_ascii=False))
    return finish(report, args, table)


def build_table(summaries: list[dict]) -> list[list[str]]:
    rows = [["Проверка", *[item.get("label", item["key"]) for item in summaries]]]
    for title, name in TABLE_ROWS:
        rows.append([title, *[item["checks"].get(name, "NOT TESTED") for item in summaries]])
    return rows


def finish(report: Report, args: argparse.Namespace, table: list[list[str]] | None = None) -> int:
    payload = report.to_dict()
    path = Path(args.report)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload["table"] = table
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({key: payload[key] for key in ("passed", "failed", "skipped")}, ensure_ascii=False))
    if table:
        print("\n".join(" | ".join(row) for row in table))
    print(f"report written to {path}")
    return 0 if payload["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
