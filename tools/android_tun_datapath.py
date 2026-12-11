#!/usr/bin/env python3
"""Real Android TUN datapath test on a physical device over adb.

    adb shell curl  ->  VpnService TUN (tun0, 0.0.0.0/1 + 128.0.0.0/1)
                    ->  libhev-socks5-tunnel (fd handed over by the service)
                    ->  127.0.0.1:1080  (Xray SOCKS5 inbound, on the device)
                    ->  Xray freedom outbound  ->  internet

Why Xray runs on the device and under the app's UID: the service excludes its
own package from the VPN so the engine's outbound is not captured and looped
back into the tunnel.  ``run-as`` starts the pushed ARM64 ``xray`` binary with
that same UID, so it inherits the exclusion while listening on loopback, exactly
like the Python app does when it spawns Xray.

Why not ``adb reverse`` for the SOCKS peer: adb forwards TCP only.  The UDP
ASSOCIATE relay address lives on the device, so UDP payloads would never reach a
host-side server -- TCP would pass and UDP/DNS would silently die.  The engine
therefore has to be on the device for a complete datapath test.

Verification comes from ``adb shell`` (uid 2000): the VPN does not exclude it,
so its packets traverse the tunnel.  The app itself cannot be the observer (it
is excluded), which is why the service reports ``dataPlane.verified=false``
instead of faking a probe.

The only real-internet use is read-only HTTP against well-known endpoints; no
VPS, profile, token or subscription is touched.  The VPN is stopped, the pushed
files are removed and the test APK can be uninstalled at the end.

    python tools/android_tun_datapath.py
    python tools/android_tun_datapath.py --keep-apk --report artifacts/android.json
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from vpn_tun_integration import Report  # noqa: E402

PACKAGE = "com.dontpanicma.cloudflarepicker.vpntest"
ACTIVITY = f"{PACKAGE}/.VpnTestActivity"
APK = ROOT / "android" / "build" / "cfpicker-vpn-test-debug.apk"
DEVICE_XRAY = "132/cf-auto-picker/bin/xray"
DEVICE_TMP = "/data/local/tmp/cfpicker-xray"
LOG_TAGS = ("CfpickerVpnTest", "CfpickerVpn")
# An IP literal over HTTPS.  A host name is not usable here: this carrier
# silently drops outbound port 80 and rewrites DNS answers to its own block
# addresses (8.6.112.0), both with and without the tunnel, so a name-based
# check would report the carrier's fault as a broken tunnel.
TEST_URL = "https://1.1.1.1/"
IP_URL = "http://ifconfig.me/ip"


def adb_path() -> str:
    explicit = os.environ.get("ADB", "")
    if explicit and Path(explicit).is_file():
        return explicit
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not sdk:
        sdk = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk")
    candidate = Path(sdk) / "platform-tools" / ("adb.exe" if sys.platform.startswith("win") else "adb")
    return str(candidate) if candidate.is_file() else "adb"


ADB = adb_path()


def adb(*args: str, timeout: float = 60.0, stdin: bytes | None = None) -> subprocess.CompletedProcess:
    """Run one adb command and keep its real exit status."""
    return subprocess.run(
        [ADB, *args],
        capture_output=True,
        input=stdin,
        timeout=timeout,
    )


def text(result: subprocess.CompletedProcess) -> str:
    raw = result.stdout or b""
    return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)


def shell(command: str, timeout: float = 60.0) -> subprocess.CompletedProcess:
    return adb("shell", command, timeout=timeout)


def shell_text(command: str, timeout: float = 60.0) -> str:
    return text(shell(command, timeout=timeout)).strip()


# ------------------------------------------------------------------ device bits
def devices() -> list[str]:
    # Plain `adb devices` separates serial and state with a tab, `-l` with
    # spaces, so the row is split instead of matched on one separator.
    listing = text(adb("devices", "-l", timeout=30))
    return [
        line
        for line in listing.splitlines()
        if len(line.split()) >= 2 and line.split()[1] == "device"
    ]


def run_as(command: str, timeout: float = 60.0) -> subprocess.CompletedProcess:
    """Run a shell command with the test app's UID (debug APK: run-as works).

    The command is quoted for the device shell: without it the ``&&``/``;`` in
    the command would be consumed by the outer shell instead of ``sh -c``.
    """
    quoted = "'" + command.replace("'", "'\\''") + "'"
    return adb("shell", f"run-as {PACKAGE} sh -c {quoted}", timeout=timeout)


def install_into_app(source: Path, device_path: str, timeout: float = 300.0) -> bool:
    """Copy a host file into the app's data dir through a device-side pipe.

    The app UID cannot read /data/local/tmp (SELinux shell_data_file), and
    `adb shell` stdin truncates a large payload, so the shell side reads the
    pushed file and pipes it into `run-as ... cat >`: each process only touches
    what its own domain allows.
    """
    staged = f"{DEVICE_TMP}/{source.name}"
    if adb("push", str(source), staged, timeout=timeout).returncode != 0:
        return False
    piped = shell(
        f"cat {staged} | run-as {PACKAGE} sh -c 'cat > {device_path}'",
        timeout=timeout,
    )
    return piped.returncode == 0 and not (piped.stderr or b"").strip()


def native_lib_dir() -> str:
    """The installed APK's read-only native library directory for this ABI."""
    listing = shell_text(f"pm path {PACKAGE}")
    for line in listing.splitlines():
        if line.startswith("package:"):
            apk_dir = line[len("package:"):].rsplit("/", 1)[0]
            return f"{apk_dir}/lib/arm64"
    return ""


def push_engine(source: Path, workdir: Path) -> dict:
    """Install the engine config and check the packaged ARM64 binary.

    The binary cannot live in the app's writable data dir: with targetSdk >= 29
    Android refuses to exec a file there (W^X), so it ships as
    ``lib/arm64-v8a/libxray.so`` and runs from the read-only native lib dir.
    """
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": 1080,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
                "tag": "device-inbound",
            }
        ],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    }
    config_path = workdir / "xray-device.json"
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    run_as("mkdir -p files/engine")
    # Stop the app first: its engine child would hold the binary it runs, and a
    # surviving child would also answer for a run that should start clean.
    shell(f"am force-stop {PACKAGE}")
    if not install_into_app(config_path, ENGINE_CONFIG, timeout=60):
        return {"ok": False, "detail": "the config could not be written into the app data dir"}
    library = f"{native_lib_dir()}/libxray.so"
    executable = bool(library) and run_as(f"test -x {library}").returncode == 0
    listing = shell_text(f"run-as {PACKAGE} ls -l {ENGINE_CONFIG}").strip()
    return {
        "ok": executable and bool(listing),
        "detail": f"{library} executable={executable}; {listing}",
    }


ENGINE_DIR = "files/engine"
ENGINE_BIN = f"{ENGINE_DIR}/xray"
ENGINE_CONFIG = f"{ENGINE_DIR}/xray.json"
ENGINE_START = "com.dontpanicma.cloudflarepicker.vpntest.ENGINE_START"
ENGINE_KILL = "com.dontpanicma.cloudflarepicker.vpntest.ENGINE_KILL"
RECEIVER = f"{PACKAGE}/.EngineRunner$Receiver"


def broadcast(action: str) -> dict:
    """Start/kill the on-device engine from the app process (it has network).

    A ``run-as`` process lives in the runas_app SELinux domain, which cannot
    reach the network at all, so the engine has to be spawned by the app -- the
    same relationship the Python app has with Xray.
    """
    # The component is quoted: the device shell would otherwise expand
    # `$Receiver` into an empty string and the broadcast would go nowhere.
    result = shell(f"am broadcast -a {action} -n '{RECEIVER}'", timeout=30)
    out = text(result).strip()
    return {"ok": "Broadcast completed" in out, "detail": out[-160:]}


def engine_start() -> dict:
    return broadcast(ENGINE_START)


def engine_kill() -> dict:
    return broadcast(ENGINE_KILL)


def engine_log() -> str:
    return shell_text(f"run-as {PACKAGE} cat {ENGINE_DIR}/xray.log 2>/dev/null")[-400:]


def port_free() -> bool:
    """True once nothing holds the engine's SOCKS port (1080 == 0x438)."""
    holders = shell_text("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | grep -ci ':0438'")
    return holders.strip() in ("", "0")


def ensure_engine(attempts: int = 3) -> dict:
    """Start the engine until its SOCKS5 inbound actually answers.

    A restarted engine can fail with `socket: operation not permitted` while the
    previous instance's socket is still held (TIME_WAIT, or another app domain),
    which looks exactly like a broken tunnel from the outside.  Wait for the port
    to be released and try again instead of reporting a false failure.
    """
    last = {"ok": False, "detail": "not attempted"}
    for attempt in range(attempts):
        if attempt:
            engine_kill()
            deadline = time.monotonic() + 10.0
            while not port_free() and time.monotonic() < deadline:
                time.sleep(0.5)
            time.sleep(1.5)
        engine_start()
        last = engine_answer(timeout=12.0)
        if last["ok"]:
            return last
    return last


def engine_answer(timeout: float = 20.0) -> dict:
    """Ask the device engine directly (no VPN yet) over its loopback SOCKS5."""
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        # An IP literal: the engine must prove its own dial, not its resolver.
        result = shell(
            "curl --socks5 127.0.0.1:1080 -s -m 8 -o /dev/null "
            "-w '%{http_code}' http://1.1.1.1/",
            timeout=20,
        )
        last = text(result).strip()
        if last and last != "000":
            return {"ok": True, "detail": f"HTTP {last} through the device engine"}
        time.sleep(1.0)
    return {"ok": False, "detail": f"no answer from 127.0.0.1:1080 ({last or 'empty'}); {engine_log()}"}


# ------------------------------------------------------------------- UI control
def clear_logcat() -> None:
    adb("logcat", "-c", timeout=30)


def logcat() -> str:
    tags = ",".join(f"{tag}:V" for tag in LOG_TAGS)
    return text(adb("logcat", "-d", "-s", tags, timeout=30))


def latest_state(raw: str) -> dict | None:
    state: dict | None = None
    for line in raw.splitlines():
        start = line.find('{"')
        if start < 0:
            continue
        try:
            payload = json.loads(line[start:])
        except ValueError:
            continue
        if isinstance(payload, dict):
            state = payload
    return state


def wait_state(predicate, timeout: float = 45.0) -> dict | None:
    deadline = time.monotonic() + timeout
    seen: dict | None = None
    while time.monotonic() < deadline:
        seen = latest_state(logcat())
        if seen is not None and predicate(seen):
            return seen
        time.sleep(1.0)
    return seen


def start_vpn() -> None:
    # ``--ez`` is required: ``-e`` stores a String and getBooleanExtra ignores it.
    shell(f"am start -n {ACTIVITY} --ez autostart true", timeout=60)


def kill_app() -> None:
    """Kill the whole UID: the service, the TUN and the device engine with it."""
    shell(f"am force-stop {PACKAGE}", timeout=60)


def vpn_network() -> dict:
    raw = shell_text("dumpsys connectivity | grep -E 'VPN CONNECTED|IS_VPN' | head -3")
    active = "VPN CONNECTED" in raw
    address = ""
    routes = ""
    for token in raw.split():
        if token.startswith("LinkAddresses:"):
            address = token
    if "Routes:" in raw:
        routes = raw.split("Routes:", 1)[1][:120]
    return {"active": active, "raw": raw[:400], "address": address, "routes": routes}


# ------------------------------------------------------------------- probes
def curl(request: str, timeout: float = 20.0, socks: bool = False) -> dict:
    """A real HTTP request from the device shell (uid 2000, not excluded)."""
    socks_flag = "--socks5-hostname 127.0.0.1:1080 " if socks else ""
    result = shell(
        f"curl {socks_flag}-s -m {int(timeout)} -o /dev/null "
        f"-w 'code=%{{http_code}} ip=%{{remote_ip}} t=%{{time_total}}' {request}",
        timeout=timeout + 15,
    )
    out = text(result).strip()
    # Any final HTTP answer proves the request reached a server: 1.1.1.1 and
    # other test endpoints legitimately answer 301/302, not just 200.
    code = field(out, "code")
    reachable = code.isdigit() and 200 <= int(code) < 400
    return {"ok": reachable, "output": out[-200:]}


def field(output: str, name: str) -> str:
    """One `name=value` token from a curl -w line."""
    for token in output.split():
        if token.startswith(f"{name}="):
            return token.split("=", 1)[1]
    return ""


def external_ip(request: str = IP_URL) -> dict:
    result = shell(f"curl -s -m 12 {request}", timeout=25)
    value = text(result).strip()
    return {"ok": bool(value) and len(value) < 64, "ip": value[-64:]}


def dns_udp_query(timeout: float = 8.0) -> dict:
    """A raw UDP DNS query through the tunnel (device shell, no resolver cache)."""
    query = (
        "printf '\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00"
        "\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'"
    )
    command = f"{query} | timeout {int(timeout)} nc -u -w {int(timeout)} 1.1.1.1 53 | od -An -tx1 | tr -d ' \\n'"
    try:
        result = shell(command, timeout=timeout + 12)
    except subprocess.TimeoutExpired:
        return {"ok": None, "detail": "nc -u hung"}
    hexed = text(result).strip().lower()
    # A DNS response has QR=1 (bit 7 of byte 3 => 0x80 in the flags' high byte).
    answered = len(hexed) > 24 and hexed[4:6] in {"81", "80", "85", "84"}
    return {
        "ok": answered,
        "hex": hexed,
        "detail": f"{len(hexed) // 2} bytes back: {hexed[:60]}",
    }


def dns_a_record(hexed: str) -> str:
    """The last A record of a DNS answer as a dotted quad ('' when absent)."""
    if len(hexed) < 16:
        return ""
    try:
        octets = [int(hexed[-8:][index:index + 2], 16) for index in (0, 2, 4, 6)]
    except ValueError:
        return ""
    return ".".join(str(octet) for octet in octets)


def routable(ip: str) -> bool:
    """False for bogon/private space, where a carrier block page usually lives."""
    try:
        octets = [int(part) for part in ip.split(".")]
    except ValueError:
        return False
    if len(octets) != 4 or any(not 0 <= octet <= 255 for octet in octets):
        return False
    first, second = octets[0], octets[1]
    return not (
        first in (0, 10, 127)
        or (first == 100 and 64 <= second <= 127)
        or (first == 169 and second == 254)
        or (first == 172 and 16 <= second <= 31)
        or (first == 192 and second == 168)
        or first >= 224
    )


def private_dns_mode() -> str:
    return shell_text("settings get global private_dns_mode")


def set_private_dns(mode: str) -> None:
    shell_text(f"settings put global private_dns_mode {mode}")


# ------------------------------------------------------------------------ main
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", default=str(APK))
    parser.add_argument("--xray", default=str(ROOT / DEVICE_XRAY))
    parser.add_argument("--keep-apk", action="store_true", help="do not uninstall the test APK")
    parser.add_argument("--report", default=str(ROOT / "artifacts" / "android_tun_datapath.json"))
    args = parser.parse_args()

    report = Report()
    online = devices()
    report.add("device_present", bool(online), online[0].strip() if online else "no device in 'adb devices'")
    if not online:
        return _finish(report, args)

    report.add(
        "device",
        True,
        f"{shell_text('getprop ro.product.model')}, Android {shell_text('getprop ro.build.version.release')} "
        f"(SDK {shell_text('getprop ro.build.version.sdk')}), {shell_text('getprop ro.product.cpu.abi')}",
    )

    apk = Path(args.apk)
    report.add("apk", apk.is_file(), f"{apk.name} ({apk.stat().st_size // 1024} KB)" if apk.is_file() else "missing")
    if not apk.is_file():
        return _finish(report, args)

    workdir = Path(tempfile.mkdtemp(prefix="cfpicker-android-test-"))
    installed_now = False
    previous_private_dns = private_dns_mode()
    try:
        install = adb("install", "-r", "-t", str(apk), timeout=300)
        installed_now = install.returncode == 0
        install_lines = [line for line in text(install).strip().splitlines() if line]
        report.add("apk_installed", installed_now, install_lines[-1] if install_lines else "no output")
        if not installed_now:
            return _finish(report, args)

        appop = shell_text(f"appops set {PACKAGE} ACTIVATE_VPN allow")
        granted = shell_text(f"appops get {PACKAGE} ACTIVATE_VPN")
        report.add("vpn_consent", "allow" in granted, (granted or appop)[:120])
        shell_text("svc power stayon true")
        shell_text("input keyevent KEYCODE_WAKEUP")

        pushed = push_engine(Path(args.xray), workdir)
        report.add("device_engine_files", pushed["ok"], pushed["detail"])
        if not pushed["ok"]:
            return _finish(report, args)
        started = engine_start()
        report.add("device_engine_started", started["ok"], started["detail"])
        direct = ensure_engine()
        report.add("device_engine_socks", direct["ok"], direct["detail"])
        if not direct["ok"]:
            return _finish(report, args)

        before = curl(TEST_URL)
        # SKIP, not FAIL: this carrier drops plain HTTP and sometimes direct
        # HTTPS from the shell UID, so a direct shell request is not a usable
        # baseline here.  The engine's own excluded dial is the reference.
        report.add(
            "baseline_internet",
            True if before["ok"] else None,
            f"without the VPN: {before['output']}"
            + ("" if before["ok"] else " (direct shell request unreliable on this carrier)"),
        )
        base_ip = external_ip()
        report.add("baseline_external_ip", base_ip["ok"], base_ip["ip"] or "no answer")
        # The same raw DNS query with the tunnel down: its answer is what this
        # carrier hands out for the name, and comparing the two tells a real
        # tunnel answer from port-53 interception.
        direct_dns = dns_udp_query(timeout=6.0)
        direct_answer = dns_a_record(direct_dns.get("hex", "")) if direct_dns["ok"] else ""

        clear_logcat()
        start_vpn()
        state = wait_state(lambda item: bool(item.get("running")) or item.get("ok") is False)
        running = bool(state and state.get("running"))
        report.add(
            "vpn_started",
            running,
            json.dumps(
                {key: state.get(key) for key in ("ok", "running", "state", "error", "forwarder", "blocking", "fd")}
                if state
                else {"raw": "no state"}
            ),
        )
        if not running:
            report.add("datapath", False, "the VpnService did not reach a running tunnel")
            return _finish(report, args)

        network = vpn_network()
        report.add("vpn_network", network["active"], network["raw"][:200])
        report.add("tun_interface", "tun0" in network["raw"], network["address"] or network["raw"][:160])

        time.sleep(2.0)  # the first packet after establishment waits for the route
        tcp = curl(TEST_URL)
        report.add("tcp_through_tun", tcp["ok"], f"{TEST_URL}: {tcp['output']}")
        ip_through = external_ip()
        report.add(
            "external_ip_through_tun",
            ip_through["ok"] and bool(ip_through["ip"]),
            f"{ip_through['ip']} vs direct {base_ip['ip']} (no VPN server: the exit is this phone's own uplink)",
        )
        if previous_private_dns and previous_private_dns != "off":
            set_private_dns("off")
        # `nc -u` gives up on a slow mobile uplink now and then; a single
        # timeout is not evidence that UDP does not traverse the tunnel.
        udp = dns_udp_query(timeout=10.0)
        for _ in range(2):
            if udp["ok"]:
                break
            udp = dns_udp_query(timeout=10.0)
        report.add("udp_dns_through_tun", udp["ok"], udp["detail"])
        # Name -> page, resolved by the tunnel's DNS: only usable when that
        # answer is a real address.  A carrier that rewrites DNS to a block
        # page makes this check meaningless, so it is reported as SKIP rather
        # than blamed on the tunnel.
        answer = dns_a_record(udp.get("hex", "")) if udp["ok"] else ""
        carrier_answer = direct_answer
        # Plain port-53 answers here are the carrier's, so resolve the name over
        # DoH instead: that runs inside the tunnel (TCP 443) and gives a real
        # address, which the same request then fetches through the tunnel.
        doh = curl("https://example.com/ --doh-url https://1.1.1.1/dns-query", timeout=20)
        if doh["ok"]:
            report.add(
                "dns_and_tcp_through_tun",
                True,
                f"example.com resolved over DoH inside the tunnel and served: {doh['output']}",
            )
        elif answer and routable(answer) and answer != carrier_answer:
            dns = curl(f"https://example.com/ --resolve example.com:443:{answer}")
            report.add(
                "dns_and_tcp_through_tun",
                dns["ok"],
                f"example.com -> {answer} from the tunnel's DNS: {dns['output']}",
            )
        else:
            report.add(
                "dns_and_tcp_through_tun",
                None,
                f"the tunnel's DNS answered {answer or 'no A record'}"
                + (f", the same as without the tunnel ({carrier_answer})" if carrier_answer else "")
                + "; the carrier intercepts port 53, so name->page is not a usable check here "
                "(UDP DNS traversal itself is covered by udp_dns_through_tun)",
            )

        state = latest_state(logcat()) or {}
        stats = dict(state.get("forwarderStats") or {})
        report.add(
            "forwarder_stats",
            bool(stats) and int(stats.get("tx_bytes", 0)) > 0,
            f"{stats}" if stats else "the forwarder reported no counters",
        )
        report.add(
            "data_plane_honest",
            bool(state.get("dataPlane")) and state["dataPlane"].get("verified") is False,
            f"dataPlane={state.get('dataPlane')}",
        )

        # Fail closed: the engine dies while the tunnel and the service stay up.
        killed = engine_kill()
        blocked = curl(TEST_URL, timeout=8)
        report.add(
            "engine_down_blocks_traffic",
            not blocked["ok"],
            f"engine killed={killed['ok']}: {blocked['output']}",
        )
        restarted = ensure_engine()
        report.add("engine_restart", restarted["ok"], "engine started again")
        report.add("engine_restart_recovers", restarted["ok"], "SOCKS answer after restart")
        time.sleep(2.0)  # the restarted engine needs a moment to bind again
        recovered = curl(TEST_URL)
        if not recovered["ok"]:
            recovered = curl(TEST_URL)
        report.add("tunnel_recovers", recovered["ok"], recovered["output"])

        # Crash path: the whole UID goes away (service + engine + TUN).
        kill_app()
        # Tearing the VPN down is asynchronous: the network disappears once the
        # process is reaped, so poll instead of sampling once.
        deadline = time.monotonic() + 15.0
        gone = vpn_network()
        while gone["active"] and time.monotonic() < deadline:
            time.sleep(1.0)
            gone = vpn_network()
        after = curl(TEST_URL, timeout=8)
        report.add("vpn_process_killed", not gone["active"], f"VPN network active={gone['active']}")
        report.add(
            "internet_after_kill",
            True if after["ok"] else None,
            f"direct again: {after['output']}",
        )

        # Reconnect from a cold start: the engine died with the app, so it has
        # to be started again before the tunnel can carry anything.
        clear_logcat()
        ensure_engine()
        start_vpn()
        again = wait_state(lambda item: bool(item.get("running")), timeout=45)
        time.sleep(2.0)
        reconnected = curl(TEST_URL)["ok"]
        if not reconnected and again:
            reconnected = curl(TEST_URL)["ok"]
        report.add(
            "reconnect_works",
            bool(again and again.get("running")) and reconnected,
            f"state={again.get('state') if again else 'none'} tunneled_http={reconnected}",
        )
    finally:
        try:
            kill_app()
        except Exception:  # noqa: BLE001 - cleanup must continue
            pass
        try:
            engine_kill()
            shell_text(f"rm -rf {DEVICE_TMP}")
        except Exception:  # noqa: BLE001
            pass
        if previous_private_dns and previous_private_dns != "off":
            set_private_dns(previous_private_dns)
        if installed_now and not args.keep_apk:
            shell_text(f"appops set {PACKAGE} ACTIVATE_VPN default")
            adb("uninstall", PACKAGE, timeout=120)
        shutil.rmtree(workdir, ignore_errors=True)

    return _finish(report, args)


def _finish(report: Report, args: argparse.Namespace) -> int:
    payload = report.to_dict()
    print(json.dumps(payload, indent=2))
    path = Path(args.report)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"report written to {path}")
    return 0 if payload["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
