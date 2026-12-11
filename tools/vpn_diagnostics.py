#!/usr/bin/env python3
"""Collect a single, redacted diagnostic bundle for the Windows VPN engine.

The bundle answers one question: *what does this machine look like right now
from the point of view of the tunnel?*  It is read-only -- no route, adapter,
service or DNS setting is changed, and nothing is started.

Reports::

    python tools/vpn_diagnostics.py                     # JSON + Markdown into artifacts/vpn-diagnostics/
    python tools/vpn_diagnostics.py --out DIR --label evening

What is collected: engine journals (state, plan, forwarder pid, applied routes),
Xray/forwarder binaries and versions, running processes, Wintun adapters with
addresses and MTU, IPv4 routes, the profile endpoint and the route that keeps it
outside the tunnel, SOCKS reachability, interface counters and the last errors.

Every value passes through :func:`scrub` first: UUIDs, tokens, passwords,
private keys, ``vless://``/``vmess://``/``ss://`` URIs and subscription URLs are
replaced with ``[redacted]`` before anything is written to disk.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SECRET_PATTERNS = (
    re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    re.compile(r"\b(?:vless|vmess|trojan|ss|ssr|hysteria2?)://\S+", re.IGNORECASE),
    re.compile(r"https?://\S*/(?:sub|subscription)/\S*", re.IGNORECASE),
    re.compile(r"(?i)\b(?:password|passwd|token|secret|api[_-]?key|uuid|private[_-]?key)\b\s*[:=]\s*\S+"),
    re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
)


def scrub(value: Any) -> Any:
    """Recursively replace secrets with ``[redacted]``."""
    if isinstance(value, str):
        text = value
        for pattern in SECRET_PATTERNS:
            text = pattern.sub("[redacted]", text)
        return text
    if isinstance(value, dict):
        return {key: ("[redacted]" if _secret_key(key) else scrub(item)) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(item) for item in value]
    return value


def _secret_key(key: Any) -> bool:
    return bool(
        re.search(r"(?i)(password|passwd|token|secret|api[_-]?key|uuid|private[_-]?key|uri|sub_url)", str(key))
    )


def _run(command: list[str], timeout: float = 20.0) -> dict[str, Any]:
    try:
        completed = subprocess.run(command, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"command": command, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
    raw = (completed.stdout or b"") + (completed.stderr or b"")
    text = ""
    for encoding in ("mbcs", "utf-8", "latin-1"):
        try:
            text = raw.decode(encoding)
            break
        except (UnicodeDecodeError, LookupError):
            continue
    return {
        "command": command,
        "ok": completed.returncode == 0,
        "exit_code": int(completed.returncode),
        "output": scrub(text.strip()[:4000]),
    }


def _which(*names: str) -> str:
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return ""


def _file_meta(path: str) -> dict[str, Any]:
    if not path or not Path(path).is_file():
        return {"present": False}
    file = Path(path)
    digest = hashlib.sha256()
    with file.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return {
        "present": True,
        "path": str(file),
        "bytes": file.stat().st_size,
        "sha256": digest.hexdigest(),
        "modified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(file.stat().st_mtime)),
    }


def _journal_dir() -> Path:
    override = os.environ.get("CFP_VPN_JOURNAL_DIR")
    if override:
        return Path(override)
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return Path(base) / "CloudflarePicker" / "vpn"


def _journals() -> list[dict[str, Any]]:
    directory = _journal_dir()
    if not directory.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for path in sorted(directory.glob("vpn-plan-*.json"))[-5:]:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            out.append({"file": path.name, "state": "unreadable"})
            continue
        plan = payload.get("plan") or {}
        out.append(
            {
                "file": path.name,
                "created_at": payload.get("created_at"),
                "state": payload.get("state"),
                "mode": plan.get("mode"),
                "tunnel": plan.get("tunnel"),
                "routes": plan.get("routes"),
                "forwarder_pid": payload.get("forwarder_pid"),
                "forwarder": payload.get("forwarder"),
                "bypass": payload.get("bypass"),
                "applied": [
                    {key: item.get(key) for key in ("action", "exit_code", "purpose", "interface_verified")}
                    for item in payload.get("applied") or []
                ],
                "failure": payload.get("failure"),
            }
        )
    return out


def _adapters() -> list[dict[str, Any]]:
    try:
        from engine.cfpicker.vpn import netif

        return [
            {
                "name": item.get("name"),
                "index": item.get("index"),
                "mtu": item.get("mtu"),
                "oper_status": item.get("oper_status"),
                "description": item.get("description"),
                "addresses": item.get("addresses"),
            }
            for item in netif.windows_adapters()
        ]
    except Exception as exc:  # noqa: BLE001 - diagnostics never raise
        return [{"error": f"{type(exc).__name__}: {exc}"}]


def _counters(tun_name: str) -> dict[str, Any]:
    try:
        from engine.cfpicker.vpn import netif

        counters = netif.interface_counters(tun_name)
        return counters.to_dict() if counters else {"present": False}
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"}


def _routes() -> dict[str, Any]:
    result = _run(["route", "print", "-4"], timeout=20)
    rows = []
    for line in str(result.get("output") or "").splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0].count(".") == 3 and parts[1].count(".") == 3:
            rows.append(parts[:5])
    defaults = [row for row in rows if row[0] == "0.0.0.0" and row[1] == "0.0.0.0"]
    return {
        "row_count": len(rows),
        "default_routes": defaults,
        "tunnel_rows": [row for row in rows if "198.18." in " ".join(row)],
        "raw_ok": result.get("ok"),
    }


def _processes() -> dict[str, Any]:
    names = ("xray.exe", "hev-socks5-tunnel.exe", "wintun.exe")
    found: dict[str, Any] = {}
    for name in names:
        result = _run(["tasklist", "/FI", f"IMAGENAME eq {name}", "/FO", "CSV", "/NH"], timeout=15)
        lines = [line for line in str(result.get("output") or "").splitlines() if name.lower() in line.lower()]
        found[name] = {"running": bool(lines), "rows": lines[:5]}
    return found


def _versions(xray: str, hev: str) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    if xray:
        payload["xray"] = _run([xray, "version"], timeout=20)
    payload["hev"] = _run([hev, "--version"], timeout=10) if hev else {"ok": False, "error": "not installed"}
    return payload


def _endpoint_route(host: str, tun: dict[str, Any]) -> dict[str, Any]:
    try:
        from engine.cfpicker.vpn import bypass

        resolution = bypass.resolve_endpoint(host)
        plan = bypass.plan_bypass(
            resolution,
            tun_name=str(tun.get("name") or ""),
            tun_address=str(tun.get("address") or "198.18.0.1"),
            tun_prefix=int(tun.get("prefix") or 24),
        )
        verification = bypass.verify_bypass(plan) if plan.routes else {"ok": False, "routes": []}
        return {
            "resolution": resolution.to_dict(),
            "plan": plan.to_dict(),
            "installed": verification,
        }
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"}


def _socks_probe(port: int) -> dict[str, Any]:
    if not port:
        return {"ok": False, "detail": "no proxy port in the journal"}
    started = time.monotonic()
    try:
        with socket.create_connection(("127.0.0.1", int(port)), timeout=3) as sock:
            sock.sendall(b"\x05\x01\x00")
            reply = sock.recv(2)
    except OSError as exc:
        return {"ok": False, "detail": f"{type(exc).__name__}: {exc}"}
    return {
        "ok": reply == b"\x05\x00",
        "detail": f"SOCKS5 greeting {reply!r} in {(time.monotonic() - started) * 1000:.0f} ms",
    }


def collect(*, label: str = "", endpoint: str = "") -> dict[str, Any]:
    from engine.cfpicker.vpn.windows import TUN_ADDRESS, TUN_MTU, TUN_NAME, TUN_PREFIX, is_elevated

    journals = _journals()
    latest = journals[-1] if journals else {}
    plan = (latest.get("plan") if isinstance(latest.get("plan"), dict) else None) or {}
    tunnel = plan.get("tunnel") or {"name": TUN_NAME, "address": TUN_ADDRESS, "prefix": TUN_PREFIX, "mtu": TUN_MTU}
    adapters = _adapters()
    present = next(
        (item for item in adapters if str(item.get("name") or "").lower() == str(tunnel.get("name") or "").lower()),
        None,
    )
    xray = _which("xray.exe", "xray") or os.environ.get("CFP_XRAY_PATH", "")
    hev = _which("hev-socks5-tunnel.exe", "hev-socks5-tunnel")
    proxy_port = 0
    for row in plan.get("routes") or []:
        _ = row
    if isinstance(latest.get("forwarder"), dict):
        proxy_port = int(latest.get("plan", {}).get("proxy_port") or 0)
    return {
        "schema": 1,
        "label": label,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "platform": sys.platform,
            "python": sys.version.split()[0],
            "elevated": is_elevated(),
            "computer": os.environ.get("COMPUTERNAME", ""),
        },
        "engine": {
            "journal_dir": str(_journal_dir()),
            "journals": journals,
            "latest_state": latest.get("state"),
            "mode": plan.get("mode"),
            "tunnel": tunnel,
            "forwarder_pid": latest.get("forwarder_pid"),
            "failure": latest.get("failure"),
        },
        "binaries": {
            "xray": _file_meta(xray),
            "forwarder": _file_meta(hev),
            "versions": _versions(xray, hev),
        },
        "processes": _processes(),
        "adapters": adapters,
        "tunnel": {
            "present": bool(present),
            "adapter": present,
            "counters": _counters(str(tunnel.get("name") or TUN_NAME)),
            "configured_mtu": tunnel.get("mtu"),
            "adapter_mtu_note": "Wintun keeps the adapter MTU at 65535; the forwarder enforces the configured value",
        },
        "routes": _routes(),
        "endpoint": _endpoint_route(endpoint or os.environ.get("CFP_DIAG_ENDPOINT", ""), tunnel),
        "socks": _socks_probe(proxy_port),
    }


def to_markdown(payload: dict[str, Any]) -> str:
    engine = payload.get("engine") or {}
    tunnel = payload.get("tunnel") or {}
    adapter = tunnel.get("adapter") or {}
    counters = tunnel.get("counters") or {}
    routes = payload.get("routes") or {}
    endpoint = (payload.get("endpoint") or {}).get("resolution") or {}
    lines = [
        f"# VPN diagnostics{' — ' + payload['label'] if payload.get('label') else ''}",
        "",
        f"Generated: `{payload.get('generated_at')}` on `{(payload.get('host') or {}).get('computer')}`",
        f"Elevated: `{(payload.get('host') or {}).get('elevated')}`",
        "",
        "## Engine",
        "",
        f"- journal state: `{engine.get('latest_state')}` (mode `{engine.get('mode')}`)",
        f"- forwarder pid: `{engine.get('forwarder_pid')}`",
        f"- last failure: `{engine.get('failure')}`",
        "",
        "## Tunnel",
        "",
        f"- adapter present: `{tunnel.get('present')}`",
        f"- name/index: `{adapter.get('name')}` / `{adapter.get('index')}`",
        f"- addresses: `{adapter.get('addresses')}`",
        f"- adapter MTU: `{adapter.get('mtu')}` (configured `{tunnel.get('configured_mtu')}`)",
        f"- counters: rx `{counters.get('rx_bytes')}` / tx `{counters.get('tx_bytes')}`",
        "",
        "## Endpoint bypass",
        "",
        f"- host: `{endpoint.get('host')}` -> `{endpoint.get('ipv4')}` (v6: `{endpoint.get('ipv6')}`)",
        f"- resolved by: `{endpoint.get('source')}`",
        "",
        "## Routes",
        "",
        f"- rows: `{routes.get('row_count')}`",
        f"- default: `{routes.get('default_routes')}`",
        "",
        "## SOCKS",
        "",
        f"- `{(payload.get('socks') or {}).get('detail')}`",
        "",
        "## Processes",
        "",
    ]
    for name, info in ((payload.get("processes") or {})).items():
        lines.append(f"- `{name}`: running `{info.get('running')}`")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(ROOT / "artifacts" / "vpn-diagnostics"))
    parser.add_argument("--label", default="")
    parser.add_argument("--endpoint", default="", help="profile endpoint host (never printed verbatim in the URI)")
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args()

    payload = collect(label=args.label, endpoint=args.endpoint)
    safe = scrub(payload)
    if not args.no_write:
        target = Path(args.out)
        target.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        json_path = target / f"vpn-diagnostics-{stamp}.json"
        md_path = target / f"vpn-diagnostics-{stamp}.md"
        json_path.write_text(json.dumps(safe, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        md_path.write_text(to_markdown(safe) + "\n", encoding="utf-8")
        print(f"json: {json_path}")
        print(f"markdown: {md_path}")
    print(to_markdown(safe))
    return 0


if __name__ == "__main__":
    sys.exit(main())
