"""Resumable Cloudflare-IP search for the attached Swedish VLESS profiles (Android only).

Every candidate is verified with a real Xray 26.11.9 engine on the phone: the
profile keeps all of its parameters, only the outbound address changes.  A pass
requires a trace answered *through the tunnel* with ``ip=203.0.113.10``.

The search is batched, state is written after every batch, and rerunning the
script continues where it stopped.  Nothing outside ``artifacts/`` is touched.

    python tools/android_cf_picker_search.py --transport xhttp --batches 20
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import os
import random
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "engine"))

from android_vless_grpc_e2e import start_engine, t  # noqa: E402
from cfpicker.clients.importer import parse_uri  # noqa: E402
from cfpicker.local.pipeline import build_ip_pool  # noqa: E402
from cfpicker.vpn.config import EngineConfigBuilder, EngineSettings  # noqa: E402

WORK = ROOT / "artifacts" / "android_cf_picker_search"
PROFILES = ROOT / "artifacts" / "private" / "cf-profiles.json"
POOL_DIR = ROOT / "cf-auto-picker"
SNI = "vpn.example.com"
EXPECTED_EXIT = "203.0.113.10"
PORTS = {"xhttp": 443, "ws": 2053}
SOCKS_BASE = 1081
TEST_URL = "https://1.1.1.1/cdn-cgi/trace"
TRACE_URL = "https://vpn.example.com/"
MAX_BATCH = 8        # concurrent Xray VLESS sessions per engine run
PACKET = 120         # candidates per save point (TLS gate is cheap)
PREFILTER_PARALLEL = 30


class Report:
    """Silences the helper's per-call printing."""

    def add(self, *a, **k) -> None:
        return None


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ------------------------------------------------------------------ ip pool
def _json_ips() -> list[str]:
    out: list[str] = []
    for path in sorted((POOL_DIR / "data").glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        items = doc if isinstance(doc, list) else (doc.get("results") or doc.get("items") or [])
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict):
                ip = item.get("ip") or item.get("address")
                if isinstance(ip, str) and ip.count(".") == 3:
                    out.append(ip.strip())
    return out


def _text_ips(path: Path) -> list[str]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith(("#", "//", ";")):
            out.append(line)
    return out


def build_pool(ips_per_24: int = 30) -> list[str]:
    """Known Auto-Picker data first, then the shipped range list, sampled the same way."""
    ordered: list[str] = []
    seen: set[str] = set()

    def add(ips) -> None:
        for ip in ips:
            if ip and ip.count(".") == 3 and ip not in seen:
                seen.add(ip)
                ordered.append(ip)

    add(_json_ips())
    add(_text_ips(POOL_DIR / "data" / "cloudflare_ipv4.txt"))
    add(_text_ips(POOL_DIR / "downloads" / "drunkleen_ipv4.txt"))
    ranges = (POOL_DIR / "downloads" / "ips-v4.txt")
    if ranges.exists():
        sampled, _ = build_ip_pool(ranges.read_text(encoding="utf-8"), ips_per_24=ips_per_24,
                                   rng=random.Random(20261207))
        add(sampled)
    return ordered


# ------------------------------------------------------------------ state
def paths() -> dict[str, Path]:
    return {
        "state": WORK / "scan_state.json",
        "candidates": WORK / "candidates.jsonl",
        "passed": WORK / "passed.json",
        "failed": WORK / "failed.json",
        "report": WORK / "report.md",
        "evidence": WORK / "evidence.txt",
        "pool": WORK / "pool.txt",
    }


def load_state(pool: list[str]) -> dict:
    p = paths()
    if p["state"].exists():
        state = json.loads(p["state"].read_text(encoding="utf-8"))
    else:
        state = {"version": 1, "created_at": now(), "profiles_sha256": sha256_file(PROFILES),
                 "pool_size": len(pool), "transports": {}}
    for name in PORTS:
        state["transports"].setdefault(name, {"next_index": 0, "checked": 0, "tls_ok": 0,
                                              "e2e": 0, "pass": 0})
    return state


def save_state(state: dict) -> None:
    state["updated_at"] = now()
    tmp = paths()["state"].with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, paths()["state"])


def done_pairs() -> set[tuple[str, str]]:
    done: set[tuple[str, str]] = set()
    path = paths()["candidates"]
    if not path.exists():
        return done
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except Exception:
            continue
        done.add((row.get("transport"), row.get("ip")))
    return done


def append_rows(rows: list[dict]) -> None:
    with paths()["candidates"].open("a", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def rewrite_summaries() -> dict[str, list[dict]]:
    passed: dict[str, list[dict]] = {name: [] for name in PORTS}
    failed: dict[str, list[dict]] = {name: [] for name in PORTS}
    for line in paths()["candidates"].read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except Exception:
            continue
        bucket = passed if row.get("pass") else failed
        bucket.setdefault(row.get("transport"), []).append({
            "ip": row.get("ip"), "reason": row.get("reason"), "ts": row.get("ts"),
            "exit_ip": (row.get("e2e") or {}).get("exit_ip"),
            "ms": (row.get("e2e") or {}).get("ms"),
        })
    paths()["passed"].write_text(json.dumps(passed, indent=2, ensure_ascii=False), encoding="utf-8")
    paths()["failed"].write_text(json.dumps(failed, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"passed": passed, "failed": failed}


# ------------------------------------------------------------------ probes
def tls_prefilter(batch: list[str], port: int) -> dict[str, dict]:
    """Cheap TLS/SNI gate on the phone; never counted as a result."""
    script = (
        f"for ip in {' '.join(batch)}; do "
        f"(r=$(curl -sk -m 3 -o /dev/null -w '%{{http_code}} %{{time_total}}' "
        f"--resolve {SNI}:{port}:$ip https://{SNI}:{port}/ 2>/dev/null); echo \"TLSPROBE $ip $r\") & "
        f"done; wait"
    )
    out = t.shell_text(script, timeout=60)
    result: dict[str, dict] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "TLSPROBE":
            code = parts[2]
            try:
                ms = int(float(parts[3]) * 1000) if len(parts) > 3 else None
            except ValueError:
                ms = None
            result[parts[1]] = {"ok": code not in ("000", ""), "code": code, "ms": ms}
    return result


def batch_config(transport: str, batch: list[str], doc_template: dict) -> dict:
    doc = copy.deepcopy(doc_template)
    inbounds, outbounds, rules = [], [], []
    for index, ip in enumerate(batch):
        outbound = copy.deepcopy(doc_template["outbounds"][0])
        outbound["tag"] = f"out-{index}"
        outbound["settings"]["vnext"][0]["address"] = ip
        inbounds.append({"listen": "127.0.0.1", "port": SOCKS_BASE + index, "protocol": "socks",
                         "settings": {"auth": "noauth", "udp": False}, "tag": f"in-{index}"})
        outbounds.append(outbound)
        rules.append({"type": "field", "inboundTag": [f"in-{index}"], "outboundTag": f"out-{index}"})
    doc["inbounds"] = inbounds
    doc["outbounds"] = outbounds
    doc["routing"] = {"rules": rules}
    doc["log"] = {"loglevel": "warning"}
    return doc


def e2e_batch(transport: str, batch: list[str], doc_template: dict) -> dict[str, dict]:
    doc = batch_config(transport, batch, doc_template)
    fd, name = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    cfg_path = Path(name)
    cfg_path.write_text(json.dumps(doc), encoding="utf-8")
    try:
        start_engine(cfg_path, Report(), f"search-{transport}")
        ready = False
        for _ in range(20):
            probe = t.shell_text(
                f"nc -z 127.0.0.1 {SOCKS_BASE} && echo READY || echo WAIT", timeout=20)
            if "READY" in probe:
                ready = True
                break
            time.sleep(1.0)
        if not ready:
            return {ip: {"ok": False, "error": "engine_not_ready", "exit_ip": None, "ms": None}
                    for ip in batch}
        script = (
            f"for i in $(seq 0 {len(batch) - 1}); do "
            f"port=$(({SOCKS_BASE}+i)); "
            f"(b=$(curl -s -m 9 --socks5-hostname 127.0.0.1:$port {TEST_URL} 2>/dev/null | tr '\\n' '|'); "
            f"echo \"E2E $i $b\") & "
            f"done; wait"
        )
        out = t.shell_text(script, timeout=120)
        result: dict[str, dict] = {}
        for line in out.splitlines():
            if not line.startswith("E2E "):
                continue
            parts = line.split(" ", 2)
            if len(parts) < 2:
                continue
            try:
                index = int(parts[1])
            except ValueError:
                continue
            if index >= len(batch):
                continue
            body = parts[2] if len(parts) == 3 else ""
            exit_ip = None
            for chunk in body.replace("|", " ").split():
                if chunk.startswith("ip="):
                    exit_ip = chunk[3:]
            ip = batch[index]
            result[ip] = {"ok": exit_ip == EXPECTED_EXIT, "exit_ip": exit_ip,
                          "error": None if exit_ip == EXPECTED_EXIT else ("no_answer" if not exit_ip else "wrong_exit"),
                          "ms": None}
        for ip in batch:
            result.setdefault(ip, {"ok": False, "error": "no_answer", "exit_ip": None, "ms": None})
        return result
    finally:
        cfg_path.unlink(missing_ok=True)


# ------------------------------------------------------------------ main loop
def load_profiles() -> dict[str, dict]:
    data = json.loads(PROFILES.read_text(encoding="utf-8"))
    return {item["key"]: item for item in data["profiles"]}


def template_for(key: str) -> dict:
    item = parse_uri(load_profiles()[key]["uri"])
    doc = EngineConfigBuilder(EngineSettings(log_level="warning", listen_port=SOCKS_BASE)).build(
        item.profile, item.identity, xray_version="26.11.9", platform="android").document
    return doc


def run(transport: str, batches: int, ips_per_24: int, minutes: float = 0.0) -> int:
    WORK.mkdir(parents=True, exist_ok=True)
    pool = build_pool(ips_per_24)
    paths()["pool"].write_text("\n".join(pool) + "\n", encoding="utf-8")
    state = load_state(pool)
    done = done_pairs()
    template = template_for(transport)
    port = PORTS[transport]
    index = state["transports"][transport]["next_index"]
    print(f"pool={len(pool)} transport={transport} start_index={index} already_done={state['transports'][transport]['checked']}",
          flush=True)
    processed = 0
    started = time.monotonic()
    for _ in range(batches):
        if minutes and (time.monotonic() - started) / 60 >= minutes:
            print("time budget reached", flush=True)
            break
        packet: list[str] = []
        while index < len(pool) and len(packet) < PACKET:
            ip = pool[index]
            index += 1
            if (transport, ip) in done:
                continue
            packet.append(ip)
        if not packet:
            print("pool exhausted", flush=True)
            break
        tls: dict[str, dict] = {}
        for offset in range(0, len(packet), PREFILTER_PARALLEL):
            tls.update(tls_prefilter(packet[offset:offset + PREFILTER_PARALLEL], port))
        alive = [ip for ip in packet if tls.get(ip, {}).get("ok")]
        e2e: dict[str, dict] = {}
        for offset in range(0, len(alive), MAX_BATCH):
            e2e.update(e2e_batch(transport, alive[offset:offset + MAX_BATCH], template))
        rows = []
        for ip in packet:
            probe = tls.get(ip, {"ok": False, "code": "000", "ms": None})
            result = e2e.get(ip)
            if not probe["ok"]:
                reason = "tls_fail"
            elif result is None:
                reason = "skipped"
            elif result["ok"]:
                reason = None
            else:
                reason = result.get("error") or "e2e_fail"
            rows.append({
                "ip": ip, "transport": transport, "ts": now(),
                "tls": probe, "e2e": result,
                "pass": bool(result and result["ok"]), "reason": reason,
            })
        append_rows(rows)
        stats = state["transports"][transport]
        stats["next_index"] = index
        stats["checked"] += len(rows)
        stats["tls_ok"] += sum(1 for r in rows if r["tls"]["ok"])
        stats["e2e"] += len(alive)
        stats["pass"] += sum(1 for r in rows if r["pass"])
        save_state(state)
        processed += len(rows)
        passed_now = [r["ip"] for r in rows if r["pass"]]
        print(f"[{transport}] packet {len(rows)} tls_ok={len(alive)} pass={passed_now} "
              f"total_checked={stats['checked']} next={index} "
              f"elapsed={(time.monotonic() - started) / 60:.1f}m", flush=True)
        if passed_now:
            with paths()["evidence"].open("a", encoding="utf-8") as handle:
                handle.write(f"{now()} PASS {transport} {passed_now}\n")
            print("STRICT E2E PASS:", passed_now, flush=True)
    rewrite_summaries()
    return processed


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--transport", choices=sorted(PORTS) + ["both"], default="both")
    parser.add_argument("--batches", type=int, default=10)
    parser.add_argument("--ips-per-24", type=int, default=30)
    parser.add_argument("--minutes", type=float, default=0.0)
    args = parser.parse_args()
    names = list(PORTS) if args.transport == "both" else [args.transport]
    total = 0
    for name in names:
        total += run(name, args.batches, args.ips_per_24, args.minutes)
    print("processed", total, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
