#!/usr/bin/env python3
"""End-to-end run of the whole client cycle over real HTTP.

    python cf-auto-picker-server/tools/e2e_local.py

Starts the package on ``127.0.0.1`` with a temporary data directory and a
generated pepper/admin token, then drives the exact requests the Termux client
makes: invite -> register -> scan -> history -> pool -> subscription, plus a
second device for isolation.

What this is: a real HTTP client against a real uvicorn process, on the loopback
interface, with a throwaway database.  What this is not: a test of a real phone,
of Cloudflare, or of production.  Nothing outside the temporary directory is
touched and no production value is used.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]

PASS = 0
FAIL = 0
FAILURES: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> bool:
    global PASS, FAIL
    if condition:
        PASS += 1
        print(f"PASS  {name}")
    else:
        FAIL += 1
        FAILURES.append(f"{name}: {detail}")
        print(f"FAIL  {name}  {detail}")
    return condition


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def request(
    base: str,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    raw: bool = False,
) -> tuple[int, object]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            payload = response.read()
            return response.status, (payload if raw else json.loads(payload or b"null"))
    except urllib.error.HTTPError as exc:
        payload = exc.read()
        try:
            return exc.code, json.loads(payload)
        except ValueError:
            return exc.code, payload


def nodes(transport: str, count: int, base: int, latency: float = 100.0) -> list[dict]:
    return [
        {
            "transport": transport,
            "ip": f"104.16.{base}.{index}",
            "port": 443 if transport == "xhttp" else 2053,
            "latency_ms": latency + index,
            "e2e_ok": True,
        }
        for index in range(1, count + 1)
    ]


def envelope(items: list[dict]) -> dict:
    return {
        "api_version": 1,
        "device_name": "e2e",
        "scanned_at": "2026-12-04T00:00:00+00:00",
        "nodes": items,
    }


def wait_health(base: str, timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            status, body = request(base, "GET", "/health")
            if status == 200 and body.get("status") == "ok":
                return True
        except (urllib.error.URLError, ConnectionError, OSError):
            pass
        time.sleep(0.2)
    return False


def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="cfp-e2e-"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    pepper = secrets.token_hex(32)
    admin = "admin-" + secrets.token_hex(16)
    env = {
        **os.environ,
        "PYTHONPATH": str(PACKAGE),
        "CFP_ENV": "test",
        "CFP_DATA_DIR": str(workdir),
        "CFP_DB_PATH": str(workdir / "data.sqlite3"),
        "CFP_BACKUP_DIR": str(workdir / "backups"),
        "CFP_TOKEN_PEPPER": pepper,
        "CFP_ADMIN_TOKEN": admin,
        "CFP_SNI": "e2e.example.test",
        "CFP_PUBLIC_BASE_URL": base,
        "CFP_BIND_HOST": "127.0.0.1",
        "CFP_BIND_PORT": str(port),
        "CFP_POOL_SIZE": "5",
    }
    log_path = workdir / "server.log"
    log = log_path.open("wb")
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "app.main:create_app",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=str(PACKAGE),
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    try:
        if not wait_health(base, 30):
            print("server did not become healthy; log follows:", file=sys.stderr)
            log.flush()
            print(log_path.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)
            return 2
        check("health endpoint answers 200", True)

        status, version = request(base, "GET", "/api/version")
        check("GET /api/version", status == 200 and version["server"] == "cf-auto-picker-server", str(version))

        status, _ = request(base, "POST", "/api/scan", {"results": []})
        check("scan without a token is 401", status == 401, str(status))

        admin_headers = {"X-Admin-Token": admin}
        status, _ = request(base, "GET", "/api/admin/devices")
        check("admin API refuses a missing token", status == 401, str(status))

        status, invite = request(base, "POST", "/api/admin/invite", {"ttl_hours": 2}, admin_headers)
        check("admin creates an invite", status == 200 and invite["invite_code"].startswith("cfi_"), str(invite))

        status, device_a = request(
            base,
            "POST",
            "/api/register",
            {"invite_code": invite["invite_code"], "device_name": "e2e-one", "api_version": 1},
        )
        check(
            "device A registers with personal credentials",
            status == 200
            and device_a["api_token"].startswith("cfc_")
            and device_a["subscription_token"].startswith("cfs_")
            and len(device_a["vless_uuid"]) == 36,
            str(status),
        )
        a_headers = {"Authorization": f"Bearer {device_a['api_token']}"}

        status, _ = request(base, "GET", f"/sub/{device_a['subscription_token']}")
        check("subscription is 503 before any verified node", status == 503, str(status))

        status, body = request(base, "POST", "/api/scan", {"results": nodes("xhttp", 5, 10)}, a_headers)
        check(
            "legacy results scan fills the xhttp pool",
            status == 200
            and body["updated"] == {"xhttp": 5, "ws": 0}
            and body["preserved_previous"] == {},
            str(body),
        )

        status, body = request(base, "POST", "/api/scan", envelope(nodes("ws", 5, 60)), a_headers)
        check(
            "nodes envelope fills the ws pool",
            status == 200 and body["updated"] == {"xhttp": 5, "ws": 5},
            str(body),
        )

        status, _ = request(
            base,
            "POST",
            "/api/scan",
            {"results": nodes("xhttp", 2, 40)},
            {**a_headers, "Idempotency-Key": "e2e-key-1"},
        )
        status2, replay = request(
            base,
            "POST",
            "/api/scan",
            {"results": nodes("xhttp", 2, 40)},
            {**a_headers, "Idempotency-Key": "e2e-key-1"},
        )
        check("retry with the same Idempotency-Key is replayed", status2 == 200 and replay.get("replayed") is True, str(replay))
        check(
            "a replay answers with the stored pool sizes",
            replay["updated"] == {"xhttp": 5, "ws": 5},
            str(replay),
        )

        status, payload = request(base, "GET", f"/sub/{device_a['subscription_token']}", raw=True)
        lines = base64.b64decode(payload).decode("utf-8").splitlines()
        check("subscription returns ten lines", status == 200 and len(lines) == 10, str(len(lines)))
        check(
            "xhttp URIs use port 443 and slot names",
            lines[0].startswith(f"vless://{device_a['vless_uuid']}@104.16.10.1:443?")
            and lines[0].endswith("#CF-XHTTP-01"),
            lines[0],
        )
        check(
            "ws URIs use port 2053 and slot names",
            lines[5].startswith(f"vless://{device_a['vless_uuid']}@104.16.60.1:2053?")
            and lines[5].endswith("#CF-WS-01"),
            lines[5],
        )

        status, pool_a = request(base, "GET", "/api/pool", headers=a_headers)
        check("GET /api/pool reports both transports", status == 200 and pool_a["counts"] == {"xhttp": 5, "ws": 5}, str(pool_a["counts"]))

        status, history = request(
            base, "GET", f"/api/admin/devices/{device_a['device_id']}/history?limit=100", headers=admin_headers
        )
        check("admin reads device A history", status == 200 and history["total"] == 12, str(history.get("total")))
        check(
            "history is newest first",
            [row["id"] for row in history["entries"]] == sorted((row["id"] for row in history["entries"]), reverse=True),
            "ordering",
        )

        status, admin_pool = request(
            base, "GET", f"/api/admin/devices/{device_a['device_id']}/pool", headers=admin_headers
        )
        check("admin pool equals the device pool", status == 200 and admin_pool["pool"] == pool_a["pool"], str(status))

        status, invite_b = request(base, "POST", "/api/admin/invite", {"ttl_hours": 1}, admin_headers)
        status, device_b = request(base, "POST", "/api/register", {"invite_code": invite_b["invite_code"], "device_name": "e2e-two"})
        b_headers = {"Authorization": f"Bearer {device_b['api_token']}"}
        check("device B registers separately", status == 200 and device_b["vless_uuid"] != device_a["vless_uuid"], str(status))

        status, _ = request(base, "GET", f"/sub/{device_b['subscription_token']}")
        check("device B subscription is empty (503)", status == 503, str(status))

        request(base, "POST", "/api/scan", {"results": nodes("xhttp", 5, 200)}, b_headers)
        status, pool_a_after = request(base, "GET", "/api/pool", headers=a_headers)
        check("device B scanning does not change device A pool", pool_a_after["pool"] == pool_a["pool"], "pool changed")

        status, _ = request(base, "GET", f"/sub/{device_b['subscription_token']}")
        check("device B still needs the ws transport", status == 503, str(status))

        status, _ = request(base, "POST", "/api/scan", {"results": nodes("xhttp", 5, 250)}, {"Authorization": "Bearer cfc_not-a-token"})
        check("foreign token is refused", status == 401, str(status))

        status, _ = request(base, "GET", "/api/admin/devices?limit=1", headers={"Authorization": "Bearer " + device_a["api_token"]})
        check("device token cannot read the admin API", status == 401, str(status))
    finally:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
        log.close()
        shutil.rmtree(workdir, ignore_errors=True)
        print(f"server log: removed with {workdir}")

    print()
    print(f"RESULT  pass={PASS}  fail={FAIL}")
    for failure in FAILURES:
        print(f"  - {failure}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
