import os
import re
import json
import base64
import sqlite3
import secrets
import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlencode

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse

BASE_DIR = "/opt/cf-auto-picker"
DB_PATH = os.path.join(BASE_DIR, "data.sqlite3")


CF_RANGES_PATH = os.path.join(BASE_DIR, "cloudflare_ipv4.txt")

with open(CF_RANGES_PATH, encoding="utf-8") as f:
    CF_NETWORKS = [
        ipaddress.ip_network(line.strip())
        for line in f
        if line.strip()
    ]

if len(CF_NETWORKS) < 5 or any(n.version != 4 for n in CF_NETWORKS):
    raise RuntimeError("Cloudflare IPv4 ranges are missing or invalid")


def load_env():
    path = os.path.join(BASE_DIR, ".env")
    if not os.path.isfile(path):
        raise RuntimeError(".env file not found")

    values = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


ENV = load_env()
API_TOKEN = ENV.get("API_TOKEN", "")
SUB_TOKEN = ENV.get("SUB_TOKEN", "")
VLESS_UUID = ENV.get("VLESS_UUID", "")

if not all((API_TOKEN, SUB_TOKEN, VLESS_UUID)):
    raise RuntimeError("API_TOKEN, SUB_TOKEN or VLESS_UUID is missing")

if not re.fullmatch(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    VLESS_UUID
):
    raise RuntimeError("VLESS_UUID has invalid format")

app = FastAPI(
    title="Cloudflare Auto-Picker",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


def db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS active_nodes (
                transport TEXT NOT NULL,
                slot INTEGER NOT NULL,
                ip TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (transport, slot),
                UNIQUE (transport, ip)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                transport TEXT NOT NULL,
                ip TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                e2e_ok INTEGER NOT NULL
            )
        """)


init_db()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/scan")
async def receive_scan(
    request: Request,
    authorization: str | None = Header(default=None),
):
    expected = f"Bearer {API_TOKEN}"
    if not authorization or not secrets.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")

    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")

    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list) or len(results) > 2000:
        raise HTTPException(status_code=400, detail="Expected results array (max 2000)")

    grouped = {"xhttp": {}, "ws": {}}
    history = []
    timestamp = now()

    for item in results:
        if not isinstance(item, dict):
            continue

        transport = item.get("transport")
        if transport not in grouped:
            continue

        try:
            ip = ipaddress.ip_address(str(item.get("ip", "")))
            latency = float(item.get("latency_ms"))
        except (ValueError, TypeError):
            continue

        if ip.version != 4 or not ip.is_global:
            continue
        if not (0 < latency <= 120000):
            continue

        e2e_ok = item.get("e2e_ok") is True
        ip_text = str(ip)

        history.append((
            timestamp, transport, ip_text, latency, int(e2e_ok)
        ))

        if e2e_ok:
            old = grouped[transport].get(ip_text)
            if old is None or latency < old:
                grouped[transport][ip_text] = latency

    updated = {}
    preserved = {}

    with db() as conn:
        if history:
            conn.executemany("""
                INSERT INTO scan_history
                (scanned_at, transport, ip, latency_ms, e2e_ok)
                VALUES (?, ?, ?, ?, ?)
            """, history)

        for transport, candidates in grouped.items():
            ranked = sorted(
                candidates.items(),
                key=lambda item: item[1]
            )

            active_count = conn.execute(
                "SELECT COUNT(*) FROM active_nodes WHERE transport = ?",
                (transport,)
            ).fetchone()[0]

            if len(ranked) >= 5 or (ranked and active_count == 0):
                selected = ranked[:5]

                conn.execute(
                    "DELETE FROM active_nodes WHERE transport = ?",
                    (transport,)
                )

                conn.executemany("""
                    INSERT INTO active_nodes
                    (transport, slot, ip, latency_ms, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                """, [
                    (transport, slot, ip, latency, timestamp)
                    for slot, (ip, latency) in enumerate(selected, 1)
                ])
                updated[transport] = len(selected)
            else:
                preserved[transport] = active_count

    return {
        "status": "ok",
        "updated": updated,
        "preserved_previous": preserved,
        "received": len(results),
    }


def make_uri(transport, slot, ip):
    if transport == "xhttp":
        port = 443
        params = {
            "encryption": "none",
            "security": "tls",
            "sni": "vpn.example.com",
            "alpn": "h2,http/1.1",
            "type": "xhttp",
            "path": "/stream-data/media",
            "mode": "auto",
            "extra": json.dumps(
                {"mode": "auto", "xPaddingBytes": "100-1000"},
                separators=(",", ":"),
            ),
        }
        name = f"CF-XHTTP-{slot:02d}"

    else:
        port = 2053
        params = {
            "encryption": "none",
            "security": "tls",
            "sni": "vpn.example.com",
            "alpn": "http/1.1",
            "type": "ws",
            "host": "vpn.example.com",
            "path": "/stream/media",
        }
        name = f"CF-WS-{slot:02d}"

    query = urlencode(params)
    return f"vless://{VLESS_UUID}@{ip}:{port}?{query}#{name}"


@app.get("/sub/{token}")
def subscription(token: str):
    if not secrets.compare_digest(token, SUB_TOKEN):
        raise HTTPException(status_code=404, detail="Not found")

    with db() as conn:
        xhttp = conn.execute("""
            SELECT slot, ip FROM active_nodes
            WHERE transport = 'xhttp'
            ORDER BY slot
        """).fetchall()

        ws = conn.execute("""
            SELECT slot, ip FROM active_nodes
            WHERE transport = 'ws'
            ORDER BY slot
        """).fetchall()

    if not xhttp or not ws:
        raise HTTPException(
            status_code=503,
            detail="Subscription is not ready: both transports need at least 1 verified node"
        )

    lines = []
    for row in xhttp:
        lines.append(make_uri("xhttp", row["slot"], row["ip"]))
    for row in ws:
        lines.append(make_uri("ws", row["slot"], row["ip"]))

    content = base64.b64encode(
        "\n".join(lines).encode("utf-8")
    ).decode("ascii")

    return PlainTextResponse(
        content,
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        },
    )
