#!/usr/bin/env bash
# Read-only X-UI API discovery. Never prints the token or client UUIDs.
set -u
TOKEN_FILE="$HOME/.config/cf-auto-picker/xui_api_token"
BASE="${XUI_BASE:-http://127.0.0.1:30626}"
OUT="$HOME/workspace/xui_discovery"
mkdir -p "$OUT"

if [ ! -s "$TOKEN_FILE" ]; then
  echo "TOKEN_MISSING"
  exit 0
fi
echo "TOKEN_PRESENT"
TOKEN="$(cat "$TOKEN_FILE")"

code() { curl -s -o "$OUT/$1.body" -w '%{http_code}' -H "Authorization: Bearer $TOKEN" -H 'Accept: application/json' "$BASE$2"; }

for pair in \
  "inbounds_list:/panel/api/inbounds/list" \
  "onlines:/panel/api/inbounds/onlines" \
  "server_status:/panel/api/server/status" \
  "server_clientips:/panel/api/server/clientIps" \
  "clients_list:/panel/api/clients/list" \
  "noauth_probe:/panel/api/inbounds/list"
do
  name="${pair%%:*}"; path="${pair#*:}"
  if [ "$name" = "noauth_probe" ]; then
    status=$(curl -s -o "$OUT/$name.body" -w '%{http_code}' -H 'Accept: application/json' "$BASE$path")
  else
    status=$(code "$name" "$path")
  fi
  echo "$name $path HTTP=$status bytes=$(wc -c < "$OUT/$name.body")"
done

python3 - "$OUT" <<'PY'
import json, sys
from pathlib import Path

out = Path(sys.argv[1])
body = out / "inbounds_list.body"
try:
    payload = json.loads(body.read_text())
except Exception:
    print("INBOUNDS_NOT_JSON")
    raise SystemExit(0)
obj = payload.get("obj") if isinstance(payload, dict) else payload
if not isinstance(obj, list):
    print("INBOUNDS_UNEXPECTED_SHAPE", type(obj).__name__)
    raise SystemExit(0)

print("INBOUNDS", len(obj))
for inbound in obj:
    settings = inbound.get("settings")
    clients = []
    if isinstance(settings, str):
        try:
            clients = json.loads(settings).get("clients", [])
        except Exception:
            clients = []
    stream = inbound.get("streamSettings")
    network = ""
    security = ""
    if isinstance(stream, str):
        try:
            parsed = json.loads(stream)
            network = parsed.get("network", "")
            security = parsed.get("security", "")
        except Exception:
            pass
    fields = sorted({k for c in clients for k in c})
    print(
        "INBOUND",
        "id=", inbound.get("id"),
        "port=", inbound.get("port"),
        "protocol=", inbound.get("protocol"),
        "remark_present=", bool(inbound.get("remark")),
        "enable=", inbound.get("enable"),
        "network=", network,
        "security=", security,
        "clients=", len(clients),
        "client_fields=", ",".join(f for f in fields if f not in {"id", "email", "subId"}),
    )

for name in ("onlines", "server_clientips"):
    path = out / f"{name}.body"
    try:
        data = json.loads(path.read_text())
    except Exception:
        print(name.upper(), "not-json")
        continue
    if isinstance(data, dict):
        print(name.upper(), "keys=", ",".join(sorted(data.keys())[:10]))
    elif isinstance(data, list):
        print(name.upper(), "list_len=", len(data))
PY

rm -f "$OUT"/*.body
echo "DONE"
