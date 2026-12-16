#!/system/bin/sh
# Repeat-probes one candidate address from the phone itself.
#   UUID=<client-id> SNI=<server-domain> phone_stability.sh <ip> <443|2053> <xhttp|ws> <mode> <count>
# modes: probe  - fresh core per request (what the picker does per candidate)
#        stream - fresh core, 3 MB download (catches mid-stream drops)
#        persist- one core, <count> sequential 3 MB downloads (catches a tunnel
#                 that degrades after some traffic)

IP="$1"; PORT="$2"; KIND="$3"; MODE="${4:-probe}"; COUNT="${5:-10}"; XMODE="${6:-auto}"

BIN=$(ls -d /data/app/*/com.dontpanicma.cfpicker*/lib/arm64/libxray.so 2>/dev/null | head -1)
[ -n "$BIN" ] || { echo "core not found"; exit 1; }

UUID="${UUID:?set UUID to your VLESS client id}"
SNI="${SNI:?set SNI to your server domain}"
BASE=/data/local/tmp/stab

write_cfg () {
  if [ "$KIND" = "ws" ]; then
    STREAM='{"network":"ws","security":"tls","tlsSettings":{"serverName":"'"$SNI"'","alpn":["http/1.1"],"allowInsecure":false},"wsSettings":{"path":"/stream/media","host":"'"$SNI"'"}}'
  else
    STREAM='{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"'"$SNI"'","alpn":["h2","http/1.1"],"allowInsecure":false},"xhttpSettings":{"path":"/stream-data/media","host":"'"$SNI"'","mode":"'"$XMODE"'"}}'
  fi
  cat > "$1" <<EOF
{"log":{"loglevel":"warning","error":"$BASE.log"},
 "inbounds":[{"tag":"socks-in","listen":"127.0.0.1","port":$2,"protocol":"socks","settings":{"auth":"noauth","udp":true}}],
 "outbounds":[{"tag":"proxy","protocol":"vless",
   "settings":{"vnext":[{"address":"$IP","port":$PORT,"users":[{"id":"$UUID","encryption":"none"}]}]},
   "streamSettings":$STREAM},
  {"tag":"direct","protocol":"freedom"}]}
EOF
}

start_core () {
  P="$1"
  CFG="$BASE-$P.json"
  write_cfg "$CFG" "$P"
  "$BIN" run -c "$CFG" > /dev/null 2>&1 &
  pid=$!
  for w in 1 2 3 4 5 6 7 8 9 10 11 12; do
    nc -z 127.0.0.1 "$P" 2>/dev/null && return 0
    sleep 0.15
  done
  return 1
}

URL_TRACE="https://www.cloudflare.com/cdn-cgi/trace"
URL_BYTES="https://speed.cloudflare.com/__down?bytes=3000000"

ok=0; fail=0

if [ "$MODE" = "bulk" ]; then
  # One tunnel, one big download: shows whether the flow survives volume or gets
  # cut mid-stream (that is what a user notices as "the tunnel dropped").
  if ! start_core 10997; then echo "core did not start"; exit 1; fi
  line=$(curl -s -m 120 --socks5-hostname 127.0.0.1:10997 -o /dev/null \
    -w "%{http_code} %{time_total} %{size_download}" \
    "https://speed.cloudflare.com/__down?bytes=50000000" 2>/dev/null)
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  echo "BULK $IP:$PORT/$KIND mode=$XMODE code=$(echo "$line" | cut -d' ' -f1) time=$(echo "$line" | cut -d' ' -f2)s bytes=$(echo "$line" | cut -d' ' -f3)"
  exit 0
fi

if [ "$MODE" = "idle" ]; then
  # One tunnel, then a request after every 60 s of silence: this is how a
  # dropped-in-use tunnel behaves (idle reaping by the edge or the server).
  if ! start_core 10998; then echo "core did not start"; exit 1; fi
  i=1
  while [ "$i" -le "$COUNT" ]; do
    sleep 60
    line=$(curl -s -m 10 --socks5-hostname 127.0.0.1:10998 -o /dev/null \
      -w "%{http_code} %{time_total}" "$URL_TRACE" 2>/dev/null)
    code=$(echo "$line" | cut -d' ' -f1)
    secs=$(echo "$line" | cut -d' ' -f2)
    if [ "$code" = "200" ]; then
      ok=$((ok + 1)); echo "  #$i after 60s ok ${secs}s"
    else
      fail=$((fail + 1)); echo "  #$i after 60s FAIL code=${code:-none} ${secs:-0}s"
    fi
    i=$((i + 1))
  done
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  echo "RESULT $IP:$PORT/$KIND $MODE ok=$ok fail=$fail of $COUNT"
  exit 0
fi

if [ "$MODE" = "persist" ]; then
  if ! start_core 10999; then echo "core did not start"; exit 1; fi
  i=1
  while [ "$i" -le "$COUNT" ]; do
    line=$(curl -s -m 15 --socks5-hostname 127.0.0.1:10999 -o /dev/null \
      -w "%{http_code} %{time_total} %{size_download}" "$URL_BYTES" 2>/dev/null)
    code=$(echo "$line" | cut -d' ' -f1)
    secs=$(echo "$line" | cut -d' ' -f2)
    bytes=$(echo "$line" | cut -d' ' -f3)
    if [ "$code" = "200" ]; then
      ok=$((ok + 1)); echo "  #$i ok   ${secs}s ${bytes}b"
    else
      fail=$((fail + 1)); echo "  #$i FAIL code=${code:-none} ${secs:-0}s"
    fi
    i=$((i + 1))
  done
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  echo "RESULT $IP:$PORT/$KIND mode=$XMODE $MODE ok=$ok fail=$fail of $COUNT"
  exit 0
fi

i=1
while [ "$i" -le "$COUNT" ]; do
  P=$((10990 + i % 8))
  line=""
  if start_core "$P"; then
    if [ "$MODE" = "stream" ]; then URL="$URL_BYTES"; else URL="$URL_TRACE"; fi
    line=$(curl -s -m 10 --socks5-hostname "127.0.0.1:$P" -o /dev/null \
      -w "%{http_code} %{time_total} %{size_download}" "$URL" 2>/dev/null)
  fi
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  code=$(echo "$line" | cut -d' ' -f1)
  secs=$(echo "$line" | cut -d' ' -f2)
  bytes=$(echo "$line" | cut -d' ' -f3)
  if [ "$code" = "200" ] && [ -n "$secs" ]; then
    ok=$((ok + 1)); echo "  #$i ok   ${secs}s ${bytes}b"
  else
    fail=$((fail + 1)); echo "  #$i FAIL code=${code:-none} ${secs:-0}s"
  fi
  sleep 2
  i=$((i + 1))
done

echo "RESULT $IP:$PORT/$KIND $MODE ok=$ok fail=$fail of $COUNT"
