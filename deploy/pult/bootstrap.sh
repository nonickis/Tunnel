#!/usr/bin/env bash
# Clean-VPS bootstrap for one self-contained CF Picker node.
#
# Every server gets its own panel: 3x-ui + the CF Picker API + (optionally)
# Caddy for HTTPS.  Nothing here talks to another server, so one node can
# fail, move or be rebuilt without touching the rest.
#
# Safe to run twice: existing 3x-ui, configuration and database are kept.
# Never prints or logs a secret; they are written to /etc/cf-picker only.
#
# usage:
#   bash bootstrap.sh --domain panel1.example.com --panel-src /root/cf-picker.tar.gz
#   bash bootstrap.sh                       # base + 3x-ui only, no panel
#
# options:
#   --domain <host>      public name for HTTPS; needs an A record to this VPS
#   --panel-src <path|url>  tarball with this repository (installs the panel)
#   --ssh-port <n>       SSH port to keep open (default 22)
#   --skip-xui           do not install or configure 3x-ui
#   --dry-run            print the plan, change nothing
set -euo pipefail

SETUP_DIR=/etc/cf-picker
PANEL_PORT=8000
INBOUND_PORTS=(443 2053)
PANEL_SRC=""
DOMAIN=""
SSH_PORT=22
SKIP_XUI=0
DRY_RUN=0

log()  { printf '\033[36m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m  ok\033[0m %s\n' "$*"; }
warn() { printf '\033[33m  !!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m error:\033[0m %s\n' "$*" >&2; exit 1; }
run()  {
  if [ "$DRY_RUN" = "1" ]; then printf '  would run: %s\n' "$*"; else "$@"; fi
}

usage() { sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while [ $# -gt 0 ]; do
  case "$1" in
    --domain)    DOMAIN="${2:-}"; shift 2 ;;
    --panel-src) PANEL_SRC="${2:-}"; shift 2 ;;
    --ssh-port)  SSH_PORT="${2:-}"; shift 2 ;;
    --skip-xui)  SKIP_XUI=1; shift ;;
    --dry-run)   DRY_RUN=1; shift ;;
    --help|-h)   usage ;;
    *) die "unknown argument: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -r /etc/os-release ] || die "/etc/os-release is missing"
. /etc/os-release
case "${ID:-}" in
  ubuntu|debian) ;;
  *) die "supported: Ubuntu, Debian; found: ${ID:-unknown}" ;;
esac

if [ "$DRY_RUN" != "1" ] && [ ! -t 0 ]; then
  # A piped script has no stdin for prompts; nothing below may ask.
  exec </dev/null
fi

export DEBIAN_FRONTEND=noninteractive

# ---------------------------------------------------------------- base system
install_packages() {
  log "packages"
  run apt-get update -qq
  run apt-get install -y -qq --no-install-recommends \
    curl ca-certificates tar gzip rsync jq sqlite3 openssl ufw
  ok "base packages"
}

ensure_swap() {
  log "swap"
  if swapon --show=NAME --noheadings | grep -q .; then ok "swap already present"; return; fi
  local mem_mb
  mem_mb=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)
  if [ "$mem_mb" -ge 2048 ]; then ok "no swap needed (${mem_mb} MB RAM)"; return; fi
  run fallocate -l 1G /swapfile || run dd if=/dev/zero of=/swapfile bs=1M count=1024
  run chmod 600 /swapfile
  run mkswap /swapfile
  run swapon /swapfile
  if [ "$DRY_RUN" != "1" ] && ! grep -q '^/swapfile ' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi
  ok "1 GB swap"
}

tune_kernel() {
  log "kernel"
  local file=/etc/sysctl.d/99-cfpicker.conf
  if [ "$DRY_RUN" = "1" ]; then ok "would write $file"; return; fi
  cat > "$file" <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 1
fs.file-max = 1048576
EOF
  sysctl --system >/dev/null 2>&1 || true
  ok "BBR + fq"
}

setup_firewall() {
  log "firewall"
  # No reset: a rerun must not drop rules that are already in place.
  run ufw default deny incoming
  run ufw default allow outgoing
  run ufw allow "${SSH_PORT}/tcp"
  local port
  for port in "${INBOUND_PORTS[@]}"; do run ufw allow "${port}/tcp"; done
  if [ -n "$DOMAIN" ]; then
    run ufw allow 80/tcp
    run ufw allow 443/tcp
  fi
  run ufw --force enable
  # The 3x-ui panel and our API stay on loopback: they are reached through
  # Caddy or not at all.
  ok "ufw on, open: ${SSH_PORT}, ${INBOUND_PORTS[*]}"
}

# ---------------------------------------------------------------------- 3x-ui
xui_installed() { [ -x /usr/local/x-ui/x-ui ]; }

install_xui() {
  log "3x-ui"
  if [ "$SKIP_XUI" = "1" ]; then ok "skipped by --skip-xui"; return; fi
  if xui_installed; then ok "already installed"; return; fi
  if [ "$DRY_RUN" = "1" ]; then
    ok "would install 3x-ui non-interactively"
    return
  fi
  local xui_port=$((20000 + RANDOM % 20000))
  local xui_path
  xui_path=$(openssl rand -hex 6)
  XUI_NONINTERACTIVE=1 XUI_SSL_MODE=none \
    XUI_PANEL_PORT="$xui_port" XUI_WEB_BASE_PATH="$xui_path" \
    bash <(curl -4 -Ls https://raw.githubusercontent.com/MHSanaei/3x-ui/master/install.sh) \
    >/tmp/cfp-xui-install.log 2>&1 || {
      warn "3x-ui installer failed; see /tmp/cfp-xui-install.log"
      return
    }
  systemctl enable --now x-ui >/dev/null 2>&1 || true
  ok "3x-ui on 127.0.0.1:$xui_port/$xui_path"
}

# Reads port, base path and API token from the installed panel.
# Never echoed. Empty values are reported, not invented.
xui_settings() {
  XUI_PORT_VALUE=""
  XUI_PATH_VALUE=""
  XUI_TOKEN_VALUE=""
  xui_installed || return 0
  local shown
  shown=$(/usr/local/x-ui/x-ui setting -show true 2>/dev/null || true)
  XUI_PORT_VALUE=$(printf '%s\n' "$shown" | awk '/^port: [0-9]+$/ {print $2; exit}')
  XUI_PATH_VALUE=$(printf '%s\n' "$shown" | awk '/^webBasePath:/ {sub(/^webBasePath: ?/, ""); print; exit}')
  XUI_PATH_VALUE=${XUI_PATH_VALUE#/}
  XUI_PATH_VALUE=${XUI_PATH_VALUE%/}
  if [ -r /etc/x-ui/x-ui.db ]; then
    XUI_TOKEN_VALUE=$(sqlite3 /etc/x-ui/x-ui.db \
      "select value from settings where key in ('apiToken','api_token') limit 1;" 2>/dev/null || true)
  fi
  XUI_PORT_VALUE=${XUI_PORT_VALUE:-2053}
  XUI_PATH_VALUE=${XUI_PATH_VALUE:-}
}

# ---------------------------------------------------------------------- panel
secret() { openssl rand -base64 36 | tr -d '\n=+/' | cut -c1-48; }

write_config() {
  log "configuration"
  run install -d -m 0750 -o root -g root "$SETUP_DIR"
  if [ -r "$SETUP_DIR/env" ]; then
    ok "$SETUP_DIR/env exists, kept"
    return
  fi
  if [ "$DRY_RUN" = "1" ]; then ok "would write $SETUP_DIR/env"; return; fi

  local public_url admin_token pepper session
  if [ -n "$DOMAIN" ]; then
    public_url="https://$DOMAIN"
  else
    public_url="http://127.0.0.1:$PANEL_PORT"
    warn "no --domain: the API stays loopback-only"
  fi
  admin_token=$(secret); pepper=$(secret); session=$(secret)

  local envfile
  envfile=$(mktemp)
  cat > "$envfile" <<EOF
CFP_ENV=production
CFP_DB_PATH=/var/lib/cf-picker/picker.db
CFP_PUBLIC_BASE_URL=$public_url
CFP_ADMIN_TOKEN=$admin_token
CFP_TOKEN_PEPPER=$pepper
CFP_SESSION_SECRET=$session
CFP_NODE_TTL_HOURS=72
CFP_MAX_NODES_PER_USER=200
CFP_SNI=${DOMAIN:-vpn.example.com}
CFP_XHTTP_PATH=/stream-data/media
CFP_WS_PATH=/stream/media
CFP_WS_HOST=${DOMAIN:-}
CFP_XUI_ENABLED=false
CFP_XUI_BASE_URL=http://127.0.0.1:${XUI_PORT_VALUE:-2053}${XUI_PATH_VALUE:+/$XUI_PATH_VALUE}
CFP_XUI_TOKEN_FILE=$SETUP_DIR/xui_api_token
EOF
  install -m 0640 -o root -g root "$envfile" "$SETUP_DIR/env"
  rm -f "$envfile"
  ok "secrets written to $SETUP_DIR/env (0600-class, not printed)"

  if [ -n "$XUI_TOKEN_VALUE" ]; then
    install -m 0600 -o root -g root /dev/null "$SETUP_DIR/xui_api_token"
    printf '%s' "$XUI_TOKEN_VALUE" > "$SETUP_DIR/xui_api_token"
    ok "3x-ui API token stored; enable with CFP_XUI_ENABLED=true after a probe"
  else
    warn "no 3x-ui API token found: manage inbounds in the 3x-ui panel, then add one"
  fi
}

install_panel() {
  log "CF Picker API"
  if [ -z "$PANEL_SRC" ]; then
    ok "no --panel-src: panel not installed"
    return
  fi
  if [ -d /opt/cf-picker/server ] && [ -x /opt/cf-picker/.venv/bin/python ]; then
    ok "panel already installed; run deploy/install.sh to upgrade"
    return
  fi
  if [ "$DRY_RUN" = "1" ]; then ok "would install panel from $PANEL_SRC"; return; fi

  local work=/tmp/cfp-panel-src
  rm -rf "$work"; mkdir -p "$work"
  case "$PANEL_SRC" in
    http://*|https://*) curl -fsSL "$PANEL_SRC" -o "$work/src.tar.gz" ;;
    *) cp "$PANEL_SRC" "$work/src.tar.gz" ;;
  esac
  tar -xzf "$work/src.tar.gz" -C "$work" || die "cannot unpack $PANEL_SRC"
  local root
  root=$(dirname "$(find "$work" -maxdepth 3 -path '*/deploy/install.sh' -print -quit)")
  root=$(dirname "$root")
  [ -x "$root/deploy/install.sh" ] || die "deploy/install.sh is not in the archive"
  ( cd "$root" && bash deploy/install.sh ) || die "panel installer failed"
  # The unit runs as cfagent: the token must be readable by that group.
  if id cfagent >/dev/null 2>&1; then
    if [ -r "$SETUP_DIR/xui_api_token" ]; then
      chgrp cfagent "$SETUP_DIR/xui_api_token"
      chmod 0640 "$SETUP_DIR/xui_api_token"
    fi
    chgrp cfagent "$SETUP_DIR" && chmod 0750 "$SETUP_DIR"
  fi
  systemctl enable --now cf-picker >/dev/null 2>&1 || warn "cf-picker did not start"
  if curl -fsS "http://127.0.0.1:$PANEL_PORT/health" >/dev/null 2>&1; then
    ok "panel healthy on 127.0.0.1:$PANEL_PORT"
  else
    warn "panel health check failed: journalctl -u cf-picker -n 50"
  fi
}

# ---------------------------------------------------------------------- caddy
install_caddy() {
  log "caddy"
  if [ -z "$DOMAIN" ]; then ok "no domain: skipped"; return; fi
  if [ "$DRY_RUN" = "1" ]; then ok "would install caddy for $DOMAIN"; return; fi
  if ! command -v caddy >/dev/null 2>&1; then
    local arch
    case "$(uname -m)" in
      x86_64|amd64) arch=amd64 ;;
      aarch64|arm64) arch=arm64 ;;
      armv7l) arch=armv7 ;;
      *) die "unsupported architecture: $(uname -m)" ;;
    esac
    curl -fsSL "https://github.com/caddyserver/caddy/releases/latest/download/caddy_2_linux_${arch}.tar.gz" \
      -o /tmp/caddy.tgz || die "cannot download caddy"
    tar -xzf /tmp/caddy.tgz -C /tmp caddy
    install -m 0755 /tmp/caddy /usr/local/bin/caddy
    id caddy >/dev/null 2>&1 || useradd --system --home /var/lib/caddy --shell /usr/sbin/nologin caddy
    install -d -m 0750 -o caddy -g caddy /var/lib/caddy
  fi
  cat > /etc/caddy/Caddyfile <<EOF
{
    email admin@$DOMAIN
}

$DOMAIN {
    encode zstd gzip
    reverse_proxy 127.0.0.1:$PANEL_PORT
    header {
        Strict-Transport-Security "max-age=31536000"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "no-referrer"
        -Server
    }
}
EOF
  cat > /etc/systemd/system/caddy.service <<'EOF'
[Unit]
Description=Caddy
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
ExecStart=/usr/local/bin/caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile
Restart=on-failure
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now caddy >/dev/null 2>&1 || warn "caddy did not start"
  ok "https://$DOMAIN -> 127.0.0.1:$PANEL_PORT"
}

summary() {
  local ip
  ip=$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)
  cat <<EOF

Done.

  server       : ${ip:-this VPS}
  panel config : $SETUP_DIR/env  (secrets inside, not printed)
  admin link   : $([ -n "$DOMAIN" ] && echo "https://$DOMAIN/admin" || echo "http://127.0.0.1:$PANEL_PORT/admin (via SSH tunnel)")
  admin token  : $SETUP_DIR/env  -> CFP_ADMIN_TOKEN
  3x-ui panel  : http://127.0.0.1:${XUI_PORT_VALUE:-?}${XUI_PATH_VALUE:+/$XUI_PATH_VALUE}  (loopback only)
  3x-ui user   : see /etc/x-ui/install-result.env (when the installer wrote it)

Next
  1. Open 3x-ui through a tunnel:  ssh -L 30626:127.0.0.1:${XUI_PORT_VALUE:-2053} root@${ip:-VPS}
  2. Create the inbound (VLESS + Reality, port 443) and a client there.
  3. Turn on the integration:  CFP_XUI_ENABLED=true in $SETUP_DIR/env
     then: systemctl restart cf-picker
  4. Add this server in the app by QR: the link uses the admin URL above.
EOF
}

log "plan: domain=${DOMAIN:-none} ssh=$SSH_PORT panel_src=${PANEL_SRC:-none} dry_run=$DRY_RUN"
install_packages
ensure_swap
tune_kernel
setup_firewall
install_xui
xui_settings
write_config
install_panel
install_caddy
summary
