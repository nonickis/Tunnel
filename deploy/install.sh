#!/usr/bin/env bash
# Idempotent installer for the Cloudflare Auto-Picker API.
# Run as root on the target VPS AFTER the owner approves deployment.
# It does not touch X-UI, Xray, Cloudflare Tunnel or the legacy app.
set -euo pipefail

APP_DIR=/opt/cf-picker
DATA_DIR=/var/lib/cf-picker
CONF_DIR=/etc/cf-picker
SERVICE_USER=cfagent
REPO="$(cd "$(dirname "$0")/.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "Запускать от root (deploy-скрипт, не sudo-обёртка): bash deploy/install.sh" >&2
  exit 1
fi

id "$SERVICE_USER" >/dev/null 2>&1 || useradd --system --create-home "$SERVICE_USER"

install -d -m 0755 "$APP_DIR"
install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
install -d -m 0750 -o root -g "$SERVICE_USER" "$CONF_DIR"

# Code (no secrets, no runtime data)
rsync -a --delete \
  --exclude '.venv' --exclude '__pycache__' --exclude 'runtime' \
  --exclude 'artifacts' --exclude '*.db' --exclude '.git' \
  "$REPO/engine" "$REPO/server" "$REPO/pyproject.toml" "$REPO/README.md" "$APP_DIR/"

if [ ! -x "$APP_DIR/.venv/bin/python" ]; then
  python3 -m venv "$APP_DIR/.venv"
fi
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install "$APP_DIR"

if [ ! -f "$CONF_DIR/env" ]; then
  gen() { "$APP_DIR/.venv/bin/python" -c 'import secrets;print(secrets.token_urlsafe(32))'; }
  install -m 0600 /dev/null "$CONF_DIR/env"
  cat > "$CONF_DIR/env" <<EOF
CFP_ENV=production
CFP_DB_PATH=$DATA_DIR/picker.db
CFP_PUBLIC_BASE_URL=https://picker.example.com
CFP_ADMIN_TOKEN=$(gen)
CFP_TOKEN_PEPPER=$(gen)
CFP_SESSION_SECRET=$(gen)
CFP_NODE_TTL_HOURS=72
CFP_MAX_NODES_PER_USER=200
CFP_SNI=vpn.example.com
CFP_XHTTP_PATH=/stream-data/media
CFP_WS_PATH=/stream/media
CFP_WS_HOST=vpn.example.com
CFP_XUI_ENABLED=false
CFP_XUI_BASE_URL=https://127.0.0.1:30626/REPLACE_WITH_WEB_BASE_PATH
CFP_XUI_TOKEN_FILE=$CONF_DIR/xui_api_token
EOF
  chown root:"$SERVICE_USER" "$CONF_DIR/env"
  echo "Создан $CONF_DIR/env. Админ-токен хранится в нём (не печатается)."
fi

install -m 0644 "$REPO/deploy/cf-picker.service" /etc/systemd/system/cf-picker.service
systemctl daemon-reload

echo
echo "Дальше (вручную, после проверки):"
echo "  1) заполнить $CONF_DIR/env;"
echo "  2) systemctl enable --now cf-picker;"
echo "  3) curl -s http://127.0.0.1:8000/health;"
echo "  4) проверить https://picker.example.com/health через туннель."
echo "Служба НЕ запущена этим скриптом намеренно."
