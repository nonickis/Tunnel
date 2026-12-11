#!/bin/sh
# Install or reconfigure CF Auto-Picker Server.
#
# Safe to run twice: an existing configuration and database are kept unless
# --force-config is given.  Never deletes data.  Never opens a public port.
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=installer/lib.sh
. "$SELF_DIR/installer/lib.sh"

FORCE_CONFIG=false
for arg in "$@"; do
    case "$arg" in
        --force-config) FORCE_CONFIG=true ;;
        --help|-h)
            cat <<'EOF'
usage: install.sh [--force-config]

Environment overrides:
  CFP_APP_DIR      application directory      (default /opt/cf-auto-picker)
  CFP_DATA_DIR     data directory             (default /var/lib/cf-auto-picker)
  CFP_CONFIG_DIR   configuration directory    (default /etc/cf-auto-picker)
  CFP_UNIT_DIR     systemd unit directory     (default /etc/systemd/system)
  CFP_BIND_HOST    listen address             (default 127.0.0.1)
  CFP_BIND_PORT    listen port                (default 8000)
  CFP_SNI          TLS server name of the inbound (required for real links)
  CFP_PUBLIC_BASE_URL  public URL used in subscription links
EOF
            exit 0 ;;
        *) die "unknown argument: $arg" ;;
    esac
done

require_root
detect_os
require_python
require_port_free
ensure_user
ensure_dirs
copy_app
ensure_venv

if [ -f "$ENV_FILE" ] && [ "$FORCE_CONFIG" != "true" ]; then
    warn "existing configuration found; keeping it (use --force-config to regenerate secrets)"
    write_env false
else
    if [ -f "$ENV_FILE" ] && [ "$FORCE_CONFIG" = "true" ]; then
        backup="$ENV_FILE.$(date -u +%Y%m%dT%H%M%SZ).bak"
        warn "regenerating configuration; previous file kept at $backup"
        cp -p "$ENV_FILE" "$backup"
    fi
    write_env true
fi

load_env
migrate_db
write_unit
start_service

if [ "$SKIP_SYSTEMD" = "1" ]; then
    health="skipped (CFP_SKIP_SYSTEMD=1)"
elif health_check; then
    health="ok"
else
    health="FAILED"
fi

cat <<EOF

CF Auto-Picker Server $(package_version) installed.

  application : $APP_DIR
  data        : $DATA_DIR
  configuration: $ENV_FILE  (mode 600)
  listening   : $BIND_HOST:$PORT (loopback only by default)
  service     : $SERVICE_NAME
  health      : $health

Next steps
  1. Set CFP_SNI (and CFP_PUBLIC_BASE_URL) to your own hostname:
       $ENV_FILE
     then: $SYSTEMCTL restart $SERVICE_NAME
  2. Publish the API through a reverse proxy or Cloudflare Tunnel;
     do not open the port to the internet.
  3. Create a one-time invite for the Android/Termux scanner:
       cd $APP_DIR && PYTHONPATH=$APP_DIR $APP_DIR/venv/bin/python -m app.cli create-invite
  4. Diagnostics:
       cd $APP_DIR && PYTHONPATH=$APP_DIR $APP_DIR/venv/bin/python -m app.cli doctor

EOF

if [ "$health" = "FAILED" ]; then
    warn "service installed but health check failed; inspect: journalctl -u $SERVICE_NAME -n 50"
    exit 1
fi
