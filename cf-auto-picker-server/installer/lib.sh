#!/bin/sh
# Shared helpers for the CF Auto-Picker Server lifecycle scripts.
# Sourced, never executed.  POSIX sh only (dash, bash, busybox ash).
set -eu

APP_NAME="cf-auto-picker"
SERVICE_NAME="cf-auto-picker.service"
SYSTEM_USER="${CFP_SYSTEM_USER:-cfpicker}"
APP_DIR="${CFP_APP_DIR:-/opt/cf-auto-picker}"
DATA_DIR="${CFP_DATA_DIR:-/var/lib/cf-auto-picker}"
CONFIG_DIR="${CFP_CONFIG_DIR:-/etc/cf-auto-picker}"
UNIT_DIR="${CFP_UNIT_DIR:-/etc/systemd/system}"
ENV_FILE="$CONFIG_DIR/cf-auto-picker.env"
PORT="${CFP_BIND_PORT:-8000}"
BIND_HOST="${CFP_BIND_HOST:-127.0.0.1}"
PYTHON_BIN="${CFP_PYTHON:-python3}"
SYSTEMCTL="${CFP_SYSTEMCTL:-systemctl}"
SKIP_SYSTEMD="${CFP_SKIP_SYSTEMD:-0}"
# Package root.  Inside a sourced file "$0" is the *caller's* path, so the five
# entry scripts set SELF_DIR (their own directory = the package root) before
# sourcing this file; fall back to "$0" only when they did not.
SRC_DIR="${SRC_DIR:-${SELF_DIR:-}}"
if [ -z "$SRC_DIR" ]; then
    SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
fi

log()  { printf '%s\n' "==> $*"; }
warn() { printf '%s\n' "warning: $*" >&2; }
die()  { printf '%s\n' "error: $*" >&2; exit 1; }

require_root() {
    if [ "${CFP_NO_ROOT:-0}" = "1" ]; then
        return 0
    fi
    [ "$(id -u)" -eq 0 ] || die "run as root (or set CFP_NO_ROOT=1 only for sandboxed tests)"
}

detect_os() {
    OS_ID="unknown"; OS_VERSION="unknown"; ARCH="$(uname -m)"
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_VERSION="${VERSION_ID:-unknown}"
    elif [ "$(uname -s)" = "Darwin" ]; then
        OS_ID="darwin"
    fi
    case "$OS_ID" in
        ubuntu|debian|linuxmint|pop|raspbian) PKG_MANAGER="apt-get" ;;
        fedora|rhel|centos|rocky|almalinux|ol) PKG_MANAGER="dnf" ;;
        arch|manjaro|endeavouros) PKG_MANAGER="pacman" ;;
        alpine) PKG_MANAGER="apk" ;;
        *) PKG_MANAGER="" ;;
    esac
    case "$ARCH" in
        x86_64|amd64|aarch64|arm64|armv7l|armv6l) : ;;
        *) warn "untested architecture: $ARCH" ;;
    esac
    log "system: $OS_ID $OS_VERSION ($ARCH)"
}

require_python() {
    command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "python3 is required (install python3 and python3-venv)"
    "$PYTHON_BIN" - <<'PY' || die "Python 3.10 or newer is required"
import sys
raise SystemExit(0 if sys.version_info >= (3, 10) else 1)
PY
}

require_port_free() {
    "$PYTHON_BIN" - "$BIND_HOST" "$PORT" <<'PY'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
family = socket.AF_INET6 if ":" in host else socket.AF_INET
s = socket.socket(family, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind((host, port))
except OSError:
    print(f"port {port} on {host} is already in use", file=sys.stderr)
    raise SystemExit(1)
finally:
    s.close()
PY
}

ensure_user() {
    if [ "${CFP_NO_ROOT:-0}" = "1" ]; then
        log "sandbox mode: system user not created"
        return 0
    fi
    if getent passwd "$SYSTEM_USER" >/dev/null 2>&1; then
        log "system user $SYSTEM_USER already exists"
        return 0
    fi
    if [ "$(uname -s)" = "Darwin" ]; then
        die "create the service account manually on macOS"
    fi
    log "creating system user $SYSTEM_USER"
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SYSTEM_USER" \
            || useradd -r -d "$DATA_DIR" -s /usr/sbin/nologin "$SYSTEM_USER"
    else
        adduser -S -H -h "$DATA_DIR" -s /sbin/nologin "$SYSTEM_USER"
    fi
}

ensure_dirs() {
    for dir in "$APP_DIR" "$APP_DIR/app" "$DATA_DIR" "$DATA_DIR/backups" "$CONFIG_DIR"; do
        mkdir -p "$dir"
    done
    chmod 750 "$DATA_DIR" "$CONFIG_DIR"
    chmod 700 "$DATA_DIR/backups"
    if [ "$(id -u)" -eq 0 ] && [ "${CFP_NO_ROOT:-0}" != "1" ]; then
        chown -R "$SYSTEM_USER:$SYSTEM_USER" "$DATA_DIR"
        chown -R "root:$SYSTEM_USER" "$CONFIG_DIR"
        chown -R "root:root" "$APP_DIR"
    fi
}

copy_app() {
    log "installing application files into $APP_DIR"
    rm -rf "$APP_DIR/app.new"
    mkdir -p "$APP_DIR/app.new"
    cp -R "$SRC_DIR/app/." "$APP_DIR/app.new/"
    cp -R "$SRC_DIR/migrations" "$APP_DIR/migrations.new"
    cp "$SRC_DIR/VERSION" "$APP_DIR/VERSION.new"
    cp "$SRC_DIR/CHANGELOG.md" "$APP_DIR/CHANGELOG.md.new" 2>/dev/null || true
    rm -rf "$APP_DIR/app.old" "$APP_DIR/migrations.old"
    if [ -d "$APP_DIR/app" ]; then mv "$APP_DIR/app" "$APP_DIR/app.old"; fi
    if [ -d "$APP_DIR/migrations" ]; then mv "$APP_DIR/migrations" "$APP_DIR/migrations.old"; fi
    mv "$APP_DIR/app.new" "$APP_DIR/app"
    mv "$APP_DIR/migrations.new" "$APP_DIR/migrations"
    mv "$APP_DIR/VERSION.new" "$APP_DIR/VERSION"
    if [ -f "$APP_DIR/CHANGELOG.md.new" ]; then mv "$APP_DIR/CHANGELOG.md.new" "$APP_DIR/CHANGELOG.md"; fi
    for dir in "$APP_DIR" "$APP_DIR/app" "$APP_DIR/migrations"; do
        chmod -R go-w "$dir"
    done
    if [ "$(id -u)" -eq 0 ] && [ "${CFP_NO_ROOT:-0}" != "1" ]; then
        chown -R root:root "$APP_DIR"
    fi
}

ensure_venv() {
    if [ ! -x "$APP_DIR/venv/bin/python" ]; then
        log "creating virtualenv"
        "$PYTHON_BIN" -m venv "$APP_DIR/venv" || die "python3 -m venv failed (install python3-venv)"
    fi
    "$APP_DIR/venv/bin/python" -m pip install --quiet --upgrade pip >/dev/null 2>&1 || true
    if ! "$APP_DIR/venv/bin/python" -m pip --version >/dev/null 2>&1; then
        # a venv created with --without-pip, or a reused interpreter, has no pip;
        # ensurepip is the only portable way to add it offline
        "$APP_DIR/venv/bin/python" -m ensurepip --default-pip >/dev/null 2>&1 \
            || "$APP_DIR/venv/bin/python" -m ensurepip >/dev/null 2>&1 \
            || true
    fi
    if ! "$APP_DIR/venv/bin/python" -m pip --version >/dev/null 2>&1; then
        die "pip is missing from $APP_DIR/venv; install python3-venv (ensurepip) and retry"
    fi
    log "installing dependencies"
    "$APP_DIR/venv/bin/python" -m pip install --quiet -r "$SRC_DIR/requirements.txt" \
        || die "dependency installation failed"
}

random_secret() {
    "$APP_DIR/venv/bin/python" -c 'import secrets; print(secrets.token_hex(32))'
}

write_env() {
    force="${1:-false}"
    if [ -f "$ENV_FILE" ] && [ "$force" != "true" ]; then
        log "keeping existing configuration: $ENV_FILE"
        return 0
    fi
    default_url="http://$BIND_HOST:$PORT"
    log "writing configuration: $ENV_FILE"
    umask 077
    cat > "$ENV_FILE" <<EOF
# CF Auto-Picker Server configuration.  Generated $(date -u +%Y-%m-%dT%H:%M:%SZ)
# Never commit this file: it holds the token pepper and admin token.
CFP_ENV=production
CFP_DATA_DIR=$DATA_DIR
CFP_DB_PATH=$DATA_DIR/data.sqlite3
CFP_BACKUP_DIR=$DATA_DIR/backups
CFP_BIND_HOST=$BIND_HOST
CFP_BIND_PORT=$PORT
CFP_LOG_LEVEL=info

# Public URL clients use in subscription links (reverse proxy or tunnel).
CFP_PUBLIC_BASE_URL=${CFP_PUBLIC_BASE_URL:-$default_url}

# TLS server name of the Xray inbound (the Cloudflare-fronted hostname).
CFP_SNI=${CFP_SNI:-example.com}
CFP_XHTTP_PORT=${CFP_XHTTP_PORT:-443}
CFP_XHTTP_PATH=${CFP_XHTTP_PATH:-/stream-data/media}
CFP_XHTTP_MODE=${CFP_XHTTP_MODE:-auto}
CFP_XPADDING_BYTES=${CFP_XPADDING_BYTES:-100-1000}
CFP_WS_PORT=${CFP_WS_PORT:-2053}
CFP_WS_PATH=${CFP_WS_PATH:-/stream/media}

CFP_POOL_SIZE=${CFP_POOL_SIZE:-5}
CFP_MAX_PAYLOAD_NODES=${CFP_MAX_PAYLOAD_NODES:-2000}
CFP_NODE_TTL_HOURS=${CFP_NODE_TTL_HOURS:-24}

CFP_TOKEN_PEPPER=$(random_secret)
CFP_ADMIN_TOKEN=$(random_secret)
EOF
    chmod 600 "$ENV_FILE"
    if [ "$(id -u)" -eq 0 ] && [ "${CFP_NO_ROOT:-0}" != "1" ]; then
        chown "root:$SYSTEM_USER" "$ENV_FILE"
    fi
}

load_env() {
    [ -f "$ENV_FILE" ] || die "configuration is missing: $ENV_FILE"
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
}

migrate_db() {
    log "applying database migrations"
    # "app" is a package, so its PARENT (the app dir) must be on sys.path; the
    # modules use relative imports and cannot be run with the package dir as
    # sys.path[0]
    ( cd "$APP_DIR" && PYTHONPATH="$APP_DIR" "$APP_DIR/venv/bin/python" -m app.cli migrate )
}

write_unit() {
    if [ "$SKIP_SYSTEMD" = "1" ] || [ "$(uname -s)" = "Darwin" ]; then
        warn "systemd unit not installed (CFP_SKIP_SYSTEMD=1)"
        return 0
    fi
    log "installing systemd unit: $UNIT_DIR/$SERVICE_NAME"
    mkdir -p "$UNIT_DIR"
    sed -e "s|__APP_DIR__|$APP_DIR|g" \
        -e "s|__ENV_FILE__|$ENV_FILE|g" \
        -e "s|__USER__|$SYSTEM_USER|g" \
        "$SRC_DIR/systemd/$SERVICE_NAME.in" > "$UNIT_DIR/$SERVICE_NAME"
    chmod 644 "$UNIT_DIR/$SERVICE_NAME"
    "$SYSTEMCTL" daemon-reload
}

service_running() {
    [ "$SKIP_SYSTEMD" = "1" ] && return 1
    "$SYSTEMCTL" is-active --quiet "$SERVICE_NAME" 2>/dev/null
}

start_service() {
    if [ "$SKIP_SYSTEMD" = "1" ]; then
        warn "service not started (CFP_SKIP_SYSTEMD=1)"
        return 0
    fi
    log "enabling and starting $SERVICE_NAME"
    "$SYSTEMCTL" enable "$SERVICE_NAME" >/dev/null 2>&1 || true
    "$SYSTEMCTL" restart "$SERVICE_NAME"
}

health_check() {
    host="$BIND_HOST"
    case "$host" in 0.0.0.0|"::") host=127.0.0.1 ;; esac
    url="http://$host:$PORT/health"
    log "checking health: $url"
    i=0
    while [ "$i" -lt "${CFP_HEALTH_RETRIES:-40}" ]; do
        if command -v curl >/dev/null 2>&1; then
            body="$(curl -fsS --max-time 2 "$url" 2>/dev/null || true)"
        else
            body="$("$PYTHON_BIN" - "$url" <<'PY' 2>/dev/null || true
import sys, urllib.request
print(urllib.request.urlopen(sys.argv[1], timeout=2).read().decode())
PY
)"
        fi
        case "$body" in
            *'"status":"ok"'*|*'"status": "ok"'*) log "health: $body"; return 0 ;;
        esac
        i=$((i + 1))
        sleep 0.5
    done
    warn "health endpoint did not report ok; last body: ${body:-<empty>}"
    return 1
}

installed_version() {
    if [ -f "$APP_DIR/VERSION" ]; then cat "$APP_DIR/VERSION"; else printf '0.0.0\n'; fi
}

package_version() {
    cat "$SRC_DIR/VERSION"
}
