#!/bin/sh
# Uninstall the application and its unit.  User data is kept by default.
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=installer/lib.sh
. "$SELF_DIR/installer/lib.sh"

PURGE=false
ASSUME_YES=false
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=true ;;
        --yes|-y) ASSUME_YES=true ;;
        --help|-h) sed -n '2,3p' "$0"; exit 0 ;;
        *) die "unknown argument: $arg" ;;
    esac
done

require_root

if [ "$SKIP_SYSTEMD" != "1" ] && [ -f "$UNIT_DIR/$SERVICE_NAME" ]; then
    log "stopping and disabling $SERVICE_NAME"
    "$SYSTEMCTL" stop "$SERVICE_NAME" 2>/dev/null || true
    "$SYSTEMCTL" disable "$SERVICE_NAME" 2>/dev/null || true
    rm -f "$UNIT_DIR/$SERVICE_NAME"
    "$SYSTEMCTL" daemon-reload 2>/dev/null || true
fi

log "removing application files: $APP_DIR"
rm -rf "$APP_DIR"

if [ "$PURGE" = "true" ]; then
    if [ "$ASSUME_YES" != "true" ]; then
        printf 'Delete ALL data in %s and %s? [y/N] ' "$DATA_DIR" "$CONFIG_DIR"
        read -r answer
        case "$answer" in y|Y|yes|YES) : ;; *) die "purge cancelled; application already removed, data kept" ;; esac
    fi
    log "deleting data: $DATA_DIR"
    rm -rf "$DATA_DIR"
    log "deleting configuration: $CONFIG_DIR"
    rm -rf "$CONFIG_DIR"
else
    log "data kept in $DATA_DIR; configuration kept in $CONFIG_DIR"
    log "remove them with: $0 --purge"
fi

log "done"
