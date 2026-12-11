#!/bin/sh
# Update an installed instance from this release directory, with backup,
# schema-compatibility check, migrations, health check and rollback.
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=installer/lib.sh
. "$SELF_DIR/installer/lib.sh"

require_root
[ -d "$APP_DIR" ] || die "no installation found at $APP_DIR (run install.sh first)"
[ -f "$ENV_FILE" ] || die "configuration missing: $ENV_FILE"

NEW_VERSION="$(package_version)"
OLD_VERSION="$(installed_version)"
log "installed $OLD_VERSION -> package $NEW_VERSION"

if [ "$NEW_VERSION" = "$OLD_VERSION" ] && [ "${CFP_FORCE_UPDATE:-0}" != "1" ]; then
    log "already at $NEW_VERSION (set CFP_FORCE_UPDATE=1 to reinstall)"
    exit 0
fi

log "backing up before update"
BACKUP="$("$SELF_DIR/backup.sh" | tail -n 1)"
log "backup: $BACKUP"

load_env
PACKAGE_SCHEMA="$(ls -1 "$SELF_DIR/migrations"/*.sql | wc -l | tr -d ' ')"
CURRENT_SCHEMA="$("$APP_DIR/venv/bin/python" - "$DATA_DIR/data.sqlite3" <<'PY'
import sqlite3, sys
print(sqlite3.connect(sys.argv[1]).execute("PRAGMA user_version").fetchone()[0])
PY
)"

if [ "$CURRENT_SCHEMA" -gt "$PACKAGE_SCHEMA" ]; then
    die "database schema $CURRENT_SCHEMA is newer than this package ($PACKAGE_SCHEMA); refusing to downgrade"
fi

ensure_dirs
copy_app
ensure_venv

if ! migrate_db; then
    warn "migration failed; rolling back application files"
    rm -rf "$APP_DIR/app" "$APP_DIR/migrations"
    if [ -d "$APP_DIR/app.old" ]; then mv "$APP_DIR/app.old" "$APP_DIR/app"; fi
    if [ -d "$APP_DIR/migrations.old" ]; then mv "$APP_DIR/migrations.old" "$APP_DIR/migrations"; fi
    start_service
    die "update failed during migration; the previous version was restored"
fi

start_service
if [ "$SKIP_SYSTEMD" = "1" ]; then
    log "update complete: $NEW_VERSION (service start skipped)"
    exit 0
fi
if health_check; then
    log "update complete: $NEW_VERSION"
    exit 0
fi

warn "health check failed after update; rolling back"
if [ -d "$APP_DIR/app.old" ]; then
    rm -rf "$APP_DIR/app.new"
    mv "$APP_DIR/app" "$APP_DIR/app.new"
    mv "$APP_DIR/app.old" "$APP_DIR/app"
fi
printf '%s\n' "$OLD_VERSION" > "$APP_DIR/VERSION"
start_service
if health_check; then
    warn "rolled back to $OLD_VERSION; the database backup is $BACKUP"
else
    warn "rollback also failed; restore manually: $SELF_DIR/restore.sh --from $BACKUP --to production --force"
fi
exit 1
