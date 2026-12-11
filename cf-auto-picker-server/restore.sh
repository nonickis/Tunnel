#!/bin/sh
# Restore a backup.
#
# Default target is a *test* directory, not production:
#   ./restore.sh --from backup.tar.gz                 # verify into /tmp/...-restore
#   ./restore.sh --from backup.tar.gz --to /srv/test  # verify into a chosen dir
#   ./restore.sh --from backup.tar.gz --to production --force   # real restore
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=installer/lib.sh
. "$SELF_DIR/installer/lib.sh"

ARCHIVE=""
TARGET=""
FORCE="false"
CHECK_ONLY="false"
while [ $# -gt 0 ]; do
    case "$1" in
        --from) ARCHIVE="$2"; shift 2 ;;
        --from=*) ARCHIVE="${1#*=}"; shift ;;
        --to) TARGET="$2"; shift 2 ;;
        --to=*) TARGET="${1#*=}"; shift ;;
        --force) FORCE="true"; shift ;;
        --check-only) CHECK_ONLY="true"; shift ;;
        --help|-h) sed -n '2,9p' "$0"; exit 0 ;;
        *) if [ -z "$ARCHIVE" ] && [ -f "$1" ]; then ARCHIVE="$1"; shift; else die "unexpected argument: $1"; fi ;;
    esac
done

[ -n "$ARCHIVE" ] || die "usage: restore.sh --from <archive.tar.gz> [--to <dir>] [--force]"
[ -f "$ARCHIVE" ] || die "archive not found: $ARCHIVE"

PY="$APP_DIR/venv/bin/python"
[ -x "$PY" ] || PY="$PYTHON_BIN"

log "verifying checksum"
"$PY" - "$ARCHIVE" <<'PY'
import hashlib, os, sys
archive = sys.argv[1]
sidecar = archive + ".sha256"
if os.path.exists(sidecar):
    expected = open(sidecar).read().split()[0]
    actual = hashlib.sha256(open(archive, "rb").read()).hexdigest()
    if expected != actual:
        print("checksum mismatch", file=sys.stderr)
        raise SystemExit(1)
    print(f"sha256 ok: {actual}")
else:
    print("warning: no .sha256 sidecar; relying on the manifest", file=sys.stderr)
PY

if [ -z "$TARGET" ]; then
    TARGET="$(mktemp -d "${TMPDIR:-/tmp}/cfp-restore-XXXXXX")"
    log "test restore directory: $TARGET"
fi
mkdir -p "$TARGET"

# restore may run as root, so a tampered archive must not be able to write a file
# outside the target: absolute paths, "..", links, devices and oversized members
# are refused before anything is extracted.
log "checking archive members"
"$PY" - "$ARCHIVE" <<'PY'
import sys, tarfile
archive = sys.argv[1]
with tarfile.open(archive, "r:gz") as tar:
    members = tar.getmembers()
    if len(members) > 1000:
        raise SystemExit(f"archive has too many members: {len(members)}")
    for member in members:
        name = member.name
        parts = name.split("/")
        if name.startswith("/") or ".." in parts or (len(name) > 1 and name[1] == ":"):
            raise SystemExit(f"unsafe path in archive: {name}")
        if not (member.isfile() or member.isdir()):
            raise SystemExit(f"unsupported member type in archive: {name}")
        if member.size > 512 * 1024 * 1024:
            raise SystemExit(f"member is too large: {name}")
print(f"members ok: {len(members)}")
PY

log "extracting into $TARGET"
tar -xzf "$ARCHIVE" -C "$TARGET"
[ -f "$TARGET/manifest.json" ] || die "archive has no manifest.json"

"$PY" - "$TARGET" <<'PY'
import hashlib, json, os, sys
root = sys.argv[1]
manifest = json.load(open(os.path.join(root, "manifest.json"), encoding="utf-8"))
for entry in manifest["files"]:
    path = os.path.join(root, entry["name"])
    if not os.path.isfile(path):
        raise SystemExit(f"missing file from manifest: {entry['name']}")
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    if digest != entry["sha256"]:
        raise SystemExit(f"digest mismatch: {entry['name']}")
print(f"manifest ok: {len(manifest['files'])} files, "
      f"app {manifest['app_version']}, schema {manifest['schema_version']}")
PY

DB="$TARGET/data.sqlite3"
[ -f "$DB" ] || die "backup contains no database"
log "integrity check"
"$PY" - "$DB" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
try:
    check = conn.execute("PRAGMA integrity_check").fetchone()[0]
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
finally:
    conn.close()
if check != "ok":
    raise SystemExit(f"integrity check failed: {check}")
print(f"sqlite ok, schema {version}, devices {devices}")
PY

if [ "$CHECK_ONLY" = "true" ]; then
    log "check-only: archive is restorable (nothing was installed)"
    exit 0
fi

if [ "$FORCE" = "true" ]; then
    backup_current="$DATA_DIR/backups/pre-restore-$(date -u +%Y%m%dT%H%M%SZ).sqlite3"
    log "production restore requested"
    if service_running; then
        log "stopping $SERVICE_NAME"
        "$SYSTEMCTL" stop "$SERVICE_NAME"
    fi
    if [ -f "$DATA_DIR/data.sqlite3" ]; then
        mkdir -p "$DATA_DIR/backups"
        cp -p "$DATA_DIR/data.sqlite3" "$backup_current"
        log "current database saved at $backup_current"
    fi
    cp "$DB" "$DATA_DIR/data.sqlite3.restore"
    mv "$DATA_DIR/data.sqlite3.restore" "$DATA_DIR/data.sqlite3"
    if [ -f "$TARGET/cf-auto-picker.env" ]; then
        cp -p "$ENV_FILE" "$ENV_FILE.pre-restore.bak" 2>/dev/null || true
        cp "$TARGET/cf-auto-picker.env" "$ENV_FILE"
        chmod 600 "$ENV_FILE"
        log "configuration restored from the archive"
    fi
    chown "$SYSTEM_USER:$SYSTEM_USER" "$DATA_DIR/data.sqlite3" 2>/dev/null || true
    if [ "$SKIP_SYSTEMD" != "1" ]; then
        "$SYSTEMCTL" start "$SERVICE_NAME"
        health_check
    fi
    log "restore complete"
else
    log "test restore finished; production data was not touched"
fi
