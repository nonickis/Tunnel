#!/bin/sh
# Create a timestamped, checksummed backup of the database and configuration.
#
# Secrets live in the archive (mode 600) but never in a log line: only file
# names, sizes and digests are printed.
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=installer/lib.sh
. "$SELF_DIR/installer/lib.sh"

OUT_DIR="${CFP_BACKUP_OUT:-$DATA_DIR/backups}"
KEEP="${CFP_BACKUP_KEEP:-14}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK="$OUT_DIR/.work-$STAMP"

[ -f "$DATA_DIR/data.sqlite3" ] || die "database not found: $DATA_DIR/data.sqlite3"
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"
umask 077
mkdir -p "$WORK"

PY="$APP_DIR/venv/bin/python"
[ -x "$PY" ] || PY="$PYTHON_BIN"

log "copying database"
"$PY" "$SELF_DIR/installer/backup_db.py" "$DATA_DIR/data.sqlite3" "$WORK/data.sqlite3" >/dev/null
# Fallback for a database the online backup could not read.  It is written to
# the same name the archive uses, so the manifest and the archive always agree
# (a separate .raw file used to be manifested and then deleted, which made every
# restore reject its own backup).
if [ ! -s "$WORK/data.sqlite3" ]; then
    cp "$DATA_DIR/data.sqlite3" "$WORK/data.sqlite3" 2>/dev/null || true
fi

if [ -f "$ENV_FILE" ]; then
    cp "$ENV_FILE" "$WORK/cf-auto-picker.env"
fi
if [ -f "$APP_DIR/VERSION" ]; then
    cp "$APP_DIR/VERSION" "$WORK/VERSION"
fi

APP_VERSION="$(installed_version)"
SCHEMA_VERSION="$("$PY" - "$WORK/data.sqlite3" <<'PY'
import sqlite3, sys
print(sqlite3.connect(sys.argv[1]).execute("PRAGMA user_version").fetchone()[0])
PY
)"

"$PY" - "$WORK" "$APP_VERSION" "$SCHEMA_VERSION" <<'PY'
import hashlib, json, os, sys
from datetime import datetime, timezone

work, version, schema = sys.argv[1], sys.argv[2], int(sys.argv[3])
files = []
for name in sorted(os.listdir(work)):
    path = os.path.join(work, name)
    if not os.path.isfile(path):
        continue
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    files.append({"name": name, "size": os.path.getsize(path), "sha256": digest})
manifest = {
    "product": "cf-auto-picker-server",
    "app_version": version,
    "schema_version": schema,
    "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "files": [f for f in files if f["name"] != "manifest.json"],
}
with open(os.path.join(work, "manifest.json"), "w", encoding="utf-8") as handle:
    json.dump(manifest, handle, indent=2, sort_keys=True)
print(json.dumps({"files": len(manifest["files"]), "schema": schema}))
PY

ARCHIVE="$OUT_DIR/cf-auto-picker-backup-$STAMP.tar.gz"
tar -czf "$ARCHIVE" -C "$WORK" .
chmod 600 "$ARCHIVE"
"$PY" - "$ARCHIVE" "$ARCHIVE.sha256" <<'PY'
import hashlib, sys
archive, target = sys.argv[1], sys.argv[2]
digest = hashlib.sha256(open(archive, "rb").read()).hexdigest()
open(target, "w").write(f"{digest}  {archive.rsplit('/', 1)[-1]}\n")
print(digest)
PY
rm -rf "$WORK"

log "backup written: $ARCHIVE"
log "checksum: $(cat "$ARCHIVE.sha256")"

# Retention: keep the newest $KEEP archives.
count="$(ls -1 "$OUT_DIR"/cf-auto-picker-backup-*.tar.gz 2>/dev/null | wc -l | tr -d ' ')"
if [ "$count" -gt "$KEEP" ]; then
    ls -1t "$OUT_DIR"/cf-auto-picker-backup-*.tar.gz | tail -n +$((KEEP + 1)) | while read -r old; do
        log "removing old backup: $(basename "$old")"
        rm -f "$old" "$old.sha256"
    done
fi

printf '%s\n' "$ARCHIVE"
