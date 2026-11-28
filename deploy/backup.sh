#!/usr/bin/env bash
# Consistent SQLite backup + optional configuration archive.
# Usage: bash deploy/backup.sh [--include-env] [output-dir]
set -euo pipefail

DB="${CFP_DB_PATH:-/var/lib/cf-picker/picker.db}"
OUT="${2:-/var/backups/cf-picker}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
chmod 700 "$OUT"

if [ ! -f "$DB" ]; then
  echo "База не найдена: $DB" >&2
  exit 1
fi

DEST="$OUT/picker-$STAMP.db"
sqlite3 "$DB" ".backup '$DEST'"
chmod 600 "$DEST"
sqlite3 "$DEST" "PRAGMA integrity_check;" | grep -q '^ok$'
echo "OK: $DEST ($(du -h "$DEST" | cut -f1))"

if [ "${1:-}" = "--include-env" ]; then
  ENV_FILE=/etc/cf-picker/env
  if [ -f "$ENV_FILE" ]; then
    TAR="$OUT/config-$STAMP.tar.gz"
    tar -czf "$TAR" -C / etc/cf-picker/env
    chmod 600 "$TAR"
    echo "OK: $TAR (содержит секреты, хранить как пароль)"
  fi
fi

echo "Проверка восстановления: bash deploy/restore.sh $DEST /tmp/restore-check"
