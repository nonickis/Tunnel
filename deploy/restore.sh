#!/usr/bin/env bash
# Restore a picker database from a backup produced by deploy/backup.sh.
# Usage: bash deploy/restore.sh <backup.db> <target-db-path>
# Stops nothing automatically: stop cf-picker first, then run this.
set -euo pipefail

SRC="${1:?usage: restore.sh <backup.db> <target-db>}"
DST="${2:?usage: restore.sh <backup.db> <target-db>}"

sqlite3 "$SRC" "PRAGMA integrity_check;" | grep -q '^ok$' || {
  echo "Резервная копия повреждена" >&2
  exit 1
}

mkdir -p "$(dirname "$DST")"
if [ -f "$DST" ]; then
  cp -a "$DST" "$DST.before-restore.$(date -u +%Y%m%dT%H%M%SZ)"
fi
sqlite3 "$SRC" ".backup '$DST'"
chmod 600 "$DST"
echo "Восстановлено в $DST"

echo "Проверка:"
sqlite3 "$DST" "SELECT 'users', COUNT(*) FROM users UNION ALL SELECT 'nodes', COUNT(*) FROM user_nodes;"
echo "После запуска службы: curl -s http://127.0.0.1:8000/health"
