#!/bin/sh
# audit-export.sh — run ON THE VPS AS ROOT to produce a read-only source copy.
#
#   sudo sh audit-export.sh                 # export into /srv/cf-auto-picker-audit/<UTC>
#   sudo sh audit-export.sh --scan-only     # secret scan only, copy nothing
#   sudo sh audit-export.sh --help
#
# This wrapper only checks privileges and starts tools/audit_export.py, which
# performs the whole export.  It needs both files next to each other:
#
#   audit-export.sh
#   audit_export.py
#
# The export never writes to the source directory, never copies .env, the
# SQLite file, backups, keys or certificates, and stops on a suspected
# credential after printing only the file name and line number.
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
PYTHON_BIN="${PYTHON:-python3}"

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root (sudo sh audit-export.sh)" >&2
    exit 1
fi

if [ ! -f "$SELF_DIR/audit_export.py" ]; then
    echo "error: audit_export.py must sit next to audit-export.sh" >&2
    exit 1
fi

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    echo "error: python3 is required for the audit export" >&2
    exit 1
fi

exec "$PYTHON_BIN" "$SELF_DIR/audit_export.py" "$@"
