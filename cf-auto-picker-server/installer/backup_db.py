#!/usr/bin/env python3
"""Consistent SQLite copy for backup/restore (never a raw file copy)."""

from __future__ import annotations

import json
import sqlite3
import sys


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: backup_db.py <source> <target>", file=sys.stderr)
        return 2
    source_path, target_path = argv[1], argv[2]
    source = sqlite3.connect(f"file:{source_path}?mode=ro", uri=True, timeout=15)
    try:
        check = source.execute("PRAGMA integrity_check").fetchone()[0]
        if check != "ok":
            print(f"source integrity check failed: {check}", file=sys.stderr)
            return 1
        dest = sqlite3.connect(target_path)
        try:
            source.backup(dest)
        finally:
            dest.close()
    finally:
        source.close()

    conn = sqlite3.connect(target_path)
    try:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_meta'"
        ).fetchone()
        version = conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()
    print(json.dumps({"target": target_path, "schema_version": version,
                      "has_schema_meta": bool(row)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
