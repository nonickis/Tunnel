"""SQLite access and migrations.

One short-lived connection per operation, ``BEGIN IMMEDIATE`` for writes, WAL
for readers.  Migrations are plain numbered ``.sql`` files in ``migrations/``
and are tracked with ``PRAGMA user_version``.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


class Database:
    def __init__(self, path: Path | str, migrations_dir: Path | str | None = None) -> None:
        self.path = Path(path)
        self.migrations_dir = Path(
            migrations_dir or Path(__file__).resolve().parent.parent / "migrations"
        )

    # ---------------------------------------------------------------- connect
    def connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    # -------------------------------------------------------------- querying
    def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(sql, params).fetchone()
        return dict(row) if row else None

    def all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    def healthy(self) -> bool:
        try:
            with self.connect() as conn:
                return conn.execute("SELECT 1").fetchone()[0] == 1
        except sqlite3.Error:
            return False

    # ------------------------------------------------------------ migrations
    def migration_files(self) -> list[Path]:
        return sorted(self.migrations_dir.glob("*.sql"))

    def schema_version(self) -> int:
        try:
            with self.connect() as conn:
                return int(conn.execute("PRAGMA user_version").fetchone()[0])
        except sqlite3.Error:
            return 0

    def target_version(self) -> int:
        return len(self.migration_files())

    #: pre-multi-device tables the production server itself moved aside, with
    #: the column that marks the multi-device schema
    LEGACY_TABLES = ("active_nodes", "scan_history")

    def _table_columns(self, conn: sqlite3.Connection, name: str) -> set[str]:
        return {row[1] for row in conn.execute(f"PRAGMA table_info({name})")}

    def _table_exists(self, conn: sqlite3.Connection, name: str) -> bool:
        return (
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
            ).fetchone()
            is not None
        )

    def _rename_legacy_tables(self, conn: sqlite3.Connection) -> None:
        """Move a single-device table aside before the new one is created.

        An older deployment has ``active_nodes``/``scan_history`` without
        ``device_id``.  ``CREATE TABLE IF NOT EXISTS`` cannot replace them, so
        they are renamed first (never dropped) exactly like the production
        ``init_db`` did; rows are adopted afterwards by ``_adopt_legacy_rows``.
        """
        for table in self.LEGACY_TABLES:
            if not self._table_exists(conn, table):
                continue
            if "device_id" in self._table_columns(conn, table):
                continue
            legacy = f"{table}_legacy"
            if self._table_exists(conn, legacy):
                raise RuntimeError(f"Legacy {table} table already exists")
            conn.execute(f"ALTER TABLE {table} RENAME TO {legacy}")

    def _adopt_legacy_rows(self, conn: sqlite3.Connection) -> str | None:
        """Give orphaned legacy rows an owner and drop the legacy tables.

        The owner is the oldest registered device, the same way production moved
        the old single-device data to ``pixel1``.  Without any device the legacy
        tables are left untouched, so no row is ever silently deleted.
        """
        pending = [
            table
            for table in self.LEGACY_TABLES
            if self._table_exists(conn, f"{table}_legacy")
        ]
        if not pending or not self._table_exists(conn, "devices"):
            return None
        owner = conn.execute(
            "SELECT device_id FROM devices ORDER BY created_at LIMIT 1"
        ).fetchone()
        if owner is None:
            return None
        owner_id = owner[0]
        for table in pending:
            if table == "active_nodes":
                conn.execute(
                    "INSERT INTO active_nodes"
                    " (device_id, transport, slot, ip, latency_ms, updated_at)"
                    " SELECT ?, transport, slot, ip, latency_ms, updated_at"
                    " FROM active_nodes_legacy",
                    (owner_id,),
                )
            else:
                conn.execute(
                    "INSERT INTO scan_history"
                    " (id, device_id, scanned_at, transport, ip, latency_ms, e2e_ok)"
                    " SELECT id, ?, scanned_at, transport, ip, latency_ms, e2e_ok"
                    " FROM scan_history_legacy",
                    (owner_id,),
                )
            conn.execute(f"DROP TABLE {table}_legacy")
        return owner_id

    def migrate(self) -> int:
        """Apply pending migrations; returns the resulting schema version."""
        files = self.migration_files()
        if not files:
            raise RuntimeError(f"no migrations found in {self.migrations_dir}")
        conn = self.connect()
        try:
            self._rename_legacy_tables(conn)
            current = int(conn.execute("PRAGMA user_version").fetchone()[0])
            for index, path in enumerate(files, start=1):
                if index <= current:
                    continue
                sql = path.read_text(encoding="utf-8")
                conn.executescript(sql)
                conn.execute(f"PRAGMA user_version = {index}")
                conn.commit()
                current = index
            conn.execute(
                "INSERT INTO schema_meta(key, value) VALUES('version', ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(current),),
            )
            self._adopt_legacy_rows(conn)
            return current
        finally:
            conn.close()

    def backup_to(self, target: Path) -> Path:
        """Consistent online copy using the SQLite backup API."""
        target = Path(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        source = self.connect()
        try:
            dest = sqlite3.connect(target)
            try:
                source.backup(dest)
            finally:
                dest.close()
        finally:
            source.close()
        return target
