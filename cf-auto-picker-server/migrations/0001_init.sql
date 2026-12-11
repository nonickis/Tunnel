-- 0001_init.sql — production schema of /opt/cf-auto-picker (multi-device).
-- Table and column names mirror the live database exactly so an existing
-- deployment can be brought over without a data-format change.

CREATE TABLE IF NOT EXISTS devices (
    device_id       TEXT PRIMARY KEY,
    label           TEXT NOT NULL,
    uuid            TEXT NOT NULL,
    scan_token_hash TEXT NOT NULL UNIQUE,
    sub_token_hash  TEXT NOT NULL UNIQUE,
    active          INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS registration_invites (
    invite_hash TEXT PRIMARY KEY,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    used_at     TEXT,
    used_by     TEXT
);

CREATE TABLE IF NOT EXISTS active_nodes (
    device_id  TEXT NOT NULL,
    transport  TEXT NOT NULL,
    slot       INTEGER NOT NULL,
    ip         TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (device_id, transport, slot),
    UNIQUE (device_id, transport, ip)
);

CREATE TABLE IF NOT EXISTS scan_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id  TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    transport  TEXT NOT NULL,
    ip         TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    e2e_ok     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_history_device_recent
    ON scan_history(device_id, transport, scanned_at);
