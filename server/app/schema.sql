-- Cloudflare Auto-Picker, schema v1.
-- Every user-owned row carries user_id and every query filters by it.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    display_name  TEXT NOT NULL,
    vless_uuid    TEXT NOT NULL UNIQUE,
    client_email  TEXT NOT NULL UNIQUE,
    status        TEXT NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active', 'blocked')),
    created_at    TEXT NOT NULL,
    last_seen_at  TEXT,
    max_nodes     INTEGER NOT NULL DEFAULT 200,
    max_ips       INTEGER NOT NULL DEFAULT 5,
    ip_ttl_seconds INTEGER NOT NULL DEFAULT 120,
    notes         TEXT
);

CREATE TABLE IF NOT EXISTS user_tokens (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('api', 'subscription')),
    token_hash  TEXT NOT NULL UNIQUE,
    prefix      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT,
    revoked_at  TEXT,
    last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_user_tokens_user ON user_tokens(user_id, kind);

CREATE TABLE IF NOT EXISTS invite_codes (
    id          TEXT PRIMARY KEY,
    code_hash   TEXT NOT NULL UNIQUE,
    code_prefix TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT,
    max_uses    INTEGER NOT NULL DEFAULT 1 CHECK (max_uses > 0),
    used_count  INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    revoked_at  TEXT,
    created_by  TEXT NOT NULL DEFAULT 'admin',
    note        TEXT
);
CREATE INDEX IF NOT EXISTS idx_invites_active ON invite_codes(revoked_at, expires_at);

CREATE TABLE IF NOT EXISTS invite_redemptions (
    id          TEXT PRIMARY KEY,
    invite_id   TEXT NOT NULL REFERENCES invite_codes(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redeemed_at TEXT NOT NULL,
    client_ip_hash TEXT,
    UNIQUE (invite_id, user_id)
);

CREATE TABLE IF NOT EXISTS user_nodes (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    transport      TEXT NOT NULL CHECK (transport IN ('xhttp', 'ws')),
    ip             TEXT NOT NULL,
    port           INTEGER NOT NULL,
    latency_ms     REAL,
    colo           TEXT,
    source         TEXT NOT NULL DEFAULT 'scan',
    status         TEXT NOT NULL DEFAULT 'active'
                   CHECK (status IN ('active', 'quarantine', 'expired')),
    first_seen_at  TEXT NOT NULL,
    last_checked_at TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    quarantine_reason TEXT,
    UNIQUE (user_id, transport, ip)
);
CREATE INDEX IF NOT EXISTS idx_user_nodes_pool
    ON user_nodes(user_id, status, transport, expires_at);

CREATE TABLE IF NOT EXISTS scan_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    tested          INTEGER NOT NULL DEFAULT 0,
    found           INTEGER NOT NULL DEFAULT 0,
    uploaded        INTEGER NOT NULL DEFAULT 0,
    idempotency_key TEXT,
    payload_hash    TEXT,
    response_json   TEXT,
    UNIQUE (user_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_scan_history_user ON scan_history(user_id, id DESC);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT,
    details    TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(id DESC);

CREATE TABLE IF NOT EXISTS subscription_settings (
    user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    include_xhttp   INTEGER NOT NULL DEFAULT 1,
    include_ws      INTEGER NOT NULL DEFAULT 1,
    name_template   TEXT NOT NULL DEFAULT 'CF-{transport}-{index}',
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS xui_clients (
    user_id     TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    email       TEXT NOT NULL,
    inbound_id  INTEGER,
    remote_uuid TEXT,
    state       TEXT NOT NULL DEFAULT 'pending'
                CHECK (state IN ('pending', 'synced', 'error', 'missing')),
    synced_at   TEXT,
    last_error  TEXT
);

CREATE TABLE IF NOT EXISTS xui_sync_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    TEXT,
    action     TEXT NOT NULL,
    ok         INTEGER NOT NULL,
    detail     TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
