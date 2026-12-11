-- 0002_support.sql — additive, optional bookkeeping.
-- Nothing here is required by a client; it exists so retries and support have
-- stable answers without changing the client contract.

CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_uploads (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id       TEXT NOT NULL,
    idempotency_key TEXT,
    received_at     TEXT NOT NULL,
    received        INTEGER NOT NULL DEFAULT 0,
    accepted        INTEGER NOT NULL DEFAULT 0,
    response_json   TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_uploads_idem
    ON scan_uploads(device_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_scan_uploads_device
    ON scan_uploads(device_id, id DESC);
