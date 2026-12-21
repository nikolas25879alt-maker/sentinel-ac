-- SentinelAC Cloudflare D1 Schema v4.0.0
-- Admin Token Auth only (zero Discord OAuth, zero Discord webhooks)
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT DEFAULT '',
    detail TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS rate_limits (
    key TEXT PRIMARY KEY,
    attempts INTEGER NOT NULL DEFAULT 0,
    window_start INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    pin_hash TEXT NOT NULL UNIQUE,
    pin_display TEXT NOT NULL,
    upload_token_hash TEXT NOT NULL,
    game TEXT NOT NULL DEFAULT 'FiveM',
    scan_mode TEXT NOT NULL DEFAULT 'deep',
    player_tag TEXT DEFAULT '',
    created_by TEXT DEFAULT 'Admin',
    status TEXT NOT NULL DEFAULT 'waiting', -- waiting | active | scanning | completed | expired | cancelled
    progress_percent INTEGER NOT NULL DEFAULT 0,
    progress_status TEXT NOT NULL DEFAULT 'Waiting for player to enter PIN',
    stage_label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    activated_at TEXT,
    completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_pin_hash ON sessions(pin_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_created_at ON sessions(created_at DESC);

CREATE TABLE IF NOT EXISTS scans (
    session_id TEXT PRIMARY KEY,
    game TEXT NOT NULL,
    scan_mode TEXT NOT NULL,
    verdict TEXT NOT NULL DEFAULT 'CLEAN', -- FLAGGED | REVIEW | CLEAN
    detections_count INTEGER NOT NULL DEFAULT 0,
    warnings_count INTEGER NOT NULL DEFAULT 0,
    info_count INTEGER NOT NULL DEFAULT 0,
    total_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT,
    completed_at TEXT,
    duration_ms INTEGER DEFAULT 0,
    is_admin INTEGER DEFAULT 0,
    windows_version TEXT DEFAULT '',
    windows_build TEXT DEFAULT '',
    windows_installed TEXT DEFAULT '',
    pc_start_time TEXT DEFAULT '',
    user_logon_time TEXT DEFAULT '',
    serial_number TEXT DEFAULT '',
    proxy_vpn TEXT DEFAULT 'Not found',
    machine_name TEXT DEFAULT '',
    user_name TEXT DEFAULT '',
    test_signing INTEGER DEFAULT 0,
    kernel_debug INTEGER DEFAULT 0,
    secure_boot INTEGER DEFAULT 1,
    core_isolation INTEGER DEFAULT 1,
    notes TEXT DEFAULT '',
    raw_meta_json TEXT DEFAULT '{}',
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scans_completed_at ON scans(completed_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_verdict ON scans(verdict);
CREATE INDEX IF NOT EXISTS idx_scans_game ON scans(game);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    section TEXT NOT NULL,       -- cheats | indications | suspicious | defender | devices | system | accounts
    severity TEXT NOT NULL,      -- detection | warning | info
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    doc_slug TEXT DEFAULT '',
    sha256 TEXT DEFAULT '',
    device_id TEXT DEFAULT '',
    event_time TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

-- Clean up any pre-existing duplicate findings before enforcing unique dedup index
DELETE FROM findings
WHERE rowid NOT IN (
    SELECT MIN(rowid)
    FROM findings
    GROUP BY session_id, title, detail
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_session_title_detail
    ON findings(session_id, title, detail);
CREATE INDEX IF NOT EXISTS idx_findings_session_id ON findings(session_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_session_severity ON findings(session_id, severity);

CREATE TABLE IF NOT EXISTS custom_rules (
    id TEXT PRIMARY KEY,
    rule_type TEXT NOT NULL,     -- string | amcache_hash | yara | mft
    name TEXT NOT NULL,
    target_process TEXT DEFAULT 'any',
    game TEXT DEFAULT 'All',
    pattern TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'detection', -- detection | warning
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_custom_rules_enabled ON custom_rules(enabled);
