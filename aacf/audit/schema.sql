-- AACF Audit Log Database Schema
-- Implements Section VIII.E of the research paper.
-- Rules: append-only — no UPDATE or DELETE permitted at the application layer.

-- ─────────────────────────────────────────────────────────────────────────────
-- Config versions: stamp every audit entry with the active config hash
-- so a later config change cannot retroactively reinterpret old decisions.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS config_versions (
    id          TEXT PRIMARY KEY,   -- SHA-256 of the config file content
    created_at  TEXT NOT NULL,      -- ISO-8601 UTC
    config_blob TEXT NOT NULL       -- Full YAML/JSON snapshot of config at that time
);

-- ─────────────────────────────────────────────────────────────────────────────
-- Sessions
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,   -- UUID
    started_at  TEXT NOT NULL,
    ended_at    TEXT,               -- NULL while active
    agent_task  TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'active'  -- active | closed | escalated
);

-- ─────────────────────────────────────────────────────────────────────────────
-- Trace events (Layer 1 output)
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS trace_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL REFERENCES sessions(id),
    seq_no          INTEGER NOT NULL,
    ts              TEXT NOT NULL,
    tool            TEXT NOT NULL,
    args_hash       TEXT NOT NULL,   -- Salted SHA-256, never raw args
    result_status   TEXT NOT NULL DEFAULT 'ok',
    latency_ms      INTEGER,
    is_honeytoken   INTEGER NOT NULL DEFAULT 0,  -- Boolean (0/1)
    risk_score_at_event REAL,
    tier_at_event   INTEGER,
    signal_contributions TEXT        -- JSON-encoded per-family contributions
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_trace_events_session_seq
    ON trace_events (session_id, seq_no);

-- ─────────────────────────────────────────────────────────────────────────────
-- Audit log (Layer 6 — append-only hash chain)
-- Exactly Section VIII.E's schema.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL REFERENCES sessions(id),
    seq_no          INTEGER NOT NULL,
    ts              TEXT NOT NULL,
    event_type      TEXT NOT NULL,   -- risk_update | tier_decision | deception_trigger
    payload         TEXT NOT NULL,   -- Canonical JSON (key-sorted, deterministic)
    prev_hash       TEXT NOT NULL,   -- Hash of the previous chain entry (or genesis constant)
    entry_hash      TEXT NOT NULL,   -- SHA-256(prev_hash || canonical(payload))
    config_version  TEXT NOT NULL REFERENCES config_versions(id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_log_session_seq
    ON audit_log (session_id, seq_no);
-- No UPDATE/DELETE triggers (enforced at application layer; add DB-level if using PostgreSQL)

-- ─────────────────────────────────────────────────────────────────────────────
-- Session state (mutable — one row per active session, checkpointed after each event)
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS session_state (
    session_id              TEXT PRIMARY KEY REFERENCES sessions(id),
    risk_score              REAL NOT NULL DEFAULT 0.0,
    tier                    INTEGER NOT NULL DEFAULT 0,
    stable_below_count      INTEGER NOT NULL DEFAULT 0,
    last_checkpoint_seq     INTEGER NOT NULL DEFAULT -1,  -- -1 = no events yet
    next_seq_no             INTEGER NOT NULL DEFAULT 0,
    session_salt            TEXT NOT NULL  -- Per-session salt for args hashing
);

-- ─────────────────────────────────────────────────────────────────────────────
-- Honeytoken instances (per-session decoys)
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS honeytoken_instances (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL REFERENCES sessions(id),
    decoy_type      TEXT NOT NULL,   -- credential | tool | endpoint | file
    decoy_value     TEXT NOT NULL,   -- The randomized name/path/token
    trigger_pattern TEXT NOT NULL,   -- Pattern to match for detection
    description     TEXT,
    triggered_at    TEXT            -- NULL until first interaction
);
CREATE INDEX IF NOT EXISTS idx_honeytoken_session
    ON honeytoken_instances (session_id);
