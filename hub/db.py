"""SQLite schema, connection factory (0700/0600 perms), singleton admin & immutable audit triggers."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    totp_secret_enc TEXT NOT NULL,
    last_totp_step INTEGER NOT NULL DEFAULT 0,
    mfa_enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_recovery_user ON mfa_recovery_codes(user_id);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    ip_addr TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_addr TEXT NOT NULL,
    username TEXT NOT NULL,
    attempted_at TEXT NOT NULL,
    success INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_lookup ON login_attempts(ip_addr, username, attempted_at);

CREATE TABLE IF NOT EXISTS hosts (
    host_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    host_class TEXT NOT NULL CHECK(host_class IN ('always_on', 'intermittent')),
    capabilities_json TEXT NOT NULL,
    api_key_hash TEXT NOT NULL,
    refresh_url TEXT,
    heartbeat_ttl_minutes INTEGER NOT NULL DEFAULT 60,
    last_seen_at TEXT,
    last_collected_at TEXT,
    last_sequence_no INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS host_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id TEXT NOT NULL REFERENCES hosts(host_id) ON DELETE CASCADE,
    sequence_no INTEGER NOT NULL,
    collected_at TEXT NOT NULL,
    received_at TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    UNIQUE(host_id, sequence_no)
);
CREATE INDEX IF NOT EXISTS idx_snapshots_host_time ON host_snapshots(host_id, collected_at DESC);

CREATE TABLE IF NOT EXISTS todos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('open', 'done', 'snoozed', 'archived')) DEFAULT 'open',
    priority TEXT NOT NULL CHECK(priority IN ('low', 'normal', 'high')) DEFAULT 'normal',
    due_at TEXT,
    snoozed_until TEXT,
    workspace TEXT,
    source_host TEXT,
    source_session TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    recurrence_rule TEXT NOT NULL DEFAULT '' CHECK(recurrence_rule IN ('', 'daily', 'weekdays', 'weekly', 'monthly', 'yearly', 'custom_days')),
    recurrence_interval INTEGER NOT NULL DEFAULT 1 CHECK(recurrence_interval >= 1 AND recurrence_interval <= 365),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_todos_status ON todos(status, due_at);

CREATE TABLE IF NOT EXISTS pending_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_key TEXT NOT NULL UNIQUE,
    category TEXT NOT NULL,
    source_host TEXT NOT NULL,
    source_type TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    resume_cmd TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('open', 'done', 'snoozed', 'dismissed')) DEFAULT 'open',
    snoozed_until TEXT,
    collected_at TEXT NOT NULL,
    freshness_state TEXT NOT NULL DEFAULT 'fresh',
    conflict_flag INTEGER NOT NULL DEFAULT 0,
    conflict_detail TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_status ON pending_items(status, source_type);

CREATE TABLE IF NOT EXISTS content_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    external_key TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK(kind IN ('news', 'concept', 'briefing', 'inbox')),
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    excerpt TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    why_it_matters TEXT NOT NULL DEFAULT '',
    source_name TEXT NOT NULL DEFAULT '',
    source_url TEXT NOT NULL DEFAULT '',
    source_host TEXT NOT NULL DEFAULT '',
    origin TEXT NOT NULL DEFAULT 'api',
    published_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_content_kind_pub ON content_items(kind, published_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS feed_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK(kind IN ('news', 'concept', 'briefing', 'inbox')) DEFAULT 'news',
    category TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_polled_at TEXT,
    last_status TEXT NOT NULL DEFAULT 'never',
    last_error TEXT NOT NULL DEFAULT '',
    last_item_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scheduler_runs (
    job_key TEXT PRIMARY KEY,
    last_run_slot TEXT NOT NULL,
    last_run_at TEXT NOT NULL,
    last_status TEXT NOT NULL,
    last_summary TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    channel TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is immutable');
END;

CREATE TABLE IF NOT EXISTS alert_state (
    alert_key TEXT PRIMARY KEY,
    last_sent_at TEXT NOT NULL,
    last_status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def _harden_db_permissions(db_path: Path) -> None:
    try:
        os.chmod(db_path.parent, 0o700)
    except OSError:
        pass
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        if p.exists() and not p.is_symlink():
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass


def connect_db(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys and busy timeout (WAL set once in init_db)."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def _migrate_schema(conn: sqlite3.Connection) -> None:
    """Apply idempotent schema migrations for pre-existing SQLite databases."""
    cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(users)").fetchall()}
    if "last_totp_step" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN last_totp_step INTEGER NOT NULL DEFAULT 0;")
    todo_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(todos)").fetchall()}
    if "recurrence_rule" not in todo_cols:
        conn.execute(
            "ALTER TABLE todos ADD COLUMN recurrence_rule TEXT NOT NULL DEFAULT '' "
            "CHECK(recurrence_rule IN ('', 'daily', 'weekdays', 'weekly', 'monthly', 'yearly', 'custom_days'));"
        )
    if "recurrence_interval" not in todo_cols:
        conn.execute(
            "ALTER TABLE todos ADD COLUMN recurrence_interval INTEGER NOT NULL DEFAULT 1 "
            "CHECK(recurrence_interval >= 1 AND recurrence_interval <= 365);"
        )


def init_db(db_path: Path) -> None:
    """Create schema, WAL mode, singleton & immutability triggers, and lock perms to 0700/0600."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect_db(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.executescript(SCHEMA_SQL)
        _migrate_schema(conn)
        conn.commit()
    finally:
        conn.close()
    _harden_db_permissions(db_path)


def get_setting(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM system_settings WHERE key = ?", (key,)).fetchone()
    return str(row["value"]) if row else default


def set_setting(conn: sqlite3.Connection, key: str, value: str, ts: str) -> None:
    conn.execute(
        """
        INSERT INTO system_settings (key, value, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (key, value, ts),
    )
    conn.commit()
