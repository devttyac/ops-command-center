"""Admin maintenance, safe online SQLite backup (0700/0600, streaming SHA-256) & retention housekeeping."""

from __future__ import annotations

import datetime as dt
import hashlib
import math
import os
import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

from .audit import append_audit, utc_now_iso, verify_audit_chain
from .db import get_setting

_TABLES = (
    "users",
    "sessions",
    "login_attempts",
    "hosts",
    "host_snapshots",
    "todos",
    "pending_items",
    "content_items",
    "feed_sources",
    "scheduler_runs",
    "audit_log",
    "alert_state",
)

HOUSEKEEPING_POLICY_SPECS: dict[str, dict[str, Any]] = {
    "login_attempt_retain_days": {
        "db_key": "hk.login_attempt_retain_days",
        "min": 1,
        "max": 365,
        "unit": "days",
        "label": "Login attempts",
    },
    "snapshot_retain_days": {
        "db_key": "hk.snapshot_retain_days",
        "min": 1,
        "max": 3650,
        "unit": "days",
        "label": "Host snapshots",
    },
    "todo_archive_days": {
        "db_key": "hk.todo_archive_days",
        "min": 1,
        "max": 3650,
        "unit": "days",
        "label": "Completed to-dos (done)",
    },
    "archived_todo_retain_days": {
        "db_key": "hk.archived_todo_retain_days",
        "min": 1,
        "max": 3650,
        "unit": "days",
        "label": "Archived to-dos (archived)",
    },
    "closed_pending_retain_days": {
        "db_key": "hk.closed_pending_retain_days",
        "min": 1,
        "max": 3650,
        "unit": "days",
        "label": "Closed pending items (done / dismissed)",
    },
    "content_retain_days": {
        "db_key": "hk.content_retain_days",
        "min": 1,
        "max": 3650,
        "unit": "days",
        "label": "Ingested RSS / API content items",
    },
    "backup_keep_count": {
        "db_key": "hk.backup_keep_count",
        "min": 1,
        "max": 100,
        "unit": "backups",
        "label": "Online SQLite backups",
    },
}


def _min_login_attempt_retain_days(login_window_minutes: int) -> int:
    return max(1, math.ceil(max(1, int(login_window_minutes)) / 1440))


def _parse_policy_int(raw: Any, field: str, min_val: int, max_val: int) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"{field} must be an integer between {min_val} and {max_val}")
    text = str(raw).strip()
    if not text or not text.isascii() or not text.isdigit():
        raise ValueError(f"{field} must be a whole number between {min_val} and {max_val}")
    normalized = text.lstrip("0") or "0"
    if len(normalized) > len(str(max_val)):
        raise ValueError(f"{field} must be between {min_val} and {max_val}")
    val = int(normalized)
    if val < min_val or val > max_val:
        raise ValueError(f"{field} must be between {min_val} and {max_val}")
    return val


def get_effective_housekeeping_policy(conn: sqlite3.Connection, cfg: Any) -> dict[str, Any]:
    min_login_days = _min_login_attempt_retain_days(getattr(cfg, "login_window_minutes", 15))
    values: dict[str, int] = {}
    defaults: dict[str, int] = {}
    overrides: dict[str, bool] = {}
    bounds: dict[str, dict[str, int]] = {}
    for field, spec in HOUSEKEEPING_POLICY_SPECS.items():
        min_val = max(int(spec["min"]), min_login_days) if field == "login_attempt_retain_days" else int(spec["min"])
        max_val = int(spec["max"])
        default_val = max(min_val, min(max_val, int(getattr(cfg, field))))
        defaults[field] = default_val
        bounds[field] = {"min": min_val, "max": max_val}
        raw = get_setting(conn, str(spec["db_key"]), "")
        if raw != "":
            try:
                val = _parse_policy_int(raw, field, min_val, max_val)
                values[field] = val
                overrides[field] = True
                continue
            except ValueError:
                pass
        values[field] = default_val
        overrides[field] = False
    return {
        "values": values,
        "defaults": defaults,
        "overrides": overrides,
        "bounds": bounds,
        "has_overrides": any(overrides.values()),
    }


def save_housekeeping_policy(
    conn: sqlite3.Connection,
    updates: dict[str, Any],
    cfg: Any,
    *,
    actor: str = "admin",
    channel: str = "web",
) -> dict[str, int]:
    min_login_days = _min_login_attempt_retain_days(getattr(cfg, "login_window_minutes", 15))
    validated: dict[str, int] = {}
    for field, spec in HOUSEKEEPING_POLICY_SPECS.items():
        if field not in updates:
            raise ValueError(f"Missing retention field: {field}")
        min_val = max(int(spec["min"]), min_login_days) if field == "login_attempt_retain_days" else int(spec["min"])
        max_val = int(spec["max"])
        validated[field] = _parse_policy_int(updates[field], field, min_val, max_val)

    ts = utc_now_iso()
    conn.execute("BEGIN IMMEDIATE")
    try:
        before = get_effective_housekeeping_policy(conn, cfg)["values"]
        for field, val in validated.items():
            db_key = str(HOUSEKEEPING_POLICY_SPECS[field]["db_key"])
            conn.execute(
                """
                INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (db_key, str(val), ts),
            )
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.policy_update",
            target="housekeeping_policy",
            details={"before": before, "after": validated},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return validated


def reset_housekeeping_policy(
    conn: sqlite3.Connection,
    cfg: Any,
    *,
    actor: str = "admin",
    channel: str = "web",
) -> dict[str, int]:
    db_keys = tuple(str(spec["db_key"]) for spec in HOUSEKEEPING_POLICY_SPECS.values())
    placeholders = ",".join("?" for _ in db_keys)
    conn.execute("BEGIN IMMEDIATE")
    try:
        before = get_effective_housekeeping_policy(conn, cfg)["values"]
        conn.execute(f"DELETE FROM system_settings WHERE key IN ({placeholders})", db_keys)
        defaults = get_effective_housekeeping_policy(conn, cfg)["values"]
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.policy_reset",
            target="housekeeping_policy",
            details={"before": before, "after": defaults},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return defaults


def _count_prunable_login_attempts(conn: sqlite3.Connection, retain_days: int) -> int:
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=retain_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return int(conn.execute("SELECT COUNT(*) AS cnt FROM login_attempts WHERE attempted_at < ?", (cutoff,)).fetchone()["cnt"])


def _count_prunable_snapshots(conn: sqlite3.Connection, retain_days: int) -> int:
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=retain_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return int(
        conn.execute(
            """
            SELECT COUNT(*) AS cnt FROM host_snapshots hs
            WHERE hs.collected_at < ?
              AND hs.id NOT IN (
                  SELECT hs2.id FROM host_snapshots hs2
                  JOIN (
                      SELECT host_id, MAX(sequence_no) AS max_seq
                      FROM host_snapshots GROUP BY host_id
                  ) m ON hs2.host_id = m.host_id AND hs2.sequence_no = m.max_seq
              )
            """,
            (cutoff,),
        ).fetchone()["cnt"]
    )


def _count_archivable_todos(conn: sqlite3.Connection, older_than_days: int) -> int:
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=older_than_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return int(
        conn.execute(
            "SELECT COUNT(*) AS cnt FROM todos WHERE status = 'done' AND COALESCE(completed_at, updated_at) < ?",
            (cutoff,),
        ).fetchone()["cnt"]
    )


def _count_prunable_archived_todos(conn: sqlite3.Connection, retain_days: int) -> int:
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=retain_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return int(
        conn.execute(
            "SELECT COUNT(*) AS cnt FROM todos WHERE status = 'archived' AND COALESCE(updated_at, completed_at, created_at) < ?",
            (cutoff,),
        ).fetchone()["cnt"]
    )


def _count_prunable_closed_pending(conn: sqlite3.Connection, retain_days: int) -> int:
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=retain_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return int(
        conn.execute(
            "SELECT COUNT(*) AS cnt FROM pending_items WHERE status IN ('done', 'dismissed') AND updated_at < ?",
            (cutoff,),
        ).fetchone()["cnt"]
    )


def _count_prunable_content_items(conn: sqlite3.Connection, retain_days: int) -> int:
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=retain_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return int(
        conn.execute(
            "SELECT COUNT(*) AS cnt FROM content_items WHERE published_at < ?",
            (cutoff,),
        ).fetchone()["cnt"]
    )


def _sha256_file_streaming(path: Path, chunk_size: int = 65536) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _backup_sort_key(path: Path) -> tuple[str, int]:
    stem = path.stem.removeprefix("ops_command_center-")
    if "-" in stem:
        stamp, raw_suffix = stem.split("-", 1)
        try:
            return (stamp, int(raw_suffix))
        except ValueError:
            return (stamp, 0)
    return (stem, 0)


def get_maintenance_overview(
    conn: sqlite3.Connection,
    db_path: Path,
    backup_dir: Path,
    *,
    login_attempt_retain_days: int = 7,
    snapshot_retain_days: int = 30,
    todo_archive_days: int = 30,
    archived_todo_retain_days: int = 90,
    closed_pending_retain_days: int = 60,
    content_retain_days: int = 90,
    backup_keep_count: int = 10,
) -> dict[str, Any]:
    db_bytes = db_path.stat().st_size if db_path.is_file() else 0
    wal_path = Path(f"{db_path}-wal")
    wal_bytes = wal_path.stat().st_size if wal_path.is_file() else 0

    row_counts = {
        tbl: int(conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()["cnt"])
        for tbl in _TABLES
    }
    now_iso = utc_now_iso()
    expired_sessions = int(
        conn.execute("SELECT COUNT(*) AS cnt FROM sessions WHERE expires_at <= ?", (now_iso,)).fetchone()["cnt"]
    )
    disk = shutil.disk_usage(str(db_path.parent if db_path.parent.exists() else Path("/")))
    backups = (
        sorted(
            (p for p in backup_dir.glob("ops_command_center-*.db") if p.is_file() and not p.is_symlink()),
            key=_backup_sort_key,
            reverse=True,
        )
        if backup_dir.is_dir() and not backup_dir.is_symlink()
        else []
    )

    return {
        "db_path": str(db_path),
        "db_size_kb": round(db_bytes / 1024, 1),
        "wal_size_kb": round(wal_bytes / 1024, 1),
        "row_counts": row_counts,
        "expired_sessions": expired_sessions,
        "prunable_login_attempts": _count_prunable_login_attempts(conn, login_attempt_retain_days),
        "login_attempt_retain_days": login_attempt_retain_days,
        "prunable_snapshots": _count_prunable_snapshots(conn, snapshot_retain_days),
        "snapshot_retain_days": snapshot_retain_days,
        "archivable_todos": _count_archivable_todos(conn, todo_archive_days),
        "todo_archive_days": todo_archive_days,
        "prunable_archived_todos": _count_prunable_archived_todos(conn, archived_todo_retain_days),
        "archived_todo_retain_days": archived_todo_retain_days,
        "prunable_closed_pending": _count_prunable_closed_pending(conn, closed_pending_retain_days),
        "closed_pending_retain_days": closed_pending_retain_days,
        "prunable_content_items": _count_prunable_content_items(conn, content_retain_days),
        "content_retain_days": content_retain_days,
        "backup_keep_count": backup_keep_count,
        "disk_free_mb": disk.free // (1024 * 1024),
        "disk_total_mb": disk.total // (1024 * 1024),
        "maintenance_mode": get_setting(conn, "maintenance_mode", "false") == "true",
        "last_backup_file": get_setting(conn, "last_backup_file", ""),
        "last_backup_sha256": get_setting(conn, "last_backup_sha256", ""),
        "last_backup_at": get_setting(conn, "last_backup_at", ""),
        "last_housekeeping_at": get_setting(conn, "last_housekeeping_at", ""),
        "last_housekeeping_status": get_setting(conn, "last_housekeeping_status", ""),
        "last_housekeeping_summary": get_setting(conn, "last_housekeeping_summary", ""),
        "backup_count": len(backups),
        "audit_chain": verify_audit_chain(conn),
    }


def run_online_backup(
    conn: sqlite3.Connection,
    db_path: Path,
    backup_dir: Path,
    *,
    keep: int = 10,
    actor: str = "admin",
    channel: str = "web",
) -> dict[str, Any]:
    """Perform an atomic, symlink-safe, 0600 SQLite online backup with streaming SHA-256 & rotation."""
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1:
        raise ValueError("keep must be an integer >= 1")
    if backup_dir.is_symlink():
        raise ValueError(f"Refusing symlinked backup directory: {backup_dir}")
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)

    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = backup_dir / f"ops_command_center-{stamp}.db"
    suffix = 1
    while os.path.lexists(dest):
        dest = backup_dir / f"ops_command_center-{stamp}-{suffix}.db"
        suffix += 1

    fd, tmp_name = tempfile.mkstemp(prefix=".occ-bak-", suffix=".db", dir=str(backup_dir))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        src_conn = sqlite3.connect(str(db_path), timeout=5.0)
        dst_conn = sqlite3.connect(str(tmp_path), timeout=5.0)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        digest = _sha256_file_streaming(tmp_path)
        os.replace(tmp_path, dest)
        os.chmod(dest, 0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    ts = utc_now_iso()
    conn.execute("BEGIN IMMEDIATE")
    try:
        for k, v in (
            ("last_backup_file", dest.name),
            ("last_backup_sha256", digest),
            ("last_backup_at", ts),
        ):
            conn.execute(
                """
                INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (k, v, ts),
            )
        existing = sorted(
            (p for p in backup_dir.glob("ops_command_center-*.db") if p.is_file() and not p.is_symlink()),
            key=_backup_sort_key,
            reverse=True,
        )
        stale_paths = list(existing[keep:])
        removed = [stale.name for stale in stale_paths]

        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.backup",
            target=dest.name,
            details={"sha256": digest, "rotated_removed": len(removed)},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise

    for stale in stale_paths:
        stale.unlink(missing_ok=True)

    return {"backup_file": dest.name, "sha256": digest, "rotated_removed": removed}


def prune_expired_sessions(
    conn: sqlite3.Connection,
    *,
    login_attempt_retain_days: int = 7,
    actor: str = "admin",
    channel: str = "web",
) -> int:
    if isinstance(login_attempt_retain_days, bool) or login_attempt_retain_days < 1:
        raise ValueError("login_attempt_retain_days must be >= 1")
    now_iso = utc_now_iso()
    cutoff_attempts = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=login_attempt_retain_days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_iso,))
        deleted = int(cur.rowcount or 0)
        att_cur = conn.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (cutoff_attempts,))
        attempts_deleted = int(att_cur.rowcount or 0)
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.prune_sessions",
            target="sessions",
            details={
                "deleted": deleted,
                "old_login_attempts_deleted": attempts_deleted,
                "login_attempt_retain_days": login_attempt_retain_days,
            },
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return deleted


def prune_old_snapshots(
    conn: sqlite3.Connection,
    *,
    retain_days: int = 30,
    dry_run: bool = False,
    actor: str = "admin",
    channel: str = "web",
) -> dict[str, Any]:
    if isinstance(retain_days, bool) or not isinstance(retain_days, int) or retain_days < 1:
        raise ValueError("retain_days must be an integer >= 1")
    count = _count_prunable_snapshots(conn, retain_days)
    if dry_run:
        return {"dry_run": True, "prunable": count, "deleted": 0, "retain_days": retain_days}

    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=retain_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            """
            DELETE FROM host_snapshots
            WHERE collected_at < ?
              AND id NOT IN (
                  SELECT hs2.id FROM host_snapshots hs2
                  JOIN (
                      SELECT host_id, MAX(sequence_no) AS max_seq
                      FROM host_snapshots GROUP BY host_id
                  ) m ON hs2.host_id = m.host_id AND hs2.sequence_no = m.max_seq
              )
            """,
            (cutoff,),
        )
        deleted = int(cur.rowcount or 0)
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.prune_snapshots",
            target="host_snapshots",
            details={"deleted": deleted, "retain_days": retain_days},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"dry_run": False, "prunable": count, "deleted": deleted, "retain_days": retain_days}


def archive_completed_todos(
    conn: sqlite3.Connection,
    *,
    older_than_days: int = 30,
    dry_run: bool = False,
    actor: str = "admin",
    channel: str = "web",
) -> dict[str, Any]:
    if isinstance(older_than_days, bool) or not isinstance(older_than_days, int) or older_than_days < 1:
        raise ValueError("older_than_days must be an integer >= 1")
    count = _count_archivable_todos(conn, older_than_days)
    if dry_run:
        return {"dry_run": True, "archivable": count, "archived": 0, "older_than_days": older_than_days}

    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=older_than_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            """
            UPDATE todos
            SET status = 'archived', version = version + 1, updated_at = ?
            WHERE status = 'done' AND COALESCE(completed_at, updated_at) < ?
            """,
            (utc_now_iso(), cutoff),
        )
        archived = int(cur.rowcount or 0)
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.archive_todos",
            target="todos",
            details={"archived": archived, "older_than_days": older_than_days},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"dry_run": False, "archivable": count, "archived": archived, "older_than_days": older_than_days}


def prune_archived_todos(
    conn: sqlite3.Connection,
    *,
    retain_days: int = 90,
    dry_run: bool = False,
    actor: str = "admin",
    channel: str = "web",
) -> dict[str, Any]:
    if isinstance(retain_days, bool) or not isinstance(retain_days, int) or retain_days < 1:
        raise ValueError("retain_days must be an integer >= 1")
    count = _count_prunable_archived_todos(conn, retain_days)
    if dry_run:
        return {"dry_run": True, "prunable": count, "deleted": 0, "retain_days": retain_days}

    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=retain_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            "DELETE FROM todos WHERE status = 'archived' AND COALESCE(updated_at, completed_at, created_at) < ?",
            (cutoff,),
        )
        deleted = int(cur.rowcount or 0)
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.prune_archived_todos",
            target="todos",
            details={"deleted": deleted, "retain_days": retain_days},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"dry_run": False, "prunable": count, "deleted": deleted, "retain_days": retain_days}


def prune_closed_pending_items(
    conn: sqlite3.Connection,
    *,
    retain_days: int = 60,
    dry_run: bool = False,
    actor: str = "admin",
    channel: str = "web",
) -> dict[str, Any]:
    if isinstance(retain_days, bool) or not isinstance(retain_days, int) or retain_days < 1:
        raise ValueError("retain_days must be an integer >= 1")
    count = _count_prunable_closed_pending(conn, retain_days)
    if dry_run:
        return {"dry_run": True, "prunable": count, "deleted": 0, "retain_days": retain_days}

    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=retain_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            "DELETE FROM pending_items WHERE status IN ('done', 'dismissed') AND updated_at < ?",
            (cutoff,),
        )
        deleted = int(cur.rowcount or 0)
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.prune_closed_pending",
            target="pending_items",
            details={"deleted": deleted, "retain_days": retain_days},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"dry_run": False, "prunable": count, "deleted": deleted, "retain_days": retain_days}


def prune_old_content_items(
    conn: sqlite3.Connection,
    *,
    retain_days: int = 90,
    dry_run: bool = False,
    actor: str = "admin",
    channel: str = "web",
) -> dict[str, Any]:
    """Delete SQLite RSS/API content_items older than retain_days (never touches mounted Markdown files)."""
    if isinstance(retain_days, bool) or not isinstance(retain_days, int) or retain_days < 1:
        raise ValueError("retain_days must be an integer >= 1")
    count = _count_prunable_content_items(conn, retain_days)
    if dry_run:
        return {"dry_run": True, "prunable": count, "deleted": 0, "retain_days": retain_days}

    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=retain_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute("DELETE FROM content_items WHERE published_at < ?", (cutoff,))
        deleted = int(cur.rowcount or 0)
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.prune_content_items",
            target="content_items",
            details={"deleted": deleted, "retain_days": retain_days},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"dry_run": False, "prunable": count, "deleted": deleted, "retain_days": retain_days}


def run_full_housekeeping(
    conn: sqlite3.Connection,
    db_path: Path,
    backup_dir: Path,
    *,
    login_attempt_retain_days: int = 7,
    snapshot_retain_days: int = 30,
    todo_archive_days: int = 30,
    archived_todo_retain_days: int = 90,
    closed_pending_retain_days: int = 60,
    content_retain_days: int = 90,
    backup_keep_count: int = 10,
    actor: str = "housekeeping-runner",
    channel: str = "scheduler",
) -> dict[str, Any]:
    """Verify integrity & audit chain BEFORE pruning/rotating backups so healthy backups are never lost."""
    integrity = run_integrity_and_checkpoint(conn, actor=actor, channel=channel)
    audit_chain = verify_audit_chain(conn)
    precheck_ok = bool(integrity["integrity_ok"]) and bool(audit_chain["valid"])

    sessions_deleted = 0
    snaps_deleted = 0
    todos_archived = 0
    archived_deleted = 0
    pending_deleted = 0
    content_deleted = 0
    backup: dict[str, Any] = {"backup_file": "", "sha256": "", "rotated_removed": []}

    if precheck_ok:
        sessions_deleted = prune_expired_sessions(
            conn,
            login_attempt_retain_days=login_attempt_retain_days,
            actor=actor,
            channel=channel,
        )
        snaps_deleted = int(prune_old_snapshots(conn, retain_days=snapshot_retain_days, actor=actor, channel=channel)["deleted"])
        todos_archived = int(archive_completed_todos(conn, older_than_days=todo_archive_days, actor=actor, channel=channel)["archived"])
        archived_deleted = int(prune_archived_todos(conn, retain_days=archived_todo_retain_days, actor=actor, channel=channel)["deleted"])
        pending_deleted = int(prune_closed_pending_items(conn, retain_days=closed_pending_retain_days, actor=actor, channel=channel)["deleted"])
        content_deleted = int(prune_old_content_items(conn, retain_days=content_retain_days, actor=actor, channel=channel)["deleted"])
        backup = run_online_backup(conn, db_path, backup_dir, keep=backup_keep_count, actor=actor, channel=channel)
        audit_chain = verify_audit_chain(conn)

    overall_ok = precheck_ok and bool(audit_chain["valid"])
    status_str = "ok" if overall_ok else "degraded"
    summary_text = (
        f"sessions={sessions_deleted} snaps={snaps_deleted} "
        f"archived={todos_archived} arch_del={archived_deleted} "
        f"pend_del={pending_deleted} content_del={content_deleted} "
        f"rotated={len(backup['rotated_removed'])} "
        f"integrity={'ok' if integrity['integrity_ok'] else 'fail'} "
        f"audit={'ok' if audit_chain['valid'] else 'fail'}"
    )
    if not precheck_ok:
        summary_text = f"skipped_prunes_and_backup {summary_text}"
    ts = utc_now_iso()
    conn.execute("BEGIN IMMEDIATE")
    try:
        for k, v in (
            ("last_housekeeping_at", ts),
            ("last_housekeeping_status", status_str),
            ("last_housekeeping_summary", summary_text),
        ):
            conn.execute(
                """
                INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (k, v, ts),
            )
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.housekeeping_run",
            target="ops_command_center",
            details={
                "status": status_str,
                "precheck_ok": precheck_ok,
                "sessions_deleted": sessions_deleted,
                "snapshots_deleted": snaps_deleted,
                "todos_archived": todos_archived,
                "archived_todos_deleted": archived_deleted,
                "closed_pending_deleted": pending_deleted,
                "content_deleted": content_deleted,
                "backup_file": backup["backup_file"],
                "rotated_removed": len(backup["rotated_removed"]),
                "integrity_ok": integrity["integrity_ok"],
                "audit_valid": audit_chain["valid"],
            },
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise

    return {
        "status": status_str,
        "ran_at": ts,
        "summary": summary_text,
        "precheck_ok": precheck_ok,
        "sessions_deleted": sessions_deleted,
        "snapshots_deleted": snaps_deleted,
        "todos_archived": todos_archived,
        "archived_todos_deleted": archived_deleted,
        "closed_pending_deleted": pending_deleted,
        "content_deleted": content_deleted,
        "integrity": integrity,
        "audit_chain": audit_chain,
        "backup": backup,
    }


def run_integrity_and_checkpoint(
    conn: sqlite3.Connection, *, actor: str = "admin", channel: str = "web"
) -> dict[str, Any]:
    wal_res = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
    int_rows = conn.execute("PRAGMA integrity_check;").fetchall()
    first = str(int_rows[0][0]) if int_rows else "unknown"
    ok = len(int_rows) == 1 and first.lower() == "ok"
    detail = first if ok else "; ".join(str(r[0]) for r in int_rows[:5])[:240]
    result = {
        "integrity_ok": ok,
        "integrity_detail": detail,
        "wal_checkpoint": list(wal_res) if wal_res else [],
    }
    append_audit(
        conn,
        actor=actor,
        channel=channel,
        action="maintenance.integrity_check",
        target="sqlite",
        details=result,
    )
    return result


def toggle_maintenance_mode(
    conn: sqlite3.Connection, enabled: bool, *, actor: str = "admin", channel: str = "web"
) -> bool:
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            """
            INSERT INTO system_settings (key, value, updated_at) VALUES ('maintenance_mode', ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """,
            ("true" if enabled else "false", utc_now_iso()),
        )
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.mode_toggle",
            target="maintenance_mode",
            details={"enabled": enabled},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return enabled


def reset_alert_cooldowns(
    conn: sqlite3.Connection, *, actor: str = "admin", channel: str = "web"
) -> int:
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute("DELETE FROM alert_state")
        count = int(cur.rowcount or 0)
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="maintenance.reset_alert_cooldowns",
            target="alert_state",
            details={"cleared": count},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return count


MANAGED_SERVICES: dict[str, dict[str, Any]] = {
    "hub": {
        "label": "Ops Hub",
        "unit": "ops-hub",
        "description": "Web PWA, API & host ingest server (self-restarts cleanly via SIGTERM)",
        "status_only": False,
        "self_restart": True,
    },
    "keyproxy": {
        "label": "OCC Keyproxy",
        "unit": "occ-keyproxy",
        "description": "Loopback proxy holding Slack, Telegram & alert webhook secrets",
        "status_only": True,
        "self_restart": False,
    },
    "scheduler": {
        "label": "Built-in Scheduler",
        "unit": "occ-scheduler",
        "description": "Runs daily digest, housekeeping & RSS feed polling on OCC_TZ",
        "status_only": True,
        "self_restart": False,
    },
}


def get_managed_services_status() -> list[dict[str, Any]]:
    """Return status cards for Docker-managed components (no host systemd coupling)."""
    return [
        {
            "key": key,
            "label": spec["label"],
            "unit": spec["unit"],
            "description": spec["description"],
            "state": "active" if key == "hub" else "compose-managed",
            "is_active": key == "hub",
            "status_only": bool(spec["status_only"]),
            "self_restart": bool(spec["self_restart"]),
        }
        for key, spec in MANAGED_SERVICES.items()
    ]


def restart_managed_service(
    conn: sqlite3.Connection,
    service_key: str,
    *,
    actor: str = "admin",
    channel: str = "web",
) -> dict[str, Any]:
    """Allow clean self-restart of ops-hub; reject status-only/unknown keys."""
    spec = MANAGED_SERVICES.get(service_key)
    if spec is None or spec.get("status_only"):
        raise ValueError(f"Service '{service_key}' is not restartable")

    unit = str(spec["unit"])
    append_audit(
        conn,
        actor=actor,
        channel=channel,
        action="service.restart_requested",
        target=unit,
        details={"service_key": service_key, "self_restart": True},
    )
    return {"ok": True, "service_key": service_key, "unit": unit, "self_restart": True}
