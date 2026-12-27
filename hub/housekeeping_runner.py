"""Scheduled automated housekeeping & retention runner."""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from .audit import append_audit, utc_now_iso
from .config import Settings
from .db import connect_db, get_setting, init_db
from .maintenance import get_effective_housekeeping_policy, run_full_housekeeping
from .monitor import dispatch_alert_if_needed

HOUSEKEEPING_JOB_KEY = "housekeeping"


def _record_run(conn: Any, slot: str, status: str, summary: str) -> None:
    conn.execute(
        """
        INSERT INTO scheduler_runs (job_key, last_run_slot, last_run_at, last_status, last_summary)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(job_key) DO UPDATE SET
            last_run_slot = excluded.last_run_slot,
            last_run_at = excluded.last_run_at,
            last_status = excluded.last_status,
            last_summary = excluded.last_summary
        """,
        (HOUSEKEEPING_JOB_KEY, slot, utc_now_iso(), status, summary[:240]),
    )
    conn.commit()


def _record_failed_status(conn: Any, summary: str) -> None:
    ts = utc_now_iso()
    try:
        conn.execute("BEGIN IMMEDIATE")
        for k, v in (
            ("last_housekeeping_at", ts),
            ("last_housekeeping_status", "failed"),
            ("last_housekeeping_summary", summary[:240]),
        ):
            conn.execute(
                """
                INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (k, v, ts),
            )
        conn.commit()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass


def run_scheduled_housekeeping(
    settings: Settings,
    *,
    actor: str = "housekeeping-runner",
    channel: str = "scheduler",
    slot: str = "manual",
    ignore_maintenance_mode: bool = False,
) -> dict[str, Any]:
    """Run retention prunes, integrity & audit verification, backup, and alert on failure."""
    lock_fd = -1
    lock_acquired = False
    conn = None
    try:
        settings.db_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = settings.db_path.parent / ".housekeeping.lock"
        lock_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        lock_fd = os.open(str(lock_path), lock_flags, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            lock_acquired = True
        except BlockingIOError:
            return {
                "status": "completed_with_errors",
                "skipped": True,
                "alerts": ["already_running"],
                "alert_failures": [],
                "summary": "skipped: already_running",
            }

        if not settings.db_path.is_file():
            init_db(settings.db_path)
        conn = connect_db(settings.db_path)
        if not ignore_maintenance_mode and get_setting(conn, "maintenance_mode", "false") == "true":
            summary_text = "skipped: maintenance_mode"
            append_audit(
                conn,
                actor=actor,
                channel=channel,
                action="housekeeping.run",
                target=HOUSEKEEPING_JOB_KEY,
                details={"skipped": "maintenance_mode"},
            )
            _record_run(conn, slot, "succeeded", summary_text)
            return {
                "status": "succeeded",
                "skipped": True,
                "alerts": [],
                "alert_failures": [],
                "summary": summary_text,
            }

        policy = get_effective_housekeeping_policy(conn, settings)["values"]
        res = run_full_housekeeping(
            conn,
            settings.db_path,
            settings.backup_dir,
            login_attempt_retain_days=policy["login_attempt_retain_days"],
            snapshot_retain_days=policy["snapshot_retain_days"],
            todo_archive_days=policy["todo_archive_days"],
            archived_todo_retain_days=policy["archived_todo_retain_days"],
            closed_pending_retain_days=policy["closed_pending_retain_days"],
            content_retain_days=policy["content_retain_days"],
            backup_keep_count=policy["backup_keep_count"],
            actor=actor,
            channel=channel,
        )

        alerts: list[str] = []
        alert_failures: list[str] = []

        def _try_alert(key: str, detail: str) -> None:
            alerts.append(key)
            ar = dispatch_alert_if_needed(conn, settings, f"housekeeping:{key}", detail)
            if not isinstance(ar, dict) or not ar.get("sent"):
                alert_failures.append(key)

        if not res["integrity"]["integrity_ok"]:
            _try_alert("integrity", str(res["integrity"].get("integrity_detail") or "failed"))
        if not res["audit_chain"]["valid"]:
            _try_alert("audit_chain", "SQLite audit_log hash chain verification failed")

        disk_parent = settings.db_path.parent if settings.db_path.parent.exists() else Path("/")
        free_mb = shutil.disk_usage(str(disk_parent)).free // (1024 * 1024)
        if free_mb < settings.min_free_disk_mb:
            _try_alert("disk_space", f"free_mb={free_mb} min_free_mb={settings.min_free_disk_mb}")

        if res["status"] != "ok":
            run_status = "failed"
        elif alerts or alert_failures:
            run_status = "completed_with_errors"
        else:
            run_status = "succeeded"

        _record_run(conn, slot, run_status, res["summary"])
        return {
            "status": run_status,
            "skipped": False,
            "alerts": alerts,
            "alert_failures": alert_failures,
            "summary": res["summary"],
            "housekeeping": res,
        }
    except Exception as exc:
        err_summary = f"exception: {type(exc).__name__}"
        if conn is not None:
            _record_failed_status(conn, err_summary)
            try:
                _record_run(conn, slot, "failed", err_summary)
            except Exception:
                pass
            try:
                dispatch_alert_if_needed(conn, settings, "housekeeping:exception", err_summary)
            except Exception:
                pass
        raise
    finally:
        if conn is not None:
            conn.close()
        if lock_fd >= 0:
            if lock_acquired:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(lock_fd)


def main() -> int:
    cfg = Settings.from_env()
    out = run_scheduled_housekeeping(cfg)
    print(json.dumps(out, sort_keys=True, default=str))
    return 0 if out["status"] in ("succeeded", "completed_with_errors") else 1


if __name__ == "__main__":
    sys.exit(main())
