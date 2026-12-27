"""Built-in timezone-aware scheduler daemon for digest, housekeeping, and RSS polling."""

from __future__ import annotations

import datetime as dt
import json
import signal
import sys
import threading
from typing import Any, Callable
from zoneinfo import ZoneInfo

from .audit import utc_now_iso
from .config import Settings
from .db import connect_db, get_setting, init_db
from .digest_runner import run_morning_digest
from .housekeeping_runner import run_scheduled_housekeeping
from .rss import poll_all_feeds

FEED_JOB_KEY = "rss_feeds"


def _get_last_slot(conn: Any, job_key: str) -> tuple[str, str]:
    row = conn.execute(
        "SELECT last_run_slot, last_run_at FROM scheduler_runs WHERE job_key = ?",
        (job_key,),
    ).fetchone()
    if not row:
        return "", ""
    return str(row["last_run_slot"] or ""), str(row["last_run_at"] or "")


def _record_slot(conn: Any, job_key: str, slot: str, status: str, summary: str) -> None:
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
        (job_key, slot, utc_now_iso(), status, summary[:240]),
    )
    conn.commit()


def _is_daily_due(local_now: dt.datetime, target_hhmm: str, last_slot: str) -> tuple[bool, str]:
    if not target_hhmm or target_hhmm == "disabled":
        return False, ""
    today_slot = local_now.strftime("%Y-%m-%d")
    if last_slot == today_slot:
        return False, today_slot
    hh, mm = (int(x) for x in target_hhmm.split(":", 1))
    if (local_now.hour, local_now.minute) >= (hh, mm):
        return True, today_slot
    return False, today_slot


def run_scheduler_tick(
    settings: Settings,
    *,
    now_utc: dt.datetime | None = None,
    digest_fn: Callable[..., dict[str, Any]] = run_morning_digest,
    housekeeping_fn: Callable[..., dict[str, Any]] = run_scheduled_housekeeping,
    feed_poll_fn: Callable[..., dict[str, Any]] = poll_all_feeds,
) -> dict[str, Any]:
    """Execute any due scheduled jobs idempotently using SQLite scheduler_runs slots."""
    init_db(settings.db_path)
    now = (now_utc or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    local_now = now.astimezone(ZoneInfo(settings.timezone))
    ran: dict[str, Any] = {}

    conn = connect_db(settings.db_path)
    try:
        maint_on = get_setting(conn, "maintenance_mode", "false") == "true"

        hk_last_slot, _ = _get_last_slot(conn, "housekeeping")
        hk_due, hk_slot = _is_daily_due(local_now, settings.housekeeping_time, hk_last_slot)
        if hk_due:
            ran["housekeeping"] = housekeeping_fn(settings, actor="scheduler", channel="scheduler", slot=hk_slot)

        dg_last_slot, _ = _get_last_slot(conn, "digest")
        dg_due, dg_slot = _is_daily_due(local_now, settings.digest_time, dg_last_slot)
        if dg_due:
            ran["digest"] = digest_fn(settings, actor="scheduler", channel="scheduler", slot=dg_slot)

        if settings.feed_poll_minutes > 0 and not maint_on:
            _, feed_last_at = _get_last_slot(conn, FEED_JOB_KEY)
            feed_due = True
            if feed_last_at:
                try:
                    last_dt = dt.datetime.fromisoformat(feed_last_at.replace("Z", "+00:00"))
                    elapsed = (now - last_dt).total_seconds()
                    feed_due = elapsed >= settings.feed_poll_minutes * 60
                except ValueError:
                    feed_due = True
            if feed_due:
                res = feed_poll_fn(conn)
                status = "succeeded" if res.get("failed", 0) == 0 else "completed_with_errors"
                summary = f"polled={res.get('polled', 0)} ok={res.get('succeeded', 0)} fail={res.get('failed', 0)}"
                _record_slot(conn, FEED_JOB_KEY, now.strftime("%Y-%m-%dT%H:%MZ"), status, summary)
                ran["rss_feeds"] = res
    finally:
        conn.close()

    return {"checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "local_time": local_now.isoformat(), "ran": ran}


def main() -> int:
    cfg = Settings.from_env()
    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    print(
        json.dumps(
            {
                "event": "scheduler_started",
                "tz": cfg.timezone,
                "digest_time": cfg.digest_time,
                "housekeeping_time": cfg.housekeeping_time,
                "feed_poll_minutes": cfg.feed_poll_minutes,
            }
        ),
        flush=True,
    )
    while not stop_event.is_set():
        try:
            out = run_scheduler_tick(cfg)
            if out["ran"]:
                print(json.dumps(out, default=str), flush=True)
        except Exception as exc:
            print(json.dumps({"event": "scheduler_error", "error": type(exc).__name__}), file=sys.stderr, flush=True)
        stop_event.wait(30.0)
    print(json.dumps({"event": "scheduler_stopped"}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
