"""Scheduled morning digest & dependency health monitor runner."""

from __future__ import annotations

import json
import sys
from typing import Any

from .aggregator import build_summary
from .audit import append_audit, utc_now_iso
from .channels.email_channel import send_email_digest
from .channels.slack import send_slack_digest
from .channels.telegram import send_telegram_digest
from .config import Settings
from .db import connect_db, get_setting, init_db
from .monitor import check_dependencies, dispatch_alert_if_needed

DIGEST_JOB_KEY = "digest"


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
        (DIGEST_JOB_KEY, slot, utc_now_iso(), status, summary[:240]),
    )
    conn.commit()


def run_morning_digest(
    settings: Settings,
    *,
    actor: str = "digest-runner",
    channel: str = "scheduler",
    slot: str = "manual",
) -> dict[str, Any]:
    """Run health checks, send configured digests, and record status in SQLite."""
    conn = None
    results: dict[str, Any] = {}
    run_status = "succeeded"
    summary_text = ""

    try:
        init_db(settings.db_path)
        conn = connect_db(settings.db_path)
        if get_setting(conn, "maintenance_mode", "false") == "true":
            summary_text = "skipped: maintenance_mode"
            append_audit(
                conn,
                actor=actor,
                channel=channel,
                action="digest.run",
                target=DIGEST_JOB_KEY,
                details={"skipped": "maintenance_mode"},
            )
            _record_run(conn, slot, "succeeded", summary_text)
            return {
                "status": "succeeded",
                "skipped": True,
                "channels": results,
                "summary": summary_text,
            }

        deps = check_dependencies(conn, settings)
        alerts_triggered: list[str] = []
        for check_name, info in deps["checks"].items():
            if not info.get("ok"):
                if check_name == "disk_space" and "free_mb" in info:
                    detail = f"free_mb={info['free_mb']} min_free_mb={info.get('min_free_mb', '?')}"
                else:
                    detail = str(info.get("detail") or info.get("down") or "degraded")
                dispatch_alert_if_needed(conn, settings, f"dep:{check_name}", detail)
                alerts_triggered.append(check_name)

        summary = build_summary(conn, settings)
        attempted = 0
        succeeded = 0

        if settings.slack_default_channel:
            attempted += 1
            res = send_slack_digest(settings, summary)
            results["slack"] = res
            if res.get("sent"):
                succeeded += 1

        if settings.telegram_allowed_chat_ids:
            attempted += 1
            res = send_telegram_digest(settings, summary)
            results["telegram"] = res
            if res.get("sent"):
                succeeded += 1

        if settings.mail_keygate_url or (settings.smtp_host and settings.email_from and settings.email_to):
            attempted += 1
            res = send_email_digest(settings, summary)
            results["email"] = res
            if res.get("sent"):
                succeeded += 1

        if attempted == 0:
            run_status = "succeeded"
            summary_text = f"health={deps['status']} channels=none"
        elif succeeded == attempted:
            run_status = "succeeded"
            summary_text = f"health={deps['status']} sent={succeeded}/{attempted}"
        elif succeeded > 0:
            run_status = "completed_with_errors"
            summary_text = f"health={deps['status']} sent={succeeded}/{attempted}"
        else:
            run_status = "failed"
            summary_text = f"health={deps['status']} sent=0/{attempted}"

        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="digest.run",
            target=DIGEST_JOB_KEY,
            details={
                "status": run_status,
                "health": deps["status"],
                "alerts": alerts_triggered,
                "channels": {k: bool(v.get("sent")) for k, v in results.items()},
            },
        )
        _record_run(conn, slot, run_status, summary_text)
        return {
            "status": run_status,
            "health": deps["status"],
            "alerts": alerts_triggered,
            "channels": results,
            "summary": summary_text,
        }
    except Exception as exc:
        if conn is not None:
            try:
                _record_run(conn, slot, "failed", f"exception: {type(exc).__name__}")
            except Exception:
                pass
        raise
    finally:
        if conn is not None:
            conn.close()


def main() -> int:
    cfg = Settings.from_env()
    out = run_morning_digest(cfg)
    print(json.dumps(out, sort_keys=True))
    return 0 if out["status"] in ("succeeded", "completed_with_errors") else 1


if __name__ == "__main__":
    sys.exit(main())
