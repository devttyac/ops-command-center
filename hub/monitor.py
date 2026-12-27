"""24/7 dependency health monitor and cooldown-deduplicated webhook alerts."""

from __future__ import annotations

import datetime as dt
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import httpx

from .aggregator import compute_host_freshness
from .audit import append_audit, utc_now_iso
from .config import Settings
from .db import get_setting
from .models import parse_utc_iso


def check_dependencies(conn: sqlite3.Connection, settings: Settings) -> dict[str, Any]:
    """Check SQLite, content dir, disk space, occ-keyproxy, and always_on hosts ONLY."""
    checks: dict[str, dict[str, Any]] = {}

    try:
        res = conn.execute("PRAGMA quick_check;").fetchone()
        ok = bool(res and str(res[0]).lower() == "ok")
        checks["sqlite"] = {"ok": ok, "detail": str(res[0]) if res else "unknown"}
    except Exception as exc:
        checks["sqlite"] = {"ok": False, "detail": type(exc).__name__}

    content_ok = settings.content_dir.is_dir() and not settings.content_dir.is_symlink()
    checks["content_dir"] = {
        "ok": content_ok,
        "detail": "readable" if content_ok else "missing or symlink",
    }

    try:
        target = settings.db_path.parent if settings.db_path.parent.exists() else Path("/")
        usage = shutil.disk_usage(str(target))
        free_mb = usage.free // (1024 * 1024)
        checks["disk_space"] = {
            "ok": free_mb >= settings.min_free_disk_mb,
            "free_mb": free_mb,
            "min_free_mb": settings.min_free_disk_mb,
        }
    except OSError:
        checks["disk_space"] = {"ok": False, "detail": "disk usage check failed"}

    try:
        with httpx.Client(timeout=2.0, trust_env=False, follow_redirects=False) as client:
            resp = client.get(f"{settings.keyproxy_url}/health")
            if resp.status_code == 200:
                checks["occ_keyproxy"] = {"ok": True, "routes": resp.json().get("routes", {})}
            else:
                checks["occ_keyproxy"] = {"ok": False, "detail": f"HTTP {resp.status_code}"}
    except Exception as exc:
        checks["occ_keyproxy"] = {"ok": False, "detail": f"unreachable ({type(exc).__name__})"}

    host_rows = [
        dict(r)
        for r in conn.execute("SELECT * FROM hosts WHERE enabled = 1 AND revoked_at IS NULL").fetchall()
    ]
    always_on_down: list[str] = []
    intermittent_offline: list[str] = []
    for hr in host_rows:
        info = compute_host_freshness(hr)
        if info["host_class"] == "always_on" and info["status"] == "down":
            always_on_down.append(info["host_id"])
        elif info["host_class"] == "intermittent" and info["status"] == "offline_cached":
            intermittent_offline.append(info["host_id"])
    checks["always_on_hosts"] = {
        "ok": len(always_on_down) == 0,
        "down": always_on_down,
        "intermittent_offline_suppressed": intermittent_offline,
    }

    overall_ok = all(c.get("ok") for c in checks.values())
    maintenance_mode = get_setting(conn, "maintenance_mode", "false") == "true"
    return {
        "status": "ok" if overall_ok else "degraded",
        "checked_at": utc_now_iso(),
        "maintenance_mode": maintenance_mode,
        "checks": checks,
    }


def dispatch_alert_if_needed(
    conn: sqlite3.Connection,
    settings: Settings,
    alert_key: str,
    message: str,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Send cooldown-deduplicated alert webhook through occ-keyproxy (respects maintenance mode)."""
    if not force and get_setting(conn, "maintenance_mode", "false") == "true":
        return {"sent": False, "reason": "maintenance_mode"}

    now_dt = dt.datetime.now(dt.timezone.utc)
    if not force:
        row = conn.execute("SELECT last_sent_at FROM alert_state WHERE alert_key = ?", (alert_key,)).fetchone()
        if row:
            last_dt = parse_utc_iso(str(row["last_sent_at"]))
            elapsed_min = (now_dt - last_dt).total_seconds() / 60.0
            if elapsed_min < settings.alert_cooldown_minutes:
                return {"sent": False, "reason": "cooldown_active", "elapsed_minutes": round(elapsed_min, 1)}

    payload = {"text": f"[Ops Command Center] {alert_key}: {message}", "alert_key": alert_key}
    sent = False
    detail = ""
    try:
        with httpx.Client(timeout=5.0, trust_env=False, follow_redirects=False) as client:
            resp = client.post(f"{settings.keyproxy_url}/v1/alerts/webhook", json=payload)
            sent = 200 <= resp.status_code < 300
            detail = f"HTTP {resp.status_code}"
    except Exception as exc:
        detail = type(exc).__name__

    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            """
            INSERT INTO alert_state (alert_key, last_sent_at, last_status, detail)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(alert_key) DO UPDATE SET
                last_sent_at = excluded.last_sent_at,
                last_status = excluded.last_status,
                detail = excluded.detail
            """,
            (alert_key, now_iso, "sent" if sent else "failed", detail),
        )
        append_audit(
            conn,
            actor="monitor",
            channel="webhook",
            action="alert.dispatch",
            target=alert_key,
            details={"sent": sent, "detail": detail, "forced": force},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"sent": sent, "detail": detail}
