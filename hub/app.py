"""FastAPI application for Ops Command Center (hardened across NFR 1-11)."""

from __future__ import annotations

import asyncio
import binascii
import datetime as dt
import hmac
import json
import os
import re
import signal
import sqlite3
import threading
import time
import urllib.parse
from collections import deque
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Form, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from .aggregator import build_summary, refresh_on_demand
from .audit import append_audit, iter_audit_jsonl, utc_now_iso, verify_audit_chain
from .auth import (
    SESSION_COOKIE_NAME,
    consume_recovery_code,
    create_session,
    decrypt_secret,
    destroy_session,
    dummy_verify_password,
    encrypt_secret,
    generate_recovery_codes,
    generate_totp_secret,
    hash_password,
    hash_recovery_code,
    is_login_rate_limited,
    load_active_session,
    normalize_recovery_code,
    record_login_attempt,
    sign_session_cookie,
    totp_uri,
    verify_csrf,
    verify_password,
    verify_session_cookie,
    verify_totp_step,
)
from .channels.base import _clean_line, format_plain_digest
from .channels.slack import is_slack_actor_allowed, verify_slack_signature
from .channels.telegram import verify_telegram_webhook
from .config import Settings
from .db import connect_db, get_setting, init_db
from .digest_runner import run_morning_digest
from .housekeeping_runner import run_scheduled_housekeeping
from .ingest import IngestError, authenticate_host, enroll_host, ingest_snapshot, revoke_host, rotate_host_key
from .maintenance import (
    archive_completed_todos,
    get_effective_housekeeping_policy,
    get_maintenance_overview,
    get_managed_services_status,
    prune_expired_sessions,
    prune_old_snapshots,
    reset_alert_cooldowns,
    reset_housekeeping_policy,
    restart_managed_service,
    run_integrity_and_checkpoint,
    run_online_backup,
    save_housekeeping_policy,
    toggle_maintenance_mode,
)
from .models import (
    MAX_CONTENT_PUSH_BYTES,
    MAX_INGEST_BYTES,
    ContentPushBatchIn,
    FeedSourceCreateIn,
    HostEnrollIn,
    HostSnapshotIn,
    TodoCreateIn,
    compute_next_due_date,
    format_display_date,
    format_recurrence_label,
    sanitize_text,
)
from .monitor import check_dependencies, dispatch_alert_if_needed
from .qr import qr_svg_data_uri
from .content import _safe_external_https_url, upsert_content_items
from .rss import poll_all_feeds, poll_feed

_BASE_DIR = Path(__file__).resolve().parent
_MAX_WEBHOOK_BYTES = 64 * 1024
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+$")
_ADMIN_USER_RE = re.compile(r"^[a-z0-9._-]{1,48}$")

# Allowlisted server-side flash codes (R1-01: never reflect arbitrary query-string text)
_NOTICE_MESSAGES: dict[str, str] = {
    "todo_added": "To-do added.",
    "todo_done": "Marked done.",
    "todo_done_recurred": "Marked done — next recurring reminder created.",
    "recurrence_stopped": "Repeat stopped on this reminder.",
    "todo_snoozed": "Snoozed 1 day.",
    "pending_done": "Pending item marked done.",
    "pending_snoozed": "Pending item snoozed 1 day.",
    "pending_dismissed": "Pending item dismissed.",
    "refreshed": "Summary refreshed.",
    "refreshed_partial": "Summary refreshed, but one or more polled hosts were unreachable or returned an error.",
    "host_revoked": "Host revoked.",
    "maint_on": "Maintenance mode ON.",
    "maint_off": "Maintenance mode OFF.",
    "backup_saved": "Online SQLite backup saved.",
    "sessions_pruned": "Expired sessions pruned.",
    "snapshots_pruned": "Old snapshots pruned (latest per host kept).",
    "todos_archived": "Completed to-dos archived.",
    "integrity_ok": "SQLite integrity check OK.",
    "alerts_reset": "Alert cooldowns cleared.",
    "alert_sent": "Test alert sent.",
    "mfa_verified": "Authenticator code verified — your MFA app is synced.",
    "digest_ran": "Morning digest run completed.",
    "housekeeping_ran": "Full housekeeping completed (pruned, checked, and backed up).",
    "policy_saved": "Retention & housekeeping policy saved (applies to manual and scheduled runs).",
    "policy_reset": "Retention & housekeeping policy reset to defaults.",
    "service_restarted": "Service restarted.",
    "hub_restarting": "Ops Command Center is restarting — wait 3 seconds and reload.",
    "feed_added": "RSS/Atom feed added.",
    "feed_deleted": "Feed removed.",
    "feed_toggled": "Feed status updated.",
    "feed_polled": "Feed poll completed.",
}
_ERROR_MESSAGES: dict[str, str] = {
    "invalid_todo": "Invalid to-do input — check the title and use DD-MM-YYYY for due dates.",
    "todo_conflict": "Conflict: to-do was updated elsewhere.",
    "pending_not_found": "Pending item not found.",
    "host_not_found": "Host not found.",
    "integrity_failed": "SQLite integrity check FAILED — inspect server logs.",
    "alert_failed": "Test alert failed — check occ-keyproxy health and logs.",
    "mfa_verify_failed": "Authenticator code did not match. Check time sync or re-pair below.",
    "bad_password": "Current password was incorrect.",
    "service_restart_denied": "Restart denied — install the optional Polkit rule on the VPS or restart via SSH.",
    "service_unknown": "Service is unknown or status-only and cannot be restarted from the Web UI.",
    "digest_failed": "Morning digest failed — check channel configuration and logs.",
    "housekeeping_failed": "Housekeeping reported an integrity, audit-chain, or backup error — check server logs.",
    "policy_invalid": "Invalid retention value — enter whole numbers within each allowed range.",
    "mfa_rate_limited": "Too many MFA attempts — wait 15 minutes and try again.",
    "feed_invalid": "Invalid feed — enter a name and a valid public HTTPS RSS/Atom URL.",
    "feed_duplicate": "That feed URL is already configured.",
    "feed_not_found": "Feed not found.",
    "feed_poll_error": "Feed poll failed — check the feed URL and error status below.",
}


def _has_any_user(conn: sqlite3.Connection) -> bool:
    row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
    return int(row["cnt"]) > 0


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _safe_sanitize(raw: str, max_len: int = 200) -> str:
    try:
        return sanitize_text(raw, max_len)
    except ValueError:
        return ""


def _page_url(base_path: str, params: dict[str, str | int | None]) -> str:
    """Build a relative URL preserving only non-empty string or int query parameters."""
    clean: dict[str, str | int] = {}
    for k, v in params.items():
        if isinstance(v, bool) or v is None:
            continue
        if isinstance(v, int):
            clean[k] = v
        else:
            s = str(v).strip()
            if s:
                clean[k] = s
    if not clean:
        return base_path
    return f"{base_path}?{urllib.parse.urlencode(clean)}"


def _extract_sections_text(sections: Any, max_chars: int = 4000) -> str:
    """Flatten structured sections into bounded plain text for filtering/search."""
    if not isinstance(sections, list):
        return ""
    parts: list[str] = []
    total = 0
    for sec in sections:
        if not isinstance(sec, dict):
            continue
        heading = sec.get("heading")
        if isinstance(heading, str) and heading:
            parts.append(heading)
            total += len(heading) + 1
        blocks = sec.get("blocks")
        if isinstance(blocks, list):
            for blk in blocks:
                if not isinstance(blk, dict):
                    continue
                if blk.get("type") == "ul" and isinstance(blk.get("items"), list):
                    for item in blk["items"]:
                        if isinstance(item, str) and item:
                            parts.append(item)
                            total += len(item) + 1
                            if total >= max_chars:
                                break
                else:
                    text = blk.get("text")
                    if isinstance(text, str) and text:
                        parts.append(text)
                        total += len(text) + 1
                if total >= max_chars:
                    break
        if total >= max_chars:
            break
    joined = " ".join(parts)
    return joined[:max_chars]


def _matches_query(q_lower: str, *fields: Any) -> bool:
    """Case-insensitive substring match across strings and flat lists of strings."""
    if not q_lower:
        return True
    for field in fields:
        if isinstance(field, str):
            if q_lower in field.lower():
                return True
        elif isinstance(field, list):
            for item in field:
                if isinstance(item, str) and q_lower in item.lower():
                    return True
    return False


def _paginate(
    entries: list[Any],
    page_raw: str | None,
    per_page: int = 6,
    *,
    base_path: str = "",
    page_param: str = "page",
    extra_params: dict[str, str | int | None] | None = None,
) -> dict[str, Any]:
    per_page = max(1, per_page)
    raw = str(page_raw or "").strip()
    total = len(entries)
    total_pages = max(1, (total + per_page - 1) // per_page)
    if re.fullmatch(r"[0-9]+", raw):
        norm = raw.lstrip("0") or "0"
        parsed = total_pages if len(norm) > 6 else int(norm)
    else:
        parsed = 1
    page = max(1, min(parsed, total_pages))
    start = (page - 1) * per_page
    page_entries = entries[start : start + per_page]
    if total_pages <= 9:
        pages: list[int | None] = list(range(1, total_pages + 1))
    else:
        pages = [1]
        if page > 3:
            pages.append(None)
        for p in range(max(2, page - 1), min(total_pages, page + 2)):
            if p not in pages:
                pages.append(p)
        if page < total_pages - 2:
            pages.append(None)
        if total_pages not in pages:
            pages.append(total_pages)
    base_extra = dict(extra_params or {})
    prev_page = page - 1 if page > 1 else None
    next_page = page + 1 if page < total_pages else None
    prev_url = _page_url(base_path, {**base_extra, page_param: prev_page}) if (base_path and prev_page is not None) else ""
    next_url = _page_url(base_path, {**base_extra, page_param: next_page}) if (base_path and next_page is not None) else ""
    page_links = [
        {
            "num": p,
            "url": _page_url(base_path, {**base_extra, page_param: p}) if (base_path and p is not None) else "",
        }
        for p in pages
    ]
    return {
        "entries": page_entries,
        "page": page,
        "per_page": per_page,
        "total": total,
        "total_pages": total_pages,
        "has_prev": page > 1,
        "has_next": page < total_pages,
        "prev_page": prev_page,
        "next_page": next_page,
        "prev_url": prev_url,
        "next_url": next_url,
        "page_links": page_links,
        "pages": pages,
        "start_idx": (start + 1) if total else 0,
        "end_idx": min(start + per_page, total),
    }


def _safe_return_to(raw: str, allowed: frozenset[str], default: str = "/") -> str:
    """Allowlist local redirect targets to prevent open redirects."""
    candidate = (raw or "").strip()
    return candidate if candidate in allowed else default


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    """Stream request body enforcing a hard byte cap before buffering fully into RAM."""
    cl = request.headers.get("content-length")
    if cl is not None:
        try:
            if int(cl) > max_bytes:
                raise HTTPException(status_code=413, detail="Request body too large")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid Content-Length")
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise HTTPException(status_code=413, detail="Request body too large")
    return bytes(buf)


def _create_todo(
    conn: sqlite3.Connection,
    spec: TodoCreateIn,
    *,
    actor: str,
    channel: str,
) -> dict[str, Any]:
    now = utc_now_iso()
    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute(
            """
            INSERT INTO todos (
                title, notes, status, priority, due_at, workspace, source_host, source_session,
                version, recurrence_rule, recurrence_interval, created_at, updated_at
            )
            VALUES (?, ?, 'open', ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
            """,
            (
                spec.title,
                spec.notes,
                spec.priority,
                spec.due_at or None,
                spec.workspace or None,
                spec.source_host or None,
                spec.source_session or None,
                spec.recurrence_rule,
                spec.recurrence_interval,
                now,
                now,
            ),
        )
        tid = int(cur.lastrowid or 0)
        audit_details: dict[str, Any] = {
            "title": spec.title,
            "priority": spec.priority,
            "recurrence_rule": spec.recurrence_rule,
        }
        if spec.recurrence_rule == "custom_days":
            audit_details["recurrence_interval"] = spec.recurrence_interval
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="todo.create",
            target=f"todo:{tid}",
            details=audit_details,
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return dict(conn.execute("SELECT * FROM todos WHERE id = ?", (tid,)).fetchone())


def _mutate_todo_status_detail(
    conn: sqlite3.Connection,
    todo_id: int,
    new_status: str,
    *,
    expected_version: int | None,
    actor: str,
    channel: str,
) -> tuple[bool, int | None]:
    if new_status not in ("open", "done", "snoozed"):
        return False, None
    now = utc_now_iso()
    completed_at = now if new_status == "done" else None
    snoozed_until = (
        (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        if new_status == "snoozed"
        else None
    )
    spawned_id: int | None = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        if expected_version is not None:
            row = conn.execute(
                "SELECT * FROM todos WHERE id = ? AND version = ? AND status != 'archived'",
                (todo_id, expected_version),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM todos WHERE id = ? AND status != 'archived'",
                (todo_id,),
            ).fetchone()
        if row is None:
            conn.commit()
            return False, None
        prev_status = str(row["status"])
        cur = conn.execute(
            """
            UPDATE todos
            SET status = ?, completed_at = ?, snoozed_until = ?, version = version + 1, updated_at = ?
            WHERE id = ? AND version = ? AND status != 'archived'
            """,
            (new_status, completed_at, snoozed_until, now, todo_id, int(row["version"])),
        )
        ok = cur.rowcount == 1
        if ok:
            append_audit(
                conn,
                actor=actor,
                channel=channel,
                action=f"todo.{new_status}",
                target=f"todo:{todo_id}",
                details={"expected_version": expected_version},
                commit=False,
            )
            rule = str(row["recurrence_rule"] or "").strip()
            interval = int(row["recurrence_interval"] or 1)
            if new_status == "done" and prev_status != "done" and rule:
                next_due = compute_next_due_date(row["due_at"], rule, interval)
                ins = conn.execute(
                    """
                    INSERT INTO todos (
                        title, notes, status, priority, due_at, workspace, source_host, source_session,
                        version, recurrence_rule, recurrence_interval, created_at, updated_at
                    )
                    VALUES (?, ?, 'open', ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                    """,
                    (
                        str(row["title"]),
                        str(row["notes"] or ""),
                        str(row["priority"]),
                        next_due,
                        row["workspace"],
                        row["source_host"],
                        row["source_session"],
                        rule,
                        interval,
                        now,
                        now,
                    ),
                )
                spawned_id = int(ins.lastrowid or 0)
                append_audit(
                    conn,
                    actor=actor,
                    channel=channel,
                    action="todo.recurrence_spawned",
                    target=f"todo:{spawned_id}",
                    details={
                        "parent_id": todo_id,
                        "due_at": next_due,
                        "recurrence_rule": rule,
                        "recurrence_interval": interval,
                    },
                    commit=False,
                )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return ok, spawned_id


def _mutate_todo_status(
    conn: sqlite3.Connection,
    todo_id: int,
    new_status: str,
    *,
    expected_version: int | None,
    actor: str,
    channel: str,
) -> bool:
    ok, _ = _mutate_todo_status_detail(
        conn,
        todo_id,
        new_status,
        expected_version=expected_version,
        actor=actor,
        channel=channel,
    )
    return ok


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    init_db(cfg.db_path)

    app = FastAPI(title="Ops Command Center", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = cfg
    app.mount("/static", StaticFiles(directory=str(_BASE_DIR / "static")), name="static")
    templates = Jinja2Templates(directory=str(_BASE_DIR / "templates"))
    templates.env.filters["dmy"] = format_display_date
    templates.env.filters["recurrence_label"] = format_recurrence_label

    def _safe_https_href(url: str | None) -> str:
        safe_url, _ = _safe_external_https_url(str(url or ""))
        return safe_url

    templates.env.filters["safe_https"] = _safe_https_href

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> Response:
        if exc.status_code in (301, 302, 303, 307, 308):
            return Response(status_code=exc.status_code, headers=dict(exc.headers or {}))
        path = request.url.path
        accept = (request.headers.get("accept") or "").lower()
        is_api = path.startswith("/api/") or path.startswith("/webhooks/")
        if is_api or "text/html" not in accept:
            return JSONResponse(
                status_code=exc.status_code,
                content={"detail": exc.detail},
                headers=dict(exc.headers or {}),
            )
        if exc.status_code == 403:
            title = "Access or session expired"
            detail = "Your form session token may have expired or access was denied. Go back, reload the page, or sign in again."
        elif exc.status_code == 404:
            title = "Page not found"
            detail = "The page or resource you requested does not exist."
        else:
            title = "Request could not be completed"
            detail = _safe_sanitize(str(exc.detail or "An unexpected error occurred."), 200) or "An unexpected error occurred."
        return templates.TemplateResponse(
            request,
            "error.html",
            {
                "session": None,
                "status_code": exc.status_code,
                "error_title": title,
                "error_detail": detail,
            },
            status_code=exc.status_code,
            headers=dict(exc.headers or {}),
        )

    # In-process replay cache for Slack signatures (5-min window), ingest rate limits, and self-restart guard
    seen_slack_sigs: dict[str, float] = {}
    ingest_buckets: dict[str, deque[float]] = {}
    self_restart_event = threading.Event()

    def _allow_ingest_rate(key: str) -> bool:
        now_m = time.monotonic()
        # Evict stale empty buckets so memory remains bounded across IP churn
        stale_keys = [k for k, d in ingest_buckets.items() if k != key and (not d or now_m - d[-1] > 60.0)]
        for k in stale_keys:
            ingest_buckets.pop(k, None)
        dq = ingest_buckets.setdefault(key, deque())
        while dq and now_m - dq[0] > 60.0:
            dq.popleft()
        if len(dq) >= cfg.ingest_max_per_minute:
            return False
        dq.append(now_m)
        return True

    def _check_and_record_slack_sig(sig: str | None) -> bool:
        if not sig:
            return False
        now_m = time.monotonic()
        expired = [k for k, v in seen_slack_sigs.items() if now_m - v > 310.0]
        for k in expired:
            seen_slack_sigs.pop(k, None)
        if sig in seen_slack_sigs:
            return False
        seen_slack_sigs[sig] = now_m
        return True

    def get_conn() -> Any:
        conn = connect_db(cfg.db_path)
        try:
            yield conn
        finally:
            conn.close()

    def current_session(request: Request, conn: sqlite3.Connection) -> dict[str, Any] | None:
        raw_cookie = request.cookies.get(SESSION_COOKIE_NAME)
        raw_token = verify_session_cookie(raw_cookie, cfg.session_secret)
        if not raw_token:
            return None
        return load_active_session(conn, raw_token)

    def require_session(request: Request, conn: sqlite3.Connection) -> dict[str, Any]:
        sess = current_session(request, conn)
        if not sess:
            raise HTTPException(status_code=303, headers={"Location": "/login"})
        return sess

    def require_csrf(sess: dict[str, Any], csrf_token: str | None) -> None:
        if not verify_csrf(sess, csrf_token):
            raise HTTPException(status_code=403, detail="Invalid CSRF token")

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        if cfg.cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    # ---- Health endpoints ----
    @app.get("/api/v1/health")
    def api_health() -> dict[str, str]:
        return {"status": "ok", "ts": utc_now_iso()}

    @app.get("/api/v1/health/deps")
    def api_health_deps(request: Request, conn: sqlite3.Connection = Depends(get_conn)) -> JSONResponse:
        report = check_dependencies(conn, cfg)
        code = 200 if report["status"] == "ok" else 503
        # Full diagnostics require authenticated session or loopback caller (F-09)
        is_loopback = _client_ip(request) in ("127.0.0.1", "::1")
        if current_session(request, conn) or is_loopback:
            return JSONResponse(status_code=code, content=report)
        return JSONResponse(status_code=code, content={"status": report["status"], "checked_at": report["checked_at"]})

    # ---- Setup & Authentication (NFR 1) ----
    @app.get("/setup", response_class=HTMLResponse)
    def setup_page(request: Request, conn: sqlite3.Connection = Depends(get_conn)) -> Response:
        if _has_any_user(conn):
            return RedirectResponse("/login", status_code=303)
        return templates.TemplateResponse(
            request,
            "setup.html",
            {"session": None, "bootstrap_required": bool(cfg.setup_bootstrap_token), "username": "admin"},
        )

    @app.post("/setup", response_class=HTMLResponse)
    def setup_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
        bootstrap_token: str = Form(""),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        if _has_any_user(conn):
            raise HTTPException(status_code=403, detail="Admin account already exists")
        if cfg.setup_bootstrap_token:
            if not hmac.compare_digest(
                cfg.setup_bootstrap_token.encode("utf-8"),
                bootstrap_token.strip().encode("utf-8"),
            ):
                raise HTTPException(status_code=403, detail="Invalid setup bootstrap token")
        clean_user = _safe_sanitize(username, 48).lower()
        if not clean_user or not _ADMIN_USER_RE.fullmatch(clean_user) or len(password) < 12:
            return templates.TemplateResponse(
                request,
                "setup.html",
                {
                    "session": None,
                    "bootstrap_required": bool(cfg.setup_bootstrap_token),
                    "username": clean_user,
                    "error": "Username must be 1-48 ASCII characters (a-z, 0-9, ., _, -) and password must be at least 12 characters.",
                },
                status_code=400,
            )
        totp_sec = generate_totp_secret()
        uri = totp_uri(totp_sec, clean_user)
        try:
            qr_data_uri = qr_svg_data_uri(uri)
        except ValueError:
            return templates.TemplateResponse(
                request,
                "setup.html",
                {
                    "session": None,
                    "bootstrap_required": bool(cfg.setup_bootstrap_token),
                    "username": clean_user,
                    "error": "Username is too long to encode into an MFA QR code.",
                },
                status_code=400,
            )
        codes = generate_recovery_codes(10)
        pw_hash = hash_password(password)
        totp_enc = encrypt_secret(totp_sec, cfg.totp_enc_key)
        now = utc_now_iso()
        # Atomic singleton admin creation (F-02 / CR-003)
        conn.execute("BEGIN IMMEDIATE")
        try:
            if _has_any_user(conn):
                conn.rollback()
                raise HTTPException(status_code=403, detail="Admin account already exists")
            try:
                cur = conn.execute(
                    """
                    INSERT INTO users (id, username, password_hash, totp_secret_enc, last_totp_step, mfa_enabled, created_at, updated_at)
                    VALUES (1, ?, ?, ?, 0, 1, ?, ?)
                    """,
                    (clean_user, pw_hash, totp_enc, now, now),
                )
            except sqlite3.IntegrityError as exc:
                conn.rollback()
                raise HTTPException(status_code=403, detail="Admin account already exists") from exc
            uid = int(cur.lastrowid or 1)
            for code in codes:
                conn.execute(
                    "INSERT INTO mfa_recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)",
                    (uid, hash_recovery_code(normalize_recovery_code(code), cfg.totp_enc_key), now),
                )
            append_audit(
                conn,
                actor=clean_user,
                channel="web",
                action="auth.setup",
                target=clean_user,
                details={"recovery_codes_issued": len(codes)},
                commit=False,
            )
            conn.commit()
        except HTTPException:
            raise
        except Exception:
            conn.rollback()
            raise
        return templates.TemplateResponse(
            request,
            "setup.html",
            {
                "session": None,
                "totp_secret": totp_sec,
                "totp_uri": uri,
                "totp_qr_data_uri": qr_data_uri,
                "recovery_codes": codes,
            },
        )

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, conn: sqlite3.Connection = Depends(get_conn)) -> Response:
        if not _has_any_user(conn):
            return RedirectResponse("/setup", status_code=303)
        return templates.TemplateResponse(request, "login.html", {"session": None})

    @app.post("/login")
    def login_submit(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
        mfa_code: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        ip = _client_ip(request)
        clean_user = _safe_sanitize(username, 48).lower()
        if is_login_rate_limited(conn, ip, clean_user, cfg.login_max_failures, cfg.login_window_minutes):
            append_audit(conn, actor=clean_user or "unknown", channel="web", action="auth.rate_limited", target=ip)
            return templates.TemplateResponse(
                request,
                "login.html",
                {"session": None, "username": clean_user, "error": "Too many failed login attempts. Try again later."},
                status_code=429,
            )

        user = conn.execute("SELECT * FROM users WHERE username = ?", (clean_user,)).fetchone()
        if not user:
            dummy_verify_password(password)
            record_login_attempt(conn, ip, clean_user, False)
            append_audit(conn, actor=clean_user or "unknown", channel="web", action="auth.login_failed", target="unknown")
            return templates.TemplateResponse(
                request,
                "login.html",
                {"session": None, "username": clean_user, "error": "Invalid credentials or MFA code."},
                status_code=401,
            )
        if not verify_password(password, str(user["password_hash"])):
            record_login_attempt(conn, ip, clean_user, False)
            append_audit(conn, actor=clean_user, channel="web", action="auth.login_failed", target=clean_user)
            return templates.TemplateResponse(
                request,
                "login.html",
                {"session": None, "username": clean_user, "error": "Invalid credentials or MFA code."},
                status_code=401,
            )

        try:
            secret = decrypt_secret(str(user["totp_secret_enc"]), cfg.totp_enc_key)
        except (ValueError, binascii.Error):
            append_audit(conn, actor=clean_user, channel="web", action="auth.totp_decrypt_error", target=clean_user)
            return templates.TemplateResponse(
                request,
                "login.html",
                {"session": None, "username": clean_user, "error": "MFA configuration unavailable — check OCC_TOTP_ENC_KEY."},
                status_code=503,
            )

        used_recovery = False
        mfa_ok = False
        matched_step = verify_totp_step(secret, mfa_code)
        if matched_step is not None:
            last_step = int(user["last_totp_step"] or 0)
            if matched_step > last_step:
                cur = conn.execute(
                    "UPDATE users SET last_totp_step = ?, updated_at = ? WHERE id = ? AND last_totp_step < ?",
                    (matched_step, utc_now_iso(), int(user["id"]), matched_step),
                )
                conn.commit()
                mfa_ok = cur.rowcount == 1
        elif consume_recovery_code(conn, int(user["id"]), mfa_code, cfg.totp_enc_key):
            mfa_ok = True
            used_recovery = True

        if not mfa_ok:
            record_login_attempt(conn, ip, clean_user, False)
            append_audit(conn, actor=clean_user, channel="web", action="auth.mfa_failed", target=clean_user)
            return templates.TemplateResponse(
                request,
                "login.html",
                {"session": None, "username": clean_user, "error": "Invalid credentials or MFA code."},
                status_code=401,
            )

        record_login_attempt(conn, ip, clean_user, True)
        raw_token, _ = create_session(conn, int(user["id"]), ip, cfg.session_ttl_hours)
        append_audit(
            conn,
            actor=clean_user,
            channel="web",
            action="auth.recovery_login" if used_recovery else "auth.login",
            target=clean_user,
            details={"ip": ip},
        )
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            sign_session_cookie(raw_token, cfg.session_secret),
            httponly=True,
            samesite="lax",
            secure=cfg.cookie_secure,
            max_age=cfg.session_ttl_hours * 3600,
        )
        return resp

    @app.post("/logout")
    def logout_submit(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        raw_token = verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME), cfg.session_secret)
        if raw_token:
            destroy_session(conn, raw_token)
        append_audit(conn, actor=sess["username"], channel="web", action="auth.logout", target=sess["username"])
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(
            SESSION_COOKIE_NAME,
            httponly=True,
            samesite="lax",
            secure=cfg.cookie_secure,
        )
        return resp

    # ---- Dashboard & Actions ----
    @app.get("/", response_class=HTMLResponse)
    def dashboard_page(
        request: Request,
        notice: str = "",
        error: str = "",
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        if not _has_any_user(conn):
            return RedirectResponse("/setup", status_code=303)
        sess = require_session(request, conn)
        summary = build_summary(conn, cfg)
        return templates.TemplateResponse(
            request,
            "dashboard.html",
            {
                "session": sess,
                "active_nav": "overview",
                "summary": summary,
                "maintenance_mode": get_setting(conn, "maintenance_mode", "false") == "true",
                "notice": _NOTICE_MESSAGES.get(notice, ""),
                "error": _ERROR_MESSAGES.get(error, ""),
            },
        )

    @app.get("/work", response_class=HTMLResponse)
    def work_page(
        request: Request,
        q: str = "",
        host: str = "",
        stage: str = "",
        proj_page: str = "1",
        cp_page: str = "1",
        notes_page: str = "1",
        notice: str = "",
        error: str = "",
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        if not _has_any_user(conn):
            return RedirectResponse("/setup", status_code=303)
        sess = require_session(request, conn)
        summary = build_summary(conn, cfg)
        pulse_by_host = {str(w["host_id"]): w for w in summary["sections"]["where_left_off"]}

        q_clean = _safe_sanitize(q, 120).strip()
        q_lower = q_clean.lower()
        host_clean = _safe_sanitize(host, 64).strip()
        stage_clean = _safe_sanitize(stage, 64).strip()

        host_map: dict[str, str] = {}
        for h in summary["hosts"]:
            hid = str(h.get("host_id") or "")
            if hid:
                host_map[hid] = str(h.get("display_name") or hid)
        for w in summary["sections"]["work_going_on"]["projects"]:
            sh = str(w.get("source_host") or "")
            if sh and sh not in host_map:
                host_map[sh] = sh
        host_options = sorted(host_map.items(), key=lambda kv: kv[1].lower())
        stage_options = sorted(
            {
                str(w.get("stage") or "").strip()
                for w in summary["sections"]["work_going_on"]["projects"]
                if str(w.get("stage") or "").strip()
            },
            key=str.lower,
        )

        filtered_hosts: list[dict[str, Any]] = []
        for h in summary["hosts"]:
            hid = str(h.get("host_id") or "")
            if host_clean and hid != host_clean:
                continue
            pulse = pulse_by_host.get(hid) or {}
            repo_fields = [
                f"{gp.get('repo', '')} {gp.get('branch', '')}"
                for gp in pulse.get("git_pulse", [])
                if isinstance(gp, dict)
            ]
            agent_fields = [
                f"{ag.get('name', '')} {ag.get('kind', '')} {ag.get('state', '')}"
                for ag in pulse.get("local_agents", [])
                if isinstance(ag, dict)
            ]
            if _matches_query(
                q_lower,
                h.get("display_name", ""),
                hid,
                h.get("badge", ""),
                repo_fields,
                agent_fields,
            ):
                filtered_hosts.append(h)

        filtered_proj = [
            w
            for w in summary["sections"]["work_going_on"]["projects"]
            if (not host_clean or str(w.get("source_host") or "") == host_clean)
            and (not stage_clean or str(w.get("stage") or "").lower() == stage_clean.lower())
            and _matches_query(
                q_lower,
                w.get("title", ""),
                w.get("stage", ""),
                w.get("source_host", ""),
                w.get("source_ref", ""),
                w.get("next_step", ""),
                w.get("objective", ""),
                w.get("artifacts", []),
            )
        ]

        filtered_cps = [
            {"host": h["display_name"], "host_id": h["host_id"], "cp": cp}
            for h in summary["sections"]["where_left_off"]
            for cp in h.get("checkpoints", [])
            if (not host_clean or str(h.get("host_id") or "") == host_clean)
            and _matches_query(
                q_lower,
                h.get("display_name", ""),
                h.get("host_id", ""),
                cp.get("project", ""),
                cp.get("handle", ""),
                cp.get("branch", ""),
                cp.get("first_step", ""),
            )
        ]

        filtered_notes: list[dict[str, Any]] = []
        if not host_clean:
            for b in summary["sections"]["work_going_on"]["briefings"]:
                if _matches_query(
                    q_lower,
                    b.get("title", ""),
                    b.get("excerpt", ""),
                    b.get("meta", ""),
                    _extract_sections_text(b.get("sections")),
                ):
                    filtered_notes.append({"kind": "briefing", "item": b})
            for ib in summary["sections"]["work_going_on"]["inbox"]:
                src = str(ib.get("source") or "")
                if not src or src.upper().endswith("/README.MD"):
                    continue
                if _matches_query(
                    q_lower,
                    ib.get("title", ""),
                    ib.get("excerpt", ""),
                    ib.get("meta", ""),
                    _extract_sections_text(ib.get("sections")),
                ):
                    filtered_notes.append({"kind": "inbox", "item": ib})

        # Compute clamped page numbers first so sibling params appear only when > 1
        proj_cur = _paginate(filtered_proj, proj_page, per_page=6)["page"]
        cp_cur = _paginate(filtered_cps, cp_page, per_page=6)["page"]
        notes_cur = _paginate(filtered_notes, notes_page, per_page=6)["page"]

        filter_params: dict[str, str | int | None] = {
            "q": q_clean,
            "host": host_clean,
            "stage": stage_clean,
        }
        proj_extra = {**filter_params}
        cp_extra = {**filter_params}
        notes_extra = {**filter_params}
        if cp_cur > 1:
            proj_extra["cp_page"] = cp_cur
            notes_extra["cp_page"] = cp_cur
        if notes_cur > 1:
            proj_extra["notes_page"] = notes_cur
            cp_extra["notes_page"] = notes_cur
        if proj_cur > 1:
            cp_extra["proj_page"] = proj_cur
            notes_extra["proj_page"] = proj_cur

        proj_pagination = _paginate(
            filtered_proj, proj_page, per_page=6, base_path="/work", page_param="proj_page", extra_params=proj_extra
        )
        cp_pagination = _paginate(
            filtered_cps, cp_page, per_page=6, base_path="/work", page_param="cp_page", extra_params=cp_extra
        )
        notes_pagination = _paginate(
            filtered_notes, notes_page, per_page=6, base_path="/work", page_param="notes_page", extra_params=notes_extra
        )

        return templates.TemplateResponse(
            request,
            "page_work.html",
            {
                "session": sess,
                "active_nav": "work",
                "summary": summary,
                "pulse_by_host": pulse_by_host,
                "filtered_hosts": filtered_hosts,
                "proj_pagination": proj_pagination,
                "cp_pagination": cp_pagination,
                "notes_pagination": notes_pagination,
                "host_options": host_options,
                "stage_options": stage_options,
                "filters": {"q": q_clean, "host": host_clean, "stage": stage_clean},
                "notice": _NOTICE_MESSAGES.get(notice, ""),
                "error": _ERROR_MESSAGES.get(error, ""),
            },
        )

    @app.get("/todos", response_class=HTMLResponse)
    def todos_page(
        request: Request,
        q: str = "",
        priority: str = "",
        status: str = "",
        recurrence: str = "",
        page: str = "1",
        notice: str = "",
        error: str = "",
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        if not _has_any_user(conn):
            return RedirectResponse("/setup", status_code=303)
        sess = require_session(request, conn)
        summary = build_summary(conn, cfg)
        q_clean = _safe_sanitize(q, 120).strip()
        q_lower = q_clean.lower()
        prio_raw = _safe_sanitize(priority, 24).strip().lower()
        priority_clean = prio_raw if prio_raw in ("high", "normal", "low") else ""
        stat_raw = _safe_sanitize(status, 24).strip().lower()
        status_clean = stat_raw if stat_raw in ("open", "snoozed") else ""
        rec_raw = _safe_sanitize(recurrence, 24).strip().lower()
        recurrence_clean = rec_raw if rec_raw in ("recurring", "one_time") else ""

        filtered_todos = [
            t
            for t in summary["sections"]["todos"]
            if (not priority_clean or str(t.get("priority") or "").lower() == priority_clean)
            and (not status_clean or str(t.get("status") or "").lower() == status_clean)
            and (
                not recurrence_clean
                or (recurrence_clean == "recurring" and bool(str(t.get("recurrence_rule") or "").strip()))
                or (recurrence_clean == "one_time" and not str(t.get("recurrence_rule") or "").strip())
            )
            and _matches_query(
                q_lower,
                t.get("title", ""),
                t.get("notes", ""),
                t.get("priority", ""),
                t.get("status", ""),
                t.get("source_host", ""),
                t.get("due_at", ""),
                format_recurrence_label(t.get("recurrence_rule"), int(t.get("recurrence_interval") or 1)),
            )
        ]
        pagination = _paginate(
            filtered_todos,
            page,
            per_page=6,
            base_path="/todos",
            page_param="page",
            extra_params={
                "q": q_clean,
                "priority": priority_clean,
                "status": status_clean,
                "recurrence": recurrence_clean,
            },
        )
        completed_todos = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM todos WHERE status = 'done' ORDER BY COALESCE(completed_at, updated_at) DESC, id DESC LIMIT 20"
            ).fetchall()
        ]
        if q_lower:
            completed_todos = [
                t
                for t in completed_todos
                if _matches_query(q_lower, t.get("title", ""), t.get("notes", ""), t.get("source_host", ""))
            ]
        return templates.TemplateResponse(
            request,
            "page_todos.html",
            {
                "session": sess,
                "active_nav": "todos",
                "summary": summary,
                "pagination": pagination,
                "completed_todos": completed_todos,
                "filters": {
                    "q": q_clean,
                    "priority": priority_clean,
                    "status": status_clean,
                    "recurrence": recurrence_clean,
                },
                "notice": _NOTICE_MESSAGES.get(notice, ""),
                "error": _ERROR_MESSAGES.get(error, ""),
            },
        )

    @app.get("/pending", response_class=HTMLResponse)
    def pending_page(
        request: Request,
        q: str = "",
        host: str = "",
        source_type: str = "",
        page: str = "1",
        notice: str = "",
        error: str = "",
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        if not _has_any_user(conn):
            return RedirectResponse("/setup", status_code=303)
        sess = require_session(request, conn)
        summary = build_summary(conn, cfg)
        all_pending = summary["sections"]["pending_with_me"]
        q_clean = _safe_sanitize(q, 120).strip()
        q_lower = q_clean.lower()
        host_clean = _safe_sanitize(host, 64).strip()
        type_clean = _safe_sanitize(source_type, 64).strip()

        host_options = sorted(
            {str(p.get("source_host") or "").strip() for p in all_pending if str(p.get("source_host") or "").strip()},
            key=str.lower,
        )
        type_options = sorted(
            {str(p.get("source_type") or "").strip() for p in all_pending if str(p.get("source_type") or "").strip()},
            key=str.lower,
        )

        filtered_pending = [
            p
            for p in all_pending
            if (not host_clean or str(p.get("source_host") or "") == host_clean)
            and (not type_clean or str(p.get("source_type") or "") == type_clean)
            and _matches_query(
                q_lower,
                p.get("title", ""),
                p.get("detail", ""),
                p.get("source_type", ""),
                p.get("source_host", ""),
                p.get("category", ""),
                p.get("resume_cmd", ""),
                p.get("conflict_detail", ""),
            )
        ]
        pagination = _paginate(
            filtered_pending,
            page,
            per_page=6,
            base_path="/pending",
            page_param="page",
            extra_params={"q": q_clean, "host": host_clean, "source_type": type_clean},
        )
        return templates.TemplateResponse(
            request,
            "page_pending.html",
            {
                "session": sess,
                "active_nav": "pending",
                "summary": summary,
                "pagination": pagination,
                "host_options": host_options,
                "type_options": type_options,
                "filters": {"q": q_clean, "host": host_clean, "source_type": type_clean},
                "notice": _NOTICE_MESSAGES.get(notice, ""),
                "error": _ERROR_MESSAGES.get(error, ""),
            },
        )

    @app.get("/news", response_class=HTMLResponse)
    def news_page(
        request: Request,
        q: str = "",
        category: str = "",
        page: str = "1",
        notice: str = "",
        error: str = "",
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        if not _has_any_user(conn):
            return RedirectResponse("/setup", status_code=303)
        sess = require_session(request, conn)
        summary = build_summary(conn, cfg)
        all_headlines = summary["sections"]["news_and_highlights"]["headlines"]
        q_clean = _safe_sanitize(q, 120).strip()
        q_lower = q_clean.lower()
        cat_clean = _safe_sanitize(category, 64).strip()

        category_options = sorted(
            {str(n.get("category") or "").strip() for n in all_headlines if str(n.get("category") or "").strip()},
            key=str.lower,
        )
        filtered_headlines = [
            n
            for n in all_headlines
            if (not cat_clean or str(n.get("category") or "").lower() == cat_clean.lower())
            and _matches_query(
                q_lower,
                n.get("title", ""),
                n.get("category", ""),
                n.get("excerpt", ""),
                n.get("why_it_matters", ""),
                n.get("full_excerpt", ""),
                n.get("full_why_it_matters", ""),
                n.get("source_name", ""),
                n.get("source_host", ""),
            )
        ]
        pagination = _paginate(
            filtered_headlines,
            page,
            per_page=6,
            base_path="/news",
            page_param="page",
            extra_params={"q": q_clean, "category": cat_clean},
        )
        return templates.TemplateResponse(
            request,
            "page_news.html",
            {
                "session": sess,
                "active_nav": "news",
                "summary": summary,
                "pagination": pagination,
                "category_options": category_options,
                "filters": {"q": q_clean, "category": cat_clean},
                "notice": _NOTICE_MESSAGES.get(notice, ""),
                "error": _ERROR_MESSAGES.get(error, ""),
            },
        )

    @app.get("/concepts", response_class=HTMLResponse)
    def concepts_page(
        request: Request,
        q: str = "",
        page: str = "1",
        notice: str = "",
        error: str = "",
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        if not _has_any_user(conn):
            return RedirectResponse("/setup", status_code=303)
        sess = require_session(request, conn)
        summary = build_summary(conn, cfg)
        all_tips = summary["sections"]["news_and_highlights"]["concepts"]
        q_clean = _safe_sanitize(q, 120).strip()
        q_lower = q_clean.lower()

        filtered_tips = [
            tip
            for tip in all_tips
            if _matches_query(
                q_lower,
                tip.get("title", ""),
                tip.get("excerpt", ""),
                tip.get("meta", ""),
                _extract_sections_text(tip.get("sections")),
            )
        ]
        pagination = _paginate(
            filtered_tips,
            page,
            per_page=6,
            base_path="/concepts",
            page_param="page",
            extra_params={"q": q_clean},
        )
        return templates.TemplateResponse(
            request,
            "page_concepts.html",
            {
                "session": sess,
                "active_nav": "concepts",
                "summary": summary,
                "pagination": pagination,
                "filters": {"q": q_clean},
                "notice": _NOTICE_MESSAGES.get(notice, ""),
                "error": _ERROR_MESSAGES.get(error, ""),
            },
        )

    @app.get("/search", response_class=HTMLResponse)
    def search_page(
        request: Request,
        q: str = "",
        scope: str = "all",
        page: str = "1",
        notice: str = "",
        error: str = "",
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        if not _has_any_user(conn):
            return RedirectResponse("/setup", status_code=303)
        sess = require_session(request, conn)
        q_clean = _safe_sanitize(q, 120).strip()
        q_lower = q_clean.lower()
        scope_raw = _safe_sanitize(scope, 32).strip().lower()
        allowed_scopes = ("all", "work", "checkpoints", "todos", "pending", "news", "concepts")
        scope_clean = scope_raw if scope_raw in allowed_scopes else "all"

        buckets: dict[str, list[dict[str, Any]]] = {
            "work": [],
            "checkpoints": [],
            "todos": [],
            "pending": [],
            "news": [],
            "concepts": [],
        }

        if q_clean:
            summary = build_summary(conn, cfg)

            for w in summary["sections"]["work_going_on"]["projects"]:
                if _matches_query(
                    q_lower,
                    w.get("title", ""),
                    w.get("stage", ""),
                    w.get("source_host", ""),
                    w.get("source_ref", ""),
                    w.get("next_step", ""),
                    w.get("objective", ""),
                    w.get("artifacts", []),
                ):
                    desc = str(w.get("next_step") or w.get("objective") or "")
                    if len(desc) > 220:
                        desc = desc[:220] + "…"
                    secs: list[dict[str, Any]] = []
                    if w.get("source_ref"):
                        secs.append({"heading": "Source Reference", "blocks": [{"type": "p", "text": str(w["source_ref"])}]})
                    if w.get("next_step"):
                        secs.append({"heading": "Next Step", "blocks": [{"type": "p", "text": str(w["next_step"])}]})
                    secs.append(
                        {
                            "heading": "Objective & Current State",
                            "blocks": [{"type": "p", "text": str(w.get("objective") or "Run a fresh host collector sync to load full plan details.")}],
                        }
                    )
                    if w.get("artifacts"):
                        secs.append(
                            {
                                "heading": f"Linked Artifacts ({len(w['artifacts'])})",
                                "blocks": [{"type": "ul", "items": [str(a) for a in w["artifacts"]]}],
                            }
                        )
                    buckets["work"].append(
                        {
                            "scope": "work",
                            "pill": f"Project · {w.get('stage') or 'active'}",
                            "pill_cls": "pill-markets",
                            "date": format_display_date(w.get("updated")) if w.get("updated") else str(w.get("freshness") or ""),
                            "title": str(w.get("title") or ""),
                            "desc": desc,
                            "meta": f"Host: {w.get('source_host') or 'unknown'}",
                            "section_url": _page_url("/work", {"q": q_clean}),
                            "section_label": "Open Work",
                            "source_url": "",
                            "source_name": "",
                            "source_host": "",
                            "resume_cmd": "",
                            "reader_sections": secs,
                            "reader_sources": [],
                            "is_external": False,
                        }
                    )

            for b in summary["sections"]["work_going_on"]["briefings"]:
                if _matches_query(
                    q_lower,
                    b.get("title", ""),
                    b.get("excerpt", ""),
                    b.get("meta", ""),
                    _extract_sections_text(b.get("sections")),
                ):
                    buckets["work"].append(
                        {
                            "scope": "work",
                            "pill": "Briefing",
                            "pill_cls": "pill-markets",
                            "date": format_display_date(b.get("date")) if b.get("date") else "",
                            "title": str(b.get("title") or ""),
                            "desc": str(b.get("excerpt") or ""),
                            "meta": str(b.get("meta") or "Briefing"),
                            "section_url": _page_url("/work", {"q": q_clean}),
                            "section_label": "Open Work",
                            "source_url": "",
                            "source_name": "",
                            "source_host": "",
                            "resume_cmd": "",
                            "reader_sections": b.get("sections") or [],
                            "reader_sources": b.get("sources") or [],
                            "is_external": True,
                        }
                    )

            for ib in summary["sections"]["work_going_on"]["inbox"]:
                src = str(ib.get("source") or "")
                if not src or src.upper().endswith("/README.MD"):
                    continue
                if _matches_query(
                    q_lower,
                    ib.get("title", ""),
                    ib.get("excerpt", ""),
                    ib.get("meta", ""),
                    _extract_sections_text(ib.get("sections")),
                ):
                    buckets["work"].append(
                        {
                            "scope": "work",
                            "pill": "Inbox",
                            "pill_cls": "pill-markets",
                            "date": format_display_date(ib.get("date")) if ib.get("date") else "",
                            "title": str(ib.get("title") or ""),
                            "desc": str(ib.get("excerpt") or ""),
                            "meta": str(ib.get("meta") or "Inbox"),
                            "section_url": _page_url("/work", {"q": q_clean}),
                            "section_label": "Open Work",
                            "source_url": "",
                            "source_name": "",
                            "source_host": "",
                            "resume_cmd": "",
                            "reader_sections": ib.get("sections") or [],
                            "reader_sources": ib.get("sources") or [],
                            "is_external": True,
                        }
                    )

            for h in summary["sections"]["where_left_off"]:
                for cp in h.get("checkpoints", []):
                    if _matches_query(
                        q_lower,
                        h.get("display_name", ""),
                        h.get("host_id", ""),
                        cp.get("project", ""),
                        cp.get("handle", ""),
                        cp.get("branch", ""),
                        cp.get("first_step", ""),
                    ):
                        buckets["checkpoints"].append(
                            {
                                "scope": "checkpoints",
                                "pill": f"Checkpoint · {h.get('display_name') or ''}",
                                "pill_cls": "pill-markets",
                                "date": f"{cp.get('age_days', 0)}d ago",
                                "title": str(cp.get("project") or cp.get("handle") or ""),
                                "desc": str(cp.get("first_step") or ""),
                                "meta": f"Host: {h.get('display_name') or ''} · Branch: {cp.get('branch') or 'branch'}",
                                "section_url": _page_url("/work", {"q": q_clean}),
                                "section_label": "Open Work",
                                "source_url": "",
                                "source_name": "",
                                "source_host": "",
                                "resume_cmd": "",
                                "reader_sections": [
                                    {"heading": "Handle", "blocks": [{"type": "p", "text": str(cp.get("handle") or "")}]},
                                    {"heading": "Next Step", "blocks": [{"type": "p", "text": str(cp.get("first_step") or "No next step recorded.")}]},
                                ],
                                "reader_sources": [],
                                "is_external": False,
                            }
                        )

            for t in summary["sections"]["todos"]:
                if _matches_query(
                    q_lower,
                    t.get("title", ""),
                    t.get("notes", ""),
                    t.get("priority", ""),
                    t.get("status", ""),
                    t.get("source_host", ""),
                    t.get("due_at", ""),
                ):
                    due_txt = f"Due {format_display_date(t.get('due_at'))}" if t.get("due_at") else "No due date"
                    buckets["todos"].append(
                        {
                            "scope": "todos",
                            "pill": f"To-Do · {t.get('priority') or 'normal'}",
                            "pill_cls": "badge-bad" if t.get("priority") == "high" else "pill-concept",
                            "date": due_txt,
                            "title": str(t.get("title") or ""),
                            "desc": str(t.get("notes") or f"Status: {t.get('status') or 'open'}"),
                            "meta": f"T{t.get('id')} · {t.get('status') or 'open'}",
                            "section_url": _page_url("/todos", {"q": q_clean}),
                            "section_label": "Open To-Dos",
                            "source_url": "",
                            "source_name": "",
                            "source_host": "",
                            "resume_cmd": "",
                            "reader_sections": [
                                {"heading": "Details", "blocks": [{"type": "p", "text": str(t.get("notes") or t.get("title") or "")}]}
                            ],
                            "reader_sources": [],
                            "is_external": False,
                        }
                    )

            for p in summary["sections"]["pending_with_me"]:
                if _matches_query(
                    q_lower,
                    p.get("title", ""),
                    p.get("detail", ""),
                    p.get("source_type", ""),
                    p.get("source_host", ""),
                    p.get("category", ""),
                    p.get("resume_cmd", ""),
                    p.get("conflict_detail", ""),
                ):
                    p_secs: list[dict[str, Any]] = []
                    if p.get("conflict_detail"):
                        p_secs.append({"heading": "Conflict Detail", "blocks": [{"type": "p", "text": str(p["conflict_detail"])}]})
                    if p.get("detail"):
                        p_secs.append({"heading": "Details", "blocks": [{"type": "p", "text": str(p["detail"])}]})
                    buckets["pending"].append(
                        {
                            "scope": "pending",
                            "pill": str(p.get("source_type") or "Pending"),
                            "pill_cls": "badge-bad" if p.get("conflict_flag") else "pill-security",
                            "date": str(p.get("category") or ""),
                            "title": str(p.get("title") or ""),
                            "desc": str(p.get("detail") or ""),
                            "meta": f"Host: {p.get('source_host') or ''}",
                            "section_url": _page_url("/pending", {"q": q_clean}),
                            "section_label": "Open Pending",
                            "source_url": "",
                            "source_name": "",
                            "source_host": "",
                            "resume_cmd": str(p.get("resume_cmd") or ""),
                            "reader_sections": p_secs,
                            "reader_sources": [],
                            "is_external": False,
                        }
                    )

            for n in summary["sections"]["news_and_highlights"]["headlines"]:
                if _matches_query(
                    q_lower,
                    n.get("title", ""),
                    n.get("category", ""),
                    n.get("excerpt", ""),
                    n.get("why_it_matters", ""),
                    n.get("full_excerpt", ""),
                    n.get("full_why_it_matters", ""),
                    n.get("source_name", ""),
                    n.get("source_host", ""),
                ):
                    n_secs: list[dict[str, Any]] = []
                    body = str(n.get("full_excerpt") or n.get("excerpt") or "")
                    if body:
                        n_secs.append({"heading": "Summary", "blocks": [{"type": "p", "text": body}]})
                    wim = str(n.get("full_why_it_matters") or n.get("why_it_matters") or "")
                    if wim:
                        n_secs.append({"heading": "Why it matters", "blocks": [{"type": "p", "text": wim}]})
                    cat_low = str(n.get("category") or "").lower()
                    if "policy" in cat_low:
                        n_pill_cls = "pill-policy"
                    elif "secur" in cat_low:
                        n_pill_cls = "pill-security"
                    elif "enforc" in cat_low:
                        n_pill_cls = "pill-enforcement"
                    elif "market" in cat_low:
                        n_pill_cls = "pill-markets"
                    elif "hardw" in cat_low:
                        n_pill_cls = "pill-hardware"
                    elif "safe" in cat_low:
                        n_pill_cls = "pill-safety"
                    else:
                        n_pill_cls = ""
                    buckets["news"].append(
                        {
                            "scope": "news",
                            "pill": str(n.get("category") or "News"),
                            "pill_cls": n_pill_cls,
                            "date": format_display_date(n.get("date")) if n.get("date") else "",
                            "title": str(n.get("title") or ""),
                            "desc": str(n.get("excerpt") or ""),
                            "meta": str(n.get("source_name") or n.get("source_host") or ""),
                            "section_url": _page_url("/news", {"q": q_clean}),
                            "section_label": "Open News",
                            "source_url": str(n.get("source_url") or ""),
                            "source_name": str(n.get("source_name") or ""),
                            "source_host": str(n.get("source_host") or ""),
                            "resume_cmd": "",
                            "reader_sections": n_secs,
                            "reader_sources": [],
                            "is_external": True,
                        }
                    )

            for tip in summary["sections"]["news_and_highlights"]["concepts"]:
                if _matches_query(
                    q_lower,
                    tip.get("title", ""),
                    tip.get("excerpt", ""),
                    tip.get("meta", ""),
                    _extract_sections_text(tip.get("sections")),
                ):
                    buckets["concepts"].append(
                        {
                            "scope": "concepts",
                            "pill": "Concept",
                            "pill_cls": "pill-concept",
                            "date": format_display_date(tip.get("date")) if tip.get("date") else "",
                            "title": str(tip.get("title") or ""),
                            "desc": str(tip.get("excerpt") or ""),
                            "meta": str(tip.get("meta") or ""),
                            "section_url": _page_url("/concepts", {"q": q_clean}),
                            "section_label": "Open Concepts",
                            "source_url": "",
                            "source_name": "",
                            "source_host": "",
                            "resume_cmd": "",
                            "reader_sections": tip.get("sections") or [],
                            "reader_sources": tip.get("sources") or [],
                            "is_external": True,
                        }
                    )

        all_hits: list[dict[str, Any]] = (
            buckets["pending"]
            + buckets["todos"]
            + buckets["work"]
            + buckets["checkpoints"]
            + buckets["news"]
            + buckets["concepts"]
        )
        scoped_hits = all_hits if scope_clean == "all" else buckets.get(scope_clean, [])
        tab_labels = (
            ("all", "All", len(all_hits)),
            ("work", "Work", len(buckets["work"])),
            ("checkpoints", "Checkpoints", len(buckets["checkpoints"])),
            ("todos", "To-Dos", len(buckets["todos"])),
            ("pending", "Pending", len(buckets["pending"])),
            ("news", "News", len(buckets["news"])),
            ("concepts", "Concepts", len(buckets["concepts"])),
        )
        scope_tabs = [
            {
                "key": key,
                "label": label,
                "count": cnt,
                "active": scope_clean == key,
                "url": _page_url("/search", {"q": q_clean, "scope": "" if key == "all" else key}),
            }
            for key, label, cnt in tab_labels
        ]
        pagination = _paginate(
            scoped_hits,
            page,
            per_page=6,
            base_path="/search",
            page_param="page",
            extra_params={"q": q_clean, "scope": "" if scope_clean == "all" else scope_clean},
        )
        return templates.TemplateResponse(
            request,
            "page_search.html",
            {
                "session": sess,
                "active_nav": "search",
                "global_q": q_clean,
                "scope": scope_clean,
                "scope_tabs": scope_tabs,
                "total_hits": len(all_hits),
                "pagination": pagination,
                "notice": _NOTICE_MESSAGES.get(notice, ""),
                "error": _ERROR_MESSAGES.get(error, ""),
            },
        )

    @app.post("/todos")
    def todo_create_form(
        request: Request,
        csrf_token: str = Form(...),
        title: str = Form(...),
        due_at: str = Form(""),
        priority: str = Form("normal"),
        recurrence_rule: str = Form(""),
        recurrence_interval: str = Form("1"),
        return_to: str = Form("/"),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        dest = _safe_return_to(return_to, frozenset({"/", "/todos"}))
        clean_rule = recurrence_rule.strip().lower()
        raw_interval = recurrence_interval.strip()
        if clean_rule == "custom_days":
            if not _ASCII_DIGITS_RE.fullmatch(raw_interval) or len(raw_interval) > 3:
                return RedirectResponse(f"{dest}?error=invalid_todo", status_code=303)
            parsed_interval = int(raw_interval)
        else:
            parsed_interval = 1
        try:
            spec = TodoCreateIn(
                title=title,
                due_at=due_at,
                priority=priority,
                recurrence_rule=clean_rule,
                recurrence_interval=parsed_interval,
            )
        except ValidationError:
            return RedirectResponse(f"{dest}?error=invalid_todo", status_code=303)
        _create_todo(conn, spec, actor=sess["username"], channel="web")
        return RedirectResponse(f"{dest}?notice=todo_added", status_code=303)

    @app.post("/todos/{todo_id}/done")
    def todo_done_form(
        todo_id: int,
        request: Request,
        csrf_token: str = Form(...),
        version: int = Form(...),
        return_to: str = Form("/"),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        dest = _safe_return_to(return_to, frozenset({"/", "/todos"}))
        ok, spawned_id = _mutate_todo_status_detail(
            conn, todo_id, "done", expected_version=version, actor=sess["username"], channel="web"
        )
        if not ok:
            msg = "error=todo_conflict"
        elif spawned_id is not None:
            msg = "notice=todo_done_recurred"
        else:
            msg = "notice=todo_done"
        return RedirectResponse(f"{dest}?{msg}", status_code=303)

    @app.post("/todos/{todo_id}/stop-repeat")
    def todo_stop_repeat_form(
        todo_id: int,
        request: Request,
        csrf_token: str = Form(...),
        version: int = Form(...),
        return_to: str = Form("/todos"),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        dest = _safe_return_to(return_to, frozenset({"/", "/todos"}), default="/todos")
        now = utc_now_iso()
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                """
                UPDATE todos
                SET recurrence_rule = '', recurrence_interval = 1, version = version + 1, updated_at = ?
                WHERE id = ? AND version = ? AND status IN ('open', 'snoozed') AND recurrence_rule != ''
                """,
                (now, todo_id, version),
            )
            ok = cur.rowcount == 1
            if ok:
                append_audit(
                    conn,
                    actor=sess["username"],
                    channel="web",
                    action="todo.stop_repeat",
                    target=f"todo:{todo_id}",
                    details={"expected_version": version},
                    commit=False,
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        msg = "notice=recurrence_stopped" if ok else "error=todo_conflict"
        return RedirectResponse(f"{dest}?{msg}", status_code=303)

    @app.post("/todos/{todo_id}/snooze")
    def todo_snooze_form(
        todo_id: int,
        request: Request,
        csrf_token: str = Form(...),
        version: int = Form(...),
        return_to: str = Form("/"),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        dest = _safe_return_to(return_to, frozenset({"/", "/todos"}))
        ok = _mutate_todo_status(
            conn, todo_id, "snoozed", expected_version=version, actor=sess["username"], channel="web"
        )
        msg = "notice=todo_snoozed" if ok else "error=todo_conflict"
        return RedirectResponse(f"{dest}?{msg}", status_code=303)

    @app.post("/pending/{pending_id}/action")
    def pending_action_form(
        pending_id: int,
        request: Request,
        csrf_token: str = Form(...),
        action: str = Form(...),
        return_to: str = Form("/"),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        dest = _safe_return_to(return_to, frozenset({"/", "/pending"}))
        if action not in ("done", "snoozed", "dismiss"):
            raise HTTPException(status_code=400, detail="Invalid action")
        db_status = "dismissed" if action == "dismiss" else action
        snoozed_until = (
            (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            if db_status == "snoozed"
            else None
        )
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                "UPDATE pending_items SET status = ?, snoozed_until = ?, updated_at = ? WHERE id = ?",
                (db_status, snoozed_until, utc_now_iso(), pending_id),
            )
            if cur.rowcount == 0:
                conn.rollback()
                return RedirectResponse(f"{dest}?error=pending_not_found", status_code=303)
            append_audit(
                conn,
                actor=sess["username"],
                channel="web",
                action=f"pending.{db_status}",
                target=f"pending:{pending_id}",
                commit=False,
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return RedirectResponse(f"{dest}?notice=pending_{db_status}", status_code=303)

    @app.post("/refresh")
    async def refresh_form(
        request: Request,
        csrf_token: str = Form(...),
        return_to: str = Form("/"),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        dest = _safe_return_to(
            return_to,
            frozenset({"/", "/work", "/todos", "/pending", "/news", "/concepts", "/search", "/admin", "/admin/maintenance", "/admin/feeds"}),
        )
        res = await refresh_on_demand(conn, cfg, actor=sess["username"], channel="web")
        poll_results = res.get("poll_results", []) if isinstance(res, dict) else []
        has_poll_issue = any(
            isinstance(r, dict) and r.get("status") in ("offline", "error", "redirect_refused", "blocked_ssrf")
            for r in poll_results
        )
        notice_code = "refreshed_partial" if has_poll_issue else "refreshed"
        return RedirectResponse(f"{dest}?notice={notice_code}", status_code=303)

    # ---- Admin: Hosts (NFR 9) ----
    @app.get("/admin", response_class=HTMLResponse)
    def admin_hosts_page(
        request: Request,
        notice: str = "",
        error: str = "",
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        hosts = [dict(r) for r in conn.execute("SELECT * FROM hosts ORDER BY host_id ASC").fetchall()]
        return templates.TemplateResponse(
            request,
            "admin_hosts.html",
            {
                "session": sess,
                "active_nav": "admin",
                "hosts": hosts,
                "notice": _NOTICE_MESSAGES.get(notice, ""),
                "error": _ERROR_MESSAGES.get(error, ""),
            },
        )

    @app.post("/admin/hosts", response_class=HTMLResponse)
    def admin_enroll_host(
        request: Request,
        csrf_token: str = Form(...),
        host_id: str = Form(...),
        display_name: str = Form(...),
        host_class: str = Form("intermittent"),
        capabilities: str = Form("projects,agents,git,checkpoints,content"),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        caps = [c.strip() for c in capabilities.split(",") if c.strip()]
        try:
            spec = HostEnrollIn(
                host_id=host_id,
                display_name=display_name,
                host_class=host_class,
                capabilities=caps,
            )
            _, raw_key = enroll_host(conn, spec, actor=sess["username"], channel="web")
        except (ValidationError, sqlite3.IntegrityError) as exc:
            hosts = [dict(r) for r in conn.execute("SELECT * FROM hosts ORDER BY host_id ASC").fetchall()]
            if isinstance(exc, ValidationError):
                err_msg = "; ".join(
                    f"{'.'.join(str(x) for x in e.get('loc', ()))}: {e.get('msg', '')}"
                    for e in exc.errors(include_input=False)
                )
            else:
                err_msg = "Host ID already exists."
            return templates.TemplateResponse(
                request,
                "admin_hosts.html",
                {"session": sess, "active_nav": "admin", "return_to_override": "/admin", "hosts": hosts, "error": _safe_sanitize(err_msg, 200)},
                status_code=400,
            )
        hosts = [dict(r) for r in conn.execute("SELECT * FROM hosts ORDER BY host_id ASC").fetchall()]
        return templates.TemplateResponse(
            request,
            "admin_hosts.html",
            {
                "session": sess,
                "active_nav": "admin",
                "return_to_override": "/admin",
                "hosts": hosts,
                "issued_key": raw_key,
                "issued_host": spec.host_id,
                "notice": f"Host {spec.host_id} enrolled",
            },
        )

    @app.post("/admin/hosts/{host_id}/rotate", response_class=HTMLResponse)
    def admin_rotate_host(
        host_id: str,
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        try:
            raw_key = rotate_host_key(conn, host_id, actor=sess["username"], channel="web")
        except IngestError as exc:
            if exc.status_code == 404:
                return RedirectResponse("/admin?error=host_not_found", status_code=303)
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        hosts = [dict(r) for r in conn.execute("SELECT * FROM hosts ORDER BY host_id ASC").fetchall()]
        return templates.TemplateResponse(
            request,
            "admin_hosts.html",
            {
                "session": sess,
                "active_nav": "admin",
                "return_to_override": "/admin",
                "hosts": hosts,
                "issued_key": raw_key,
                "issued_host": host_id,
                "notice": f"Rotated key for {host_id}",
            },
        )

    @app.post("/admin/hosts/{host_id}/revoke")
    def admin_revoke_host(
        host_id: str,
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        try:
            revoke_host(conn, host_id, actor=sess["username"], channel="web")
        except IngestError as exc:
            if exc.status_code == 404:
                return RedirectResponse("/admin?error=host_not_found", status_code=303)
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        return RedirectResponse("/admin?notice=host_revoked", status_code=303)

    # ---- Admin: MFA Re-pair & Code Test ----
    @app.post("/admin/mfa/verify")
    def admin_mfa_verify(
        request: Request,
        csrf_token: str = Form(...),
        mfa_code: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        ip = _client_ip(request)
        bucket_user = f"mfa_verify:{sess['username']}"
        if is_login_rate_limited(conn, ip, bucket_user, cfg.login_max_failures, cfg.login_window_minutes):
            append_audit(conn, actor=sess["username"], channel="web", action="auth.mfa_verify_rate_limited", target=ip)
            return RedirectResponse("/admin?error=mfa_rate_limited", status_code=303)
        user = conn.execute("SELECT * FROM users WHERE id = ?", (int(sess["user_id"]),)).fetchone()
        if not user:
            return RedirectResponse("/login", status_code=303)
        try:
            secret = decrypt_secret(str(user["totp_secret_enc"]), cfg.totp_enc_key)
        except (ValueError, binascii.Error):
            return RedirectResponse("/admin?error=mfa_verify_failed", status_code=303)
        matched = verify_totp_step(secret, mfa_code) is not None
        record_login_attempt(conn, ip, bucket_user, matched)
        append_audit(
            conn,
            actor=sess["username"],
            channel="web",
            action="auth.mfa_verify_ok" if matched else "auth.mfa_verify_failed",
            target=sess["username"],
        )
        q = "notice=mfa_verified" if matched else "error=mfa_verify_failed"
        return RedirectResponse(f"/admin?{q}", status_code=303)

    @app.post("/admin/mfa/reset", response_class=HTMLResponse)
    def admin_mfa_reset(
        request: Request,
        csrf_token: str = Form(...),
        current_password: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        ip = _client_ip(request)
        bucket_user = f"mfa_reset:{sess['username']}"
        if is_login_rate_limited(conn, ip, bucket_user, cfg.login_max_failures, cfg.login_window_minutes):
            append_audit(conn, actor=sess["username"], channel="web", action="auth.mfa_reset_rate_limited", target=ip)
            return RedirectResponse("/admin?error=mfa_rate_limited", status_code=303)
        uid = int(sess["user_id"])
        user = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if not user or not verify_password(current_password, str(user["password_hash"])):
            record_login_attempt(conn, ip, bucket_user, False)
            append_audit(conn, actor=sess["username"], channel="web", action="auth.mfa_reset_denied", target=sess["username"])
            return RedirectResponse("/admin?error=bad_password", status_code=303)

        record_login_attempt(conn, ip, bucket_user, True)
        new_secret = generate_totp_secret()
        uri = totp_uri(new_secret, sess["username"])
        try:
            qr_data_uri = qr_svg_data_uri(uri)
        except ValueError:
            return RedirectResponse("/admin?error=mfa_verify_failed", status_code=303)
        new_codes = generate_recovery_codes(10)
        now = utc_now_iso()
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "UPDATE users SET totp_secret_enc = ?, last_totp_step = 0, updated_at = ? WHERE id = ?",
                (encrypt_secret(new_secret, cfg.totp_enc_key), now, uid),
            )
            conn.execute("DELETE FROM mfa_recovery_codes WHERE user_id = ?", (uid,))
            for code in new_codes:
                conn.execute(
                    "INSERT INTO mfa_recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)",
                    (uid, hash_recovery_code(normalize_recovery_code(code), cfg.totp_enc_key), now),
                )
            conn.execute("DELETE FROM sessions WHERE user_id = ? AND id != ?", (uid, int(sess["id"])))
            append_audit(
                conn,
                actor=sess["username"],
                channel="web",
                action="auth.mfa_reset",
                target=sess["username"],
                details={"recovery_codes_issued": len(new_codes), "other_sessions_revoked": True},
                commit=False,
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

        hosts = [dict(r) for r in conn.execute("SELECT * FROM hosts ORDER BY host_id ASC").fetchall()]
        return templates.TemplateResponse(
            request,
            "admin_hosts.html",
            {
                "session": sess,
                "active_nav": "admin",
                "return_to_override": "/admin",
                "hosts": hosts,
                "mfa_totp_secret": new_secret,
                "mfa_totp_uri": uri,
                "mfa_qr_data_uri": qr_data_uri,
                "mfa_recovery_codes": new_codes,
                "notice": "Authenticator reset — scan the QR code and save the 10 new recovery codes now. Other sessions were signed out.",
            },
        )

    # ---- Admin: Maintenance & Housekeeping (NFR 11) ----
    @app.get("/admin/maintenance", response_class=HTMLResponse)
    def admin_maintenance_page(
        request: Request,
        notice: str = "",
        error: str = "",
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        policy = get_effective_housekeeping_policy(conn, cfg)
        eff = policy["values"]
        maint = get_maintenance_overview(
            conn,
            cfg.db_path,
            cfg.backup_dir,
            login_attempt_retain_days=eff["login_attempt_retain_days"],
            snapshot_retain_days=eff["snapshot_retain_days"],
            todo_archive_days=eff["todo_archive_days"],
            archived_todo_retain_days=eff["archived_todo_retain_days"],
            closed_pending_retain_days=eff["closed_pending_retain_days"],
            content_retain_days=eff["content_retain_days"],
            backup_keep_count=eff["backup_keep_count"],
        )
        deps = check_dependencies(conn, cfg)
        services = get_managed_services_status()
        return templates.TemplateResponse(
            request,
            "admin_maintenance.html",
            {
                "session": sess,
                "active_nav": "maintenance",
                "maint": maint,
                "policy": policy,
                "deps": deps,
                "services": services,
                "notice": _NOTICE_MESSAGES.get(notice, ""),
                "error": _ERROR_MESSAGES.get(error, ""),
            },
        )

    @app.post("/admin/maintenance/policy")
    def maint_policy_save(
        request: Request,
        csrf_token: str = Form(...),
        login_attempt_retain_days: str = Form(...),
        snapshot_retain_days: str = Form(...),
        todo_archive_days: str = Form(...),
        archived_todo_retain_days: str = Form(...),
        closed_pending_retain_days: str = Form(...),
        content_retain_days: str = Form(...),
        backup_keep_count: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        try:
            save_housekeeping_policy(
                conn,
                {
                    "login_attempt_retain_days": login_attempt_retain_days,
                    "snapshot_retain_days": snapshot_retain_days,
                    "todo_archive_days": todo_archive_days,
                    "archived_todo_retain_days": archived_todo_retain_days,
                    "closed_pending_retain_days": closed_pending_retain_days,
                    "content_retain_days": content_retain_days,
                    "backup_keep_count": backup_keep_count,
                },
                cfg,
                actor=sess["username"],
                channel="web",
            )
        except ValueError:
            return RedirectResponse("/admin/maintenance?error=policy_invalid", status_code=303)
        return RedirectResponse("/admin/maintenance?notice=policy_saved", status_code=303)

    @app.post("/admin/maintenance/policy/reset")
    def maint_policy_reset(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        reset_housekeeping_policy(conn, cfg, actor=sess["username"], channel="web")
        return RedirectResponse("/admin/maintenance?notice=policy_reset", status_code=303)

    @app.post("/admin/maintenance/mode")
    def maint_mode(
        request: Request,
        csrf_token: str = Form(...),
        enabled: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        flag = enabled.strip().lower() == "true"
        toggle_maintenance_mode(conn, flag, actor=sess["username"], channel="web")
        return RedirectResponse(f"/admin/maintenance?notice={'maint_on' if flag else 'maint_off'}", status_code=303)

    @app.post("/admin/maintenance/backup")
    def maint_backup(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        eff = get_effective_housekeeping_policy(conn, cfg)["values"]
        run_online_backup(conn, cfg.db_path, cfg.backup_dir, keep=eff["backup_keep_count"], actor=sess["username"])
        return RedirectResponse("/admin/maintenance?notice=backup_saved", status_code=303)

    @app.post("/admin/maintenance/prune-sessions")
    def maint_prune_sessions(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        eff = get_effective_housekeeping_policy(conn, cfg)["values"]
        prune_expired_sessions(
            conn,
            login_attempt_retain_days=eff["login_attempt_retain_days"],
            actor=sess["username"],
        )
        return RedirectResponse("/admin/maintenance?notice=sessions_pruned", status_code=303)

    @app.post("/admin/maintenance/prune-snapshots")
    def maint_prune_snapshots(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        eff = get_effective_housekeeping_policy(conn, cfg)["values"]
        prune_old_snapshots(conn, retain_days=eff["snapshot_retain_days"], actor=sess["username"])
        return RedirectResponse("/admin/maintenance?notice=snapshots_pruned", status_code=303)

    @app.post("/admin/maintenance/archive-todos")
    def maint_archive_todos(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        eff = get_effective_housekeeping_policy(conn, cfg)["values"]
        archive_completed_todos(conn, older_than_days=eff["todo_archive_days"], actor=sess["username"])
        return RedirectResponse("/admin/maintenance?notice=todos_archived", status_code=303)

    @app.post("/admin/maintenance/integrity")
    def maint_integrity(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        res = run_integrity_and_checkpoint(conn, actor=sess["username"])
        param = "notice=integrity_ok" if res["integrity_ok"] else "error=integrity_failed"
        return RedirectResponse(f"/admin/maintenance?{param}", status_code=303)

    @app.post("/admin/maintenance/reset-alerts")
    def maint_reset_alerts(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        reset_alert_cooldowns(conn, actor=sess["username"])
        return RedirectResponse("/admin/maintenance?notice=alerts_reset", status_code=303)

    @app.post("/admin/maintenance/test-alert")
    def maint_test_alert(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        res = dispatch_alert_if_needed(conn, cfg, "manual_test", "Admin webhook test", force=True)
        q = "notice=alert_sent" if res["sent"] else "error=alert_failed"
        return RedirectResponse(f"/admin/maintenance?{q}", status_code=303)

    @app.post("/admin/maintenance/run-housekeeping")
    async def maint_run_housekeeping(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        try:
            out = await asyncio.to_thread(
                run_scheduled_housekeeping,
                cfg,
                actor=sess["username"],
                channel="web",
                ignore_maintenance_mode=True,
            )
            ok = out.get("status") == "succeeded" and not out.get("alerts")
            q = "notice=housekeeping_ran" if ok else "error=housekeeping_failed"
        except Exception as exc:
            try:
                append_audit(
                    conn,
                    actor=sess["username"],
                    channel="web",
                    action="housekeeping.manual_run_failed",
                    target="housekeeping",
                    details={"error": type(exc).__name__},
                )
            except Exception:
                pass
            q = "error=housekeeping_failed"
        return RedirectResponse(f"/admin/maintenance?{q}", status_code=303)

    @app.post("/admin/maintenance/run-digest")
    async def maint_run_digest(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        try:
            out = await asyncio.to_thread(run_morning_digest, cfg)
            ok = out.get("status") in ("succeeded", "completed_with_errors")
            append_audit(
                conn,
                actor=sess["username"],
                channel="web",
                action="digest.manual_run",
                target="digest",
                details={"status": out.get("status", "unknown")},
            )
            q = "notice=digest_ran" if ok else "error=digest_failed"
        except Exception as exc:
            append_audit(
                conn,
                actor=sess["username"],
                channel="web",
                action="digest.manual_run_failed",
                target="digest",
                details={"error": type(exc).__name__},
            )
            q = "error=digest_failed"
        return RedirectResponse(f"/admin/maintenance?{q}", status_code=303)

    @app.post("/admin/maintenance/service/{service_key}/restart")
    async def maint_restart_service(
        service_key: str,
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        try:
            res = await asyncio.to_thread(
                restart_managed_service, conn, service_key, actor=sess["username"], channel="web"
            )
        except ValueError:
            return RedirectResponse("/admin/maintenance?error=service_unknown", status_code=303)

        if res.get("self_restart"):
            if not self_restart_event.is_set():
                self_restart_event.set()

                def _delayed_sigterm() -> None:
                    time.sleep(0.35)
                    os.kill(os.getpid(), signal.SIGTERM)

                threading.Thread(target=_delayed_sigterm, daemon=True).start()
            return RedirectResponse("/admin/maintenance?notice=hub_restarting", status_code=303)

        q = "notice=service_restarted" if res.get("ok") else "error=service_restart_denied"
        return RedirectResponse(f"/admin/maintenance?{q}", status_code=303)

    @app.get("/admin/audit/export")
    def admin_audit_export(request: Request, conn: sqlite3.Connection = Depends(get_conn)) -> Response:
        require_session(request, conn)
        return StreamingResponse(
            iter_audit_jsonl(conn),
            media_type="application/x-ndjson",
            headers={"Content-Disposition": 'attachment; filename="audit-log.jsonl"'},
        )

    @app.get("/admin/audit/verify")
    def admin_audit_verify(request: Request, conn: sqlite3.Connection = Depends(get_conn)) -> dict[str, Any]:
        require_session(request, conn)
        return verify_audit_chain(conn)

    # ---- Host Snapshot Ingest API (NFR 2, 3, 6, 9, 10) ----
    @app.post("/api/v1/ingest")
    async def api_ingest(
        request: Request,
        authorization: str | None = Header(default=None),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> JSONResponse:
        # Check Bearer presence & rate limit BEFORE buffering body (F-08 / CR-004)
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Unauthorized host credentials")
        bearer = authorization[7:].strip()
        if not bearer:
            raise HTTPException(status_code=401, detail="Unauthorized host credentials")
        if not _allow_ingest_rate(_client_ip(request)):
            raise HTTPException(status_code=429, detail="Ingest rate limit exceeded")

        raw = await _read_bounded_body(request, MAX_INGEST_BYTES)
        try:
            payload = json.loads(raw.decode("utf-8"))
            snap = HostSnapshotIn.model_validate(payload)
        except ValidationError as exc:
            # Never echo input_value (may contain rejected secret-like tokens) (CR-004)
            safe_errs = [
                {"loc": list(e.get("loc", ())), "type": e.get("type", ""), "msg": e.get("msg", "")}
                for e in exc.errors(include_input=False)
            ]
            return JSONResponse(status_code=422, content={"detail": "Invalid snapshot payload", "errors": safe_errs})
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPException(status_code=422, detail="Invalid JSON snapshot payload")

        try:
            host_row = await asyncio.to_thread(authenticate_host, conn, snap.host_id, bearer)
            res = await asyncio.to_thread(ingest_snapshot, conn, str(host_row["host_id"]), snap, channel="api")
        except IngestError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        return JSONResponse(status_code=200, content=res)

    # ---- Slack Webhooks (HMAC-SHA256 + replay dedup + team/user allowlist) ----
    @app.post("/webhooks/slack/commands")
    async def slack_commands(
        request: Request,
        x_slack_request_timestamp: str | None = Header(default=None),
        x_slack_signature: str | None = Header(default=None),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> JSONResponse:
        raw = await _read_bounded_body(request, _MAX_WEBHOOK_BYTES)
        if not verify_slack_signature(
            cfg.slack_signing_secret, x_slack_request_timestamp, x_slack_signature, raw
        ) or not _check_and_record_slack_sig(x_slack_signature):
            raise HTTPException(status_code=401, detail="Invalid Slack signature")
        try:
            form = urllib.parse.parse_qs(raw.decode("utf-8"))
        except UnicodeDecodeError:
            raise HTTPException(status_code=400, detail="Invalid form encoding")
        team_id = _safe_sanitize((form.get("team_id") or [""])[0], 64)
        user_id = _safe_sanitize((form.get("user_id") or [""])[0], 64)
        if not is_slack_actor_allowed(cfg, team_id, user_id):
            raise HTTPException(status_code=403, detail="Unauthorized Slack actor")
        raw_text = (form.get("text") or [""])[0]
        raw_parts = raw_text.strip().split(None, 1)
        text = _safe_sanitize(raw_text, 240)
        parts = text.split(None, 1)
        cmd = parts[0].lower() if parts else "summary"
        arg = parts[1].strip() if len(parts) > 1 else ""

        if raw_parts and raw_parts[0].lower() == "add" and (not arg or cmd != "add"):
            return JSONResponse({"response_type": "ephemeral", "text": "Invalid or rejected to-do text"})
        if cmd == "add" and arg:
            try:
                spec = TodoCreateIn(title=arg)
            except ValidationError:
                return JSONResponse({"response_type": "ephemeral", "text": "Invalid to-do text"})
            todo = await asyncio.to_thread(_create_todo, conn, spec, actor=user_id, channel="slack")
            return JSONResponse({"response_type": "ephemeral", "text": f"Added [T{todo['id']}] {_clean_line(todo['title'], True, 160)}"})
        if cmd == "done" and _ASCII_DIGITS_RE.fullmatch(arg.lstrip("tT")):
            tid = int(arg.lstrip("tT"))
            ok = await asyncio.to_thread(
                _mutate_todo_status, conn, tid, "done", expected_version=None, actor=user_id, channel="slack"
            )
            return JSONResponse({"response_type": "ephemeral", "text": f"Marked T{tid} done" if ok else f"T{tid} not found"})
        if cmd == "refresh":
            res = await refresh_on_demand(conn, cfg, actor=user_id, channel="slack")
            return JSONResponse({"response_type": "ephemeral", "text": format_plain_digest(res["summary"], cfg.app_base_url, escape_mrkdwn=True)})
        summary = await asyncio.to_thread(build_summary, conn, cfg)
        return JSONResponse({"response_type": "ephemeral", "text": format_plain_digest(summary, cfg.app_base_url, escape_mrkdwn=True)})

    @app.post("/webhooks/slack/actions")
    async def slack_actions(
        request: Request,
        x_slack_request_timestamp: str | None = Header(default=None),
        x_slack_signature: str | None = Header(default=None),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> JSONResponse:
        raw = await _read_bounded_body(request, _MAX_WEBHOOK_BYTES)
        if not verify_slack_signature(
            cfg.slack_signing_secret, x_slack_request_timestamp, x_slack_signature, raw
        ) or not _check_and_record_slack_sig(x_slack_signature):
            raise HTTPException(status_code=401, detail="Invalid Slack signature")
        try:
            form = urllib.parse.parse_qs(raw.decode("utf-8"))
            payload = json.loads((form.get("payload") or ["{}"])[0])
            if not isinstance(payload, dict):
                raise ValueError("payload must be dict")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid Slack action payload")
        team_obj = payload.get("team") if isinstance(payload.get("team"), dict) else {}
        user_obj = payload.get("user") if isinstance(payload.get("user"), dict) else {}
        team_id = _safe_sanitize(str(team_obj.get("id", "")), 64)
        user_id = _safe_sanitize(str(user_obj.get("id", "")), 64)
        if not is_slack_actor_allowed(cfg, team_id, user_id):
            raise HTTPException(status_code=403, detail="Unauthorized Slack actor")
        actions = payload.get("actions") if isinstance(payload.get("actions"), list) else []
        if not actions or not isinstance(actions[0], dict):
            return JSONResponse({"text": "No action"})
        aid = str(actions[0].get("action_id", ""))
        if aid == "occ_refresh":
            res = await refresh_on_demand(conn, cfg, actor=user_id, channel="slack")
            return JSONResponse({"text": format_plain_digest(res["summary"], cfg.app_base_url, escape_mrkdwn=True)})
        if aid.startswith(("todo_done:", "todo_snooze:")):
            prefix, tid_str = aid.split(":", 1)
            if not _ASCII_DIGITS_RE.fullmatch(tid_str):
                return JSONResponse(status_code=400, content={"text": "Invalid to-do ID"})
            tid = int(tid_str)
            new_st = "done" if prefix == "todo_done" else "snoozed"
            ok = await asyncio.to_thread(
                _mutate_todo_status, conn, tid, new_st, expected_version=None, actor=user_id, channel="slack"
            )
            return JSONResponse({"text": f"Updated T{tid} -> {new_st}" if ok else f"T{tid} not found"})
        return JSONResponse({"text": "Unsupported action"})

    # ---- Telegram Webhook (secret-token BEFORE parsing + chat_id/from.id allowlists) ----
    @app.post("/webhooks/telegram")
    async def telegram_webhook(
        request: Request,
        x_telegram_bot_api_secret_token: str | None = Header(default=None),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> JSONResponse:
        if (
            not cfg.telegram_webhook_secret
            or not x_telegram_bot_api_secret_token
            or not hmac.compare_digest(
                cfg.telegram_webhook_secret.encode("utf-8"),
                x_telegram_bot_api_secret_token.strip().encode("utf-8"),
            )
        ):
            raise HTTPException(status_code=403, detail="Unauthorized Telegram webhook")

        raw = await _read_bounded_body(request, _MAX_WEBHOOK_BYTES)
        try:
            update = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPException(status_code=400, detail="Invalid JSON payload")
        if not isinstance(update, dict):
            raise HTTPException(status_code=400, detail="Update must be JSON object")

        cb = update.get("callback_query") if isinstance(update.get("callback_query"), dict) else None
        msg = update.get("message") if isinstance(update.get("message"), dict) else None
        if cb:
            cb_msg = cb.get("message") if isinstance(cb.get("message"), dict) else {}
            cb_chat = cb_msg.get("chat") if isinstance(cb_msg.get("chat"), dict) else {}
            chat_id = cb_chat.get("id")
            cb_from = cb.get("from") if isinstance(cb.get("from"), dict) else {}
            user_id = cb_from.get("id")
        elif msg:
            m_chat = msg.get("chat") if isinstance(msg.get("chat"), dict) else {}
            chat_id = m_chat.get("id")
            m_from = msg.get("from") if isinstance(msg.get("from"), dict) else {}
            user_id = m_from.get("id")
        else:
            raise HTTPException(status_code=400, detail="Unsupported Telegram update")

        if not verify_telegram_webhook(
            cfg.telegram_webhook_secret,
            x_telegram_bot_api_secret_token,
            cfg.telegram_allowed_chat_ids,
            chat_id,
            cfg.telegram_allowed_user_ids,
            user_id,
        ):
            raise HTTPException(status_code=403, detail="Unauthorized Telegram webhook")

        actor = f"tg:{chat_id}"
        if cb:
            data = str(cb.get("data", ""))
            if data == "refresh":
                res = await refresh_on_demand(conn, cfg, actor=actor, channel="telegram")
                return JSONResponse({"ok": True, "reply": format_plain_digest(res["summary"], cfg.app_base_url)})
            if data.startswith(("todo_done:", "todo_snooze:")):
                prefix, tid_str = data.split(":", 1)
                if not _ASCII_DIGITS_RE.fullmatch(tid_str):
                    return JSONResponse(status_code=400, content={"ok": False, "reply": "Invalid ID"})
                tid = int(tid_str)
                new_st = "done" if prefix == "todo_done" else "snoozed"
                ok = await asyncio.to_thread(
                    _mutate_todo_status, conn, tid, new_st, expected_version=None, actor=actor, channel="telegram"
                )
                return JSONResponse({"ok": ok, "reply": f"Updated T{tid} -> {new_st}" if ok else f"T{tid} not found"})
            return JSONResponse({"ok": False, "reply": "Unknown action"})

        raw_text = str((msg or {}).get("text", ""))
        raw_parts = raw_text.strip().split(None, 1)
        text = _safe_sanitize(raw_text, 240)
        parts = text.split(None, 1)
        cmd = parts[0].lower() if parts else ""
        arg = parts[1].strip() if len(parts) > 1 else ""
        if raw_parts and raw_parts[0].lower() == "/add" and (not arg or cmd != "/add"):
            return JSONResponse({"ok": False, "reply": "Invalid or rejected to-do text"})
        if cmd == "/add" and arg:
            try:
                spec = TodoCreateIn(title=arg)
            except ValidationError:
                return JSONResponse({"ok": False, "reply": "Invalid to-do text"})
            todo = await asyncio.to_thread(_create_todo, conn, spec, actor=actor, channel="telegram")
            return JSONResponse({"ok": True, "reply": f"Added [T{todo['id']}] {todo['title']}"})
        if cmd == "/done" and _ASCII_DIGITS_RE.fullmatch(arg.lstrip("tT")):
            tid = int(arg.lstrip("tT"))
            ok = await asyncio.to_thread(
                _mutate_todo_status, conn, tid, "done", expected_version=None, actor=actor, channel="telegram"
            )
            return JSONResponse({"ok": ok, "reply": f"Marked T{tid} done" if ok else f"T{tid} not found"})
        if cmd == "/refresh":
            res = await refresh_on_demand(conn, cfg, actor=actor, channel="telegram")
            return JSONResponse({"ok": True, "reply": format_plain_digest(res["summary"], cfg.app_base_url)})
        summary = await asyncio.to_thread(build_summary, conn, cfg)
        return JSONResponse({"ok": True, "reply": format_plain_digest(summary, cfg.app_base_url)})

    # ---- Admin: RSS & Atom Feeds ----
    @app.get("/admin/feeds", response_class=HTMLResponse)
    def admin_feeds_page(
        request: Request,
        notice: str = "",
        error: str = "",
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        feeds = [dict(r) for r in conn.execute("SELECT * FROM feed_sources ORDER BY id DESC").fetchall()]
        return templates.TemplateResponse(
            request,
            "admin_feeds.html",
            {
                "session": sess,
                "active_nav": "feeds",
                "feeds": feeds,
                "notice": _NOTICE_MESSAGES.get(notice, ""),
                "error": _ERROR_MESSAGES.get(error, ""),
            },
        )

    @app.post("/admin/feeds")
    def admin_feeds_create(
        request: Request,
        csrf_token: str = Form(...),
        name: str = Form(...),
        url: str = Form(...),
        kind: str = Form("news"),
        category: str = Form(""),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        try:
            spec = FeedSourceCreateIn(name=name, url=url, kind=kind, category=category)
        except (ValidationError, ValueError):
            return RedirectResponse("/admin/feeds?error=feed_invalid", status_code=303)
        now = utc_now_iso()
        conn.execute("BEGIN IMMEDIATE")
        try:
            try:
                cur = conn.execute(
                    """
                    INSERT INTO feed_sources (name, url, kind, category, enabled, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 1, ?, ?)
                    """,
                    (spec.name, spec.url, spec.kind, spec.category, now, now),
                )
            except sqlite3.IntegrityError:
                conn.rollback()
                return RedirectResponse("/admin/feeds?error=feed_duplicate", status_code=303)
            fid = int(cur.lastrowid or 0)
            append_audit(
                conn,
                actor=sess["username"],
                channel="web",
                action="feed.create",
                target=f"feed:{fid}",
                details={"name": spec.name, "kind": spec.kind},
                commit=False,
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return RedirectResponse("/admin/feeds?notice=feed_added", status_code=303)

    @app.post("/admin/feeds/poll")
    async def admin_feeds_poll_all(
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        res = await asyncio.to_thread(poll_all_feeds, conn)
        await asyncio.to_thread(
            append_audit,
            conn,
            actor=sess["username"],
            channel="web",
            action="feed.poll_all",
            target="feed_sources",
            details={"polled": res["polled"], "succeeded": res["succeeded"], "failed": res["failed"]},
        )
        q = "notice=feed_polled" if res["failed"] == 0 else "error=feed_poll_error"
        return RedirectResponse(f"/admin/feeds?{q}", status_code=303)

    @app.post("/admin/feeds/{feed_id}/poll")
    async def admin_feeds_poll_one(
        feed_id: int,
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        row = conn.execute("SELECT * FROM feed_sources WHERE id = ?", (feed_id,)).fetchone()
        if not row:
            return RedirectResponse("/admin/feeds?error=feed_not_found", status_code=303)
        res = await asyncio.to_thread(poll_feed, conn, dict(row))
        await asyncio.to_thread(
            append_audit,
            conn,
            actor=sess["username"],
            channel="web",
            action="feed.poll_one",
            target=f"feed:{feed_id}",
            details={"ok": bool(res.get("ok")), "items": int(res.get("items", 0))},
        )
        q = "notice=feed_polled" if res.get("ok") else "error=feed_poll_error"
        return RedirectResponse(f"/admin/feeds?{q}", status_code=303)

    @app.post("/admin/feeds/{feed_id}/toggle")
    def admin_feeds_toggle(
        feed_id: int,
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT enabled FROM feed_sources WHERE id = ?", (feed_id,)).fetchone()
            if not row:
                conn.rollback()
                return RedirectResponse("/admin/feeds?error=feed_not_found", status_code=303)
            new_enabled = 0 if int(row["enabled"]) else 1
            conn.execute(
                "UPDATE feed_sources SET enabled = ?, updated_at = ? WHERE id = ?",
                (new_enabled, utc_now_iso(), feed_id),
            )
            append_audit(
                conn,
                actor=sess["username"],
                channel="web",
                action="feed.toggle",
                target=f"feed:{feed_id}",
                details={"enabled": bool(new_enabled)},
                commit=False,
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return RedirectResponse("/admin/feeds?notice=feed_toggled", status_code=303)

    @app.post("/admin/feeds/{feed_id}/delete")
    def admin_feeds_delete(
        feed_id: int,
        request: Request,
        csrf_token: str = Form(...),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> Response:
        sess = require_session(request, conn)
        require_csrf(sess, csrf_token)
        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute("DELETE FROM feed_sources WHERE id = ?", (feed_id,))
            if cur.rowcount == 0:
                conn.rollback()
                return RedirectResponse("/admin/feeds?error=feed_not_found", status_code=303)
            append_audit(
                conn,
                actor=sess["username"],
                channel="web",
                action="feed.delete",
                target=f"feed:{feed_id}",
                commit=False,
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return RedirectResponse("/admin/feeds?notice=feed_deleted", status_code=303)

    # ---- Generic REST Content Push API ----
    @app.post("/api/v1/content")
    async def api_content_push(
        request: Request,
        authorization: str | None = Header(default=None),
        conn: sqlite3.Connection = Depends(get_conn),
    ) -> JSONResponse:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="Unauthorized host credentials")
        bearer = authorization[7:].strip()
        if not bearer:
            raise HTTPException(status_code=401, detail="Unauthorized host credentials")
        if not _allow_ingest_rate(_client_ip(request)):
            raise HTTPException(status_code=429, detail="Content push rate limit exceeded")

        raw = await _read_bounded_body(request, MAX_CONTENT_PUSH_BYTES)
        try:
            payload = json.loads(raw.decode("utf-8"))
            batch = ContentPushBatchIn.model_validate(payload)
        except ValidationError as exc:
            safe_errs = [
                {"loc": list(e.get("loc", ())), "type": e.get("type", ""), "msg": e.get("msg", "")}
                for e in exc.errors(include_input=False)
            ]
            return JSONResponse(status_code=422, content={"detail": "Invalid content payload", "errors": safe_errs})
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HTTPException(status_code=422, detail="Invalid JSON content payload")

        try:
            host_row = await asyncio.to_thread(authenticate_host, conn, batch.host_id, bearer)
        except IngestError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        caps = set(json.loads(str(host_row["capabilities_json"])))
        if "content" not in caps:
            raise HTTPException(status_code=403, detail=f"Host {batch.host_id!r} lacks 'content' capability")

        stored = await asyncio.to_thread(
            upsert_content_items, conn, batch.items, origin="api", source_host=batch.host_id
        )
        await asyncio.to_thread(
            append_audit,
            conn,
            actor=batch.host_id,
            channel="api",
            action="content.pushed",
            target=batch.host_id,
            details={"count": stored},
        )
        return JSONResponse(status_code=200, content={"accepted": True, "stored": stored})


    return app
