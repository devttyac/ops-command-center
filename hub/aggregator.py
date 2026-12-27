"""Unified 5-section Operations & Daily Summary builder + SSRF-safe on-demand refresh coordinator."""

from __future__ import annotations

import asyncio
import datetime as dt
import http.client
import json
import socket
import sqlite3
import ssl
import urllib.parse
from typing import Any

from .audit import append_audit, utc_now_iso
from .config import Settings
from .content import load_all_content
from .models import parse_utc_iso, resolve_and_validate_safe_https_url


def _human_age(collected_at: str | None) -> tuple[str, int]:
    if not collected_at:
        return "never", 999999
    try:
        ts = parse_utc_iso(collected_at)
    except ValueError:
        return "unknown", 999999
    raw_sec = (dt.datetime.now(dt.timezone.utc) - ts).total_seconds()
    if raw_sec < -300:
        return f"clock skew (+{int(abs(raw_sec) // 60)}m)", -1
    delta_min = max(0, int(raw_sec // 60))
    if delta_min < 2:
        return "just now", delta_min
    if delta_min < 60:
        return f"{delta_min}m ago", delta_min
    hours = delta_min // 60
    if hours < 48:
        return f"{hours}h ago", delta_min
    return f"{hours // 24}d ago", delta_min


def compute_host_freshness(host_row: dict[str, Any]) -> dict[str, Any]:
    """Compute honest freshness badge distinguishing always_on vs intermittent vs clock skew."""
    ttl = int(host_row.get("heartbeat_ttl_minutes") or 60)
    host_class = str(host_row.get("host_class") or "intermittent")
    age_label, age_min = _human_age(host_row.get("last_collected_at") or host_row.get("last_seen_at"))
    if not host_row.get("last_seen_at"):
        status = "never_seen"
        badge = "Pending first sync"
    elif age_min < 0:
        status = "clock_skew"
        badge = f"Clock skew ({age_label})"
    elif age_min <= ttl:
        status = "fresh"
        badge = f"Online ({age_label})"
    elif host_class == "always_on":
        status = "down"
        badge = f"OFFLINE ({age_label})"
    else:
        status = "offline_cached"
        badge = f"Offline — cached {age_label}"
    return {
        "host_id": host_row["host_id"],
        "display_name": host_row["display_name"],
        "host_class": host_class,
        "capabilities": json.loads(str(host_row.get("capabilities_json") or "[]")),
        "enabled": bool(host_row.get("enabled")),
        "status": status,
        "badge": badge,
        "age_label": age_label,
        "age_minutes": age_min,
        "last_sequence_no": int(host_row.get("last_sequence_no") or 0),
        "last_collected_at": host_row.get("last_collected_at"),
    }


def build_summary(conn: sqlite3.Connection, settings: Settings) -> dict[str, Any]:
    """Build the unified 5-section Operations Summary from SQLite + local content directory."""
    content = load_all_content(conn, settings.content_dir)
    host_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM hosts WHERE enabled = 1 AND revoked_at IS NULL ORDER BY host_id ASC"
        ).fetchall()
    ]
    hosts = [compute_host_freshness(h) for h in host_rows]
    enabled_ids = {h["host_id"] for h in hosts}

    latest_rows = conn.execute(
        """
        SELECT hs.host_id, hs.collected_at, hs.sequence_no, hs.payload_json
        FROM host_snapshots hs
        JOIN (
            SELECT host_id, MAX(sequence_no) AS max_seq
            FROM host_snapshots
            GROUP BY host_id
        ) m ON hs.host_id = m.host_id AND hs.sequence_no = m.max_seq
        """
    ).fetchall()

    projects: list[dict[str, Any]] = []
    where_left_off: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    host_map = {h["host_id"]: h for h in hosts}

    for row in latest_rows:
        hid = str(row["host_id"])
        if hid not in host_map:
            continue
        payload = json.loads(str(row["payload_json"]))
        h_info = host_map[hid]
        for proj in payload.get("projects", []):
            projects.append({**proj, "source_host": hid, "freshness": h_info["age_label"]})
        where_left_off.append(
            {
                "host_id": hid,
                "display_name": h_info["display_name"],
                "badge": h_info["badge"],
                "status": h_info["status"],
                "local_agents": payload.get("local_agents", []),
                "checkpoints": payload.get("checkpoints", []),
                "git_pulse": payload.get("git_pulse", []),
                "collected_at": row["collected_at"],
            }
        )

    now_iso = utc_now_iso()

    def _is_visible_pending(row: sqlite3.Row) -> bool:
        if str(row["source_type"]) == "conflict":
            parts = str(row["canonical_key"]).split(":")
            return len(parts) >= 5 and all(h in enabled_ids for h in parts[-2:])
        return str(row["source_host"]) in enabled_ids

    pending_rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT * FROM pending_items
            WHERE status = 'open' OR (status = 'snoozed' AND COALESCE(snoozed_until, '') <= ?)
            ORDER BY conflict_flag DESC,
                     CASE source_type
                         WHEN 'conflict' THEN 0
                         WHEN 'agent_blocked' THEN 1
                         WHEN 'project_gate' THEN 2
                         WHEN 'agent_done' THEN 3
                         WHEN 'session_checkpoint' THEN 4
                         WHEN 'session_pin' THEN 5
                         WHEN 'renewal' THEN 6
                         WHEN 'commitment' THEN 7
                         ELSE 8
                     END,
                     collected_at DESC
            """,
            (now_iso,),
        ).fetchall()
        if _is_visible_pending(r)
    ]
    for p in pending_rows:
        if int(p.get("conflict_flag") or 0):
            conflicts.append(p)

    todo_rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT * FROM todos
            WHERE status = 'open' OR (status = 'snoozed' AND COALESCE(snoozed_until, '') <= ?)
            ORDER BY CASE priority WHEN 'high' THEN 0 WHEN 'normal' THEN 1 ELSE 2 END,
                     COALESCE(NULLIF(due_at, ''), '9999-12-31') ASC,
                     id DESC
            """,
            (now_iso,),
        ).fetchall()
    ]

    return {
        "generated_at": now_iso,
        "hosts": hosts,
        "conflicts": conflicts,
        "section_trust_levels": {
            "work_going_on": "untrusted_host_and_external_data",
            "where_left_off": "untrusted_host_data",
            "pending_with_me": "untrusted_host_data",
            "todos": "operator_or_webhook_input",
            "news_and_highlights": "untrusted_external_data",
        },
        "sections": {
            "work_going_on": {
                "projects": projects,
                "briefings": content["briefings"],
                "inbox": content["inbox"],
                "trust_level": "untrusted_host_and_external_data",
            },
            "where_left_off": where_left_off,
            "pending_with_me": pending_rows,
            "todos": todo_rows,
            "news_and_highlights": {
                "headlines": content["headlines"],
                "concepts": content["concepts"],
                "content_available": content["available"],
                "trust_level": "untrusted_external_data",
            },
        },
    }


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect directly to a pre-validated IP while preserving TLS SNI and cert hostname verification."""

    def __init__(self, orig_host: str, pinned_ip: str, port: int = 443, timeout: float = 3.0) -> None:
        super().__init__(orig_host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._orig_host = orig_host
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._orig_host)


def _pinned_post(safe_url: str, pinned_ip: str, timeout_s: float) -> int:
    parsed = urllib.parse.urlparse(safe_url)
    orig_host = parsed.hostname or ""
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_hdr = f"[{orig_host}]" if ":" in orig_host else orig_host
    if port != 443:
        host_hdr = f"{host_hdr}:{port}"
    conn = _PinnedHTTPSConnection(orig_host, pinned_ip, port=port, timeout=timeout_s)
    try:
        conn.request("POST", path, body=b"", headers={"Host": host_hdr, "Content-Length": "0"})
        resp = conn.getresponse()
        return resp.status
    finally:
        conn.close()


async def _poll_single_host(host: dict[str, Any], timeout_s: float) -> dict[str, Any]:
    raw_url = str(host.get("refresh_url") or "").strip()
    if not raw_url:
        return {"host_id": host["host_id"], "status": "skipped", "detail": "push-only host"}
    try:
        safe_url, pinned_ip = await asyncio.to_thread(
            resolve_and_validate_safe_https_url, raw_url, allow_tailscale_cgnat=True
        )
    except ValueError as exc:
        return {"host_id": host["host_id"], "status": "blocked_ssrf", "detail": str(exc)}
    try:
        status_code = await asyncio.to_thread(_pinned_post, safe_url, pinned_ip, timeout_s)
        if 300 <= status_code < 400:
            return {"host_id": host["host_id"], "status": "redirect_refused", "http_status": status_code}
        return {
            "host_id": host["host_id"],
            "status": "polled" if status_code < 400 else "error",
            "http_status": status_code,
        }
    except Exception as exc:
        return {
            "host_id": host["host_id"],
            "status": "offline",
            "detail": type(exc).__name__,
        }


async def refresh_on_demand(
    conn: sqlite3.Connection,
    settings: Settings,
    *,
    actor: str = "admin",
    channel: str = "web",
) -> dict[str, Any]:
    """Re-scan content sources and poll reachable hosts concurrently with strict SSRF checks & timeout."""

    def _load_hosts() -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in conn.execute("SELECT * FROM hosts WHERE enabled = 1 AND revoked_at IS NULL").fetchall()
        ]

    host_rows = await asyncio.to_thread(_load_hosts)
    poll_results = await asyncio.gather(
        *(_poll_single_host(h, settings.host_refresh_timeout_s) for h in host_rows),
        return_exceptions=False,
    )
    summary = await asyncio.to_thread(build_summary, conn, settings)
    await asyncio.to_thread(
        append_audit,
        conn,
        actor=actor,
        channel=channel,
        action="summary.refresh",
        target="summary",
        details={"hosts_polled": len(poll_results)},
    )
    return {
        "refreshed_at": utc_now_iso(),
        "poll_results": list(poll_results),
        "summary": summary,
    }
