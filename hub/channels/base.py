"""Shared digest formatting and ChannelAdapter protocol."""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Protocol

from ..models import format_display_date

_WS_RUN_RE = re.compile(r"\s+")


class ChannelAdapter(Protocol):
    name: str

    def send_digest(self, summary: dict[str, Any]) -> dict[str, Any]: ...


def _esc(text: str, escape_mrkdwn: bool) -> str:
    if not escape_mrkdwn:
        return text
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _clean_line(value: Any, escape_mrkdwn: bool, max_len: int = 200) -> str:
    """Strip CR/LF/control/format chars, collapse whitespace, cap length, and optionally escape mrkdwn."""
    raw = str(value)
    cleaned_chars = [
        " " if (ch in ("\r", "\n", "\t") or unicodedata.category(ch) in ("Cc", "Cf")) else ch
        for ch in raw
    ]
    text = _WS_RUN_RE.sub(" ", "".join(cleaned_chars)).strip()
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "…"
    return _esc(text, escape_mrkdwn)


def _safe_dashboard_url(raw_url: str, escape_mrkdwn: bool) -> str:
    cleaned = _clean_line(raw_url, False, max_len=512)
    if not cleaned.startswith(("http://", "https://")) or any(ch.isspace() for ch in cleaned):
        return ""
    return _esc(cleaned, escape_mrkdwn)


def format_plain_digest(summary: dict[str, Any], base_url: str = "", *, escape_mrkdwn: bool = False) -> str:
    """Format the 5-section Operations Daily Summary as scannable plain text."""
    sec = summary["sections"]
    hosts = summary["hosts"]
    conflicts = summary["conflicts"]

    gen_date = _clean_line(str(summary["generated_at"])[:10], escape_mrkdwn, max_len=32)
    lines: list[str] = [f"Ops Command Center Daily Summary ({gen_date})"]
    safe_url = _safe_dashboard_url(base_url, escape_mrkdwn) if base_url else ""
    if safe_url:
        lines.append(f"Dashboard: {safe_url}")

    if hosts:
        lines.append("\n[Hosts]")
        for h in hosts:
            lines.append(f"- {_clean_line(h['display_name'], escape_mrkdwn, 80)}: {_clean_line(h['badge'], escape_mrkdwn, 80)}")

    if conflicts:
        lines.append(f"\n[CONFLICTS: {len(conflicts)}]")
        for c in conflicts[:5]:
            lines.append(f"! {_clean_line(c['title'], escape_mrkdwn, 160)} — {_clean_line(c['conflict_detail'], escape_mrkdwn, 180)}")

    lines.append("\n1. Work Going On")
    lines.append("[Note: host/external data — verify before acting]")
    projects = sec["work_going_on"].get("projects", [])
    if projects:
        for item in projects[:6]:
            tag = " [REVIEW PENDING]" if "pending" in str(item.get("approval_status", "")).lower() else ""
            lines.append(f"- {_clean_line(item['title'], escape_mrkdwn, 160)} ({_clean_line(item['stage'], escape_mrkdwn, 48)}){tag}")
    else:
        lines.append("- No active projects synced yet.")

    lines.append("\n2. Where I Left Off")
    left = sec["where_left_off"]
    if left:
        for h in left[:5]:
            cps = len(h.get("checkpoints", []))
            ags = len(h.get("local_agents", []))
            dirty = sum(1 for g in h.get("git_pulse", []) if g.get("dirty_count", 0) > 0)
            lines.append(
                f"- {_clean_line(h['display_name'], escape_mrkdwn, 80)} "
                f"({_clean_line(h['badge'], escape_mrkdwn, 80)}): "
                f"{ags} agents, {cps} checkpoints, {dirty} dirty repos"
            )
    else:
        lines.append("- No host snapshots yet.")

    lines.append("\n3. Pending With Me")
    lines.append("[Note: host/external data — verify before acting]")
    pending = sec["pending_with_me"]
    if pending:
        for p in pending[:8]:
            pid = _clean_line(p["id"], escape_mrkdwn, 24)
            lines.append(f"- [P{pid}] {_clean_line(p['title'], escape_mrkdwn, 160)} ({_clean_line(p['source_host'], escape_mrkdwn, 48)})")
    else:
        lines.append("- Nothing pending.")

    lines.append("\n4. Reminders & To-Dos")
    todos = sec["todos"]
    if todos:
        for t in todos[:8]:
            tid = _clean_line(t["id"], escape_mrkdwn, 24)
            due = f" (due {_clean_line(format_display_date(t['due_at']), escape_mrkdwn, 32)})" if t.get("due_at") else ""
            lines.append(f"- [T{tid}] {_clean_line(t['title'], escape_mrkdwn, 160)}{due}")
    else:
        lines.append("- No open to-dos.")

    lines.append("\n5. News & Highlights")
    lines.append("[Note: external data — verify before acting]")
    hl = sec["news_and_highlights"]["headlines"]
    if hl:
        for item in hl[:5]:
            lines.append(f"- {_clean_line(item['title'], escape_mrkdwn, 180)}")
    else:
        lines.append("- No headlines available.")

    return "\n".join(lines)
