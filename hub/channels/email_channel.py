"""Email adapter: full 5-section escaped HTML + plain-text digest via mail-keygate or SMTP TLS/SSL."""

from __future__ import annotations

import html
import smtplib
import ssl
from email.message import EmailMessage
from typing import Any

import httpx

from ..config import Settings
from ..models import format_display_date
from .base import _clean_line, _safe_dashboard_url, format_plain_digest


def render_email_html(summary: dict[str, Any], base_url: str = "") -> str:
    """Render all 5 sections + conflicts as escaped, email-client-safe HTML."""
    sec = summary["sections"]
    esc = html.escape

    def _li(text: str) -> str:
        return f"<li style='margin:4px 0;'>{esc(_clean_line(text, False, 240))}</li>"

    host_items = "".join(_li(f"{h['display_name']}: {h['badge']}") for h in summary["hosts"]) or _li("None enrolled")
    conflict_html = ""
    if summary.get("conflicts"):
        c_items = "".join(_li(f"{c['title']} — {c['conflict_detail']}") for c in summary["conflicts"][:5])
        conflict_html = f"<h2 style='font-size:15px;color:#b91c1c;'>Conflicts</h2><ul>{c_items}</ul>"

    work_items = "".join(
        _li(f"{w['title']} ({w['stage']})" + (" [REVIEW PENDING]" if "pending" in str(w.get("approval_status", "")).lower() else ""))
        for w in sec["work_going_on"].get("projects", [])[:8]
    ) or _li("No active projects synced yet")

    left_items = "".join(
        _li(f"{h['display_name']} ({h['badge']}): {len(h.get('local_agents', []))} agents, {len(h.get('checkpoints', []))} checkpoints")
        for h in sec.get("where_left_off", [])[:6]
    ) or _li("No host snapshots yet")

    pending_items = "".join(
        _li(f"[P{p['id']}] {p['title']} ({p['source_host']})") for p in sec["pending_with_me"][:10]
    ) or _li("Nothing pending")
    todo_items = "".join(
        _li(f"[T{t['id']}] {t['title']}" + (f" (due {format_display_date(t['due_at'])})" if t.get("due_at") else ""))
        for t in sec["todos"][:10]
    ) or _li("No open to-dos")
    news_items = "".join(
        _li(str(n["title"])) for n in sec["news_and_highlights"]["headlines"][:6]
    ) or _li("No headlines available")

    safe_url = _safe_dashboard_url(base_url, False)
    link_html = (
        f"<p><a href='{esc(safe_url)}' style='color:#2563eb;'>Open Ops Command Center</a></p>"
        if safe_url
        else ""
    )
    gen_date = _clean_line(str(summary.get("generated_at", ""))[:10], False, 32)
    return (
        "<!doctype html><html><body style='font-family:-apple-system,Segoe UI,sans-serif;"
        "color:#18181b;line-height:1.5;max-width:680px;margin:0 auto;padding:16px;'>"
        f"<h1 style='font-size:20px;margin:0 0 8px;'>Ops Command Center Daily Summary — {esc(gen_date)}</h1>"
        f"{link_html}{conflict_html}"
        f"<h2 style='font-size:15px;'>Hosts</h2><ul>{host_items}</ul>"
        f"<h2 style='font-size:15px;'>1. Work Going On</h2>"
        f"<p style='font-size:12px;color:#52525b;margin:0 0 6px;'>Host or external data — verify before acting.</p><ul>{work_items}</ul>"
        f"<h2 style='font-size:15px;'>2. Where I Left Off</h2><ul>{left_items}</ul>"
        f"<h2 style='font-size:15px;'>3. Pending With Me</h2>"
        f"<p style='font-size:12px;color:#52525b;margin:0 0 6px;'>Host or external data — verify before acting.</p><ul>{pending_items}</ul>"
        f"<h2 style='font-size:15px;'>4. Reminders &amp; To-Dos</h2><ul>{todo_items}</ul>"
        f"<h2 style='font-size:15px;'>5. News &amp; Highlights</h2>"
        f"<p style='font-size:12px;color:#52525b;margin:0 0 6px;'>External data — verify before acting.</p><ul>{news_items}</ul>"
        "</body></html>"
    )


def send_email_digest(settings: Settings, summary: dict[str, Any]) -> dict[str, Any]:
    gen_date = _clean_line(str(summary.get("generated_at", ""))[:10], False, 32)
    subject = f"Ops Command Center Daily Summary — {gen_date}"
    plain_body = format_plain_digest(summary, settings.app_base_url)
    html_body = render_email_html(summary, settings.app_base_url)

    if settings.mail_keygate_url:
        try:
            with httpx.Client(timeout=10.0, trust_env=False, follow_redirects=False) as client:
                resp = client.post(
                    f"{settings.mail_keygate_url}/v1/smtp/send",
                    json={
                        "subject": subject,
                        "text": plain_body,
                        "html": html_body,
                        "to": settings.email_to,
                    },
                )
                ok = 200 <= resp.status_code < 300
                return {"sent": ok, "via": "mail-keygate", "status_code": resp.status_code}
        except Exception as exc:
            return {"sent": False, "via": "mail-keygate", "detail": type(exc).__name__}

    if not (settings.smtp_host and settings.email_from and settings.email_to):
        return {"sent": False, "detail": "SMTP / mail-keygate not configured"}

    via = "smtp_ssl" if settings.smtp_port == 465 else "smtp_starttls"
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = settings.email_from
        msg["To"] = settings.email_to
        msg.set_content(plain_body)
        msg.add_alternative(html_body, subtype="html")
        ctx = ssl.create_default_context()
        if settings.smtp_port == 465:
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=10, context=ctx) as smtp:
                if settings.smtp_user and settings.smtp_password:
                    smtp.login(settings.smtp_user, settings.smtp_password)
                smtp.send_message(msg)
            return {"sent": True, "via": via}
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
            smtp.starttls(context=ctx)
            if settings.smtp_user and settings.smtp_password:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)
        return {"sent": True, "via": via}
    except Exception as exc:
        return {"sent": False, "via": via, "detail": type(exc).__name__}
