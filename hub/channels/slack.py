"""Slack adapter: mrkdwn-escaped Block Kit via occ-keyproxy + HMAC-SHA256 & replay/allowlist verification."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from typing import Any

import httpx

from ..config import Settings
from ..models import sanitize_text
from .base import format_plain_digest

_MAX_API_RESP_BYTES = 64 * 1024
_SLACK_ERROR_CODE_RE = re.compile(r"^[a-z0-9_]{1,64}$")


def _trim_slack_mrkdwn(text: str, max_len: int = 2900) -> str:
    """Truncate Slack mrkdwn text without splitting &amp;, &lt;, or &gt; entities."""
    if len(text) <= max_len:
        return text
    cut = text[:max_len]
    amp = cut.rfind("&")
    if amp != -1 and cut.find(";", amp) == -1 and len(cut) - amp <= 5:
        cut = cut[:amp]
    return cut


def escape_slack_mrkdwn(text: str) -> str:
    """Escape &, <, > so untrusted text cannot inject <!channel> pings or spoofed links."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def verify_slack_signature(
    signing_secret: str,
    timestamp_header: str | None,
    signature_header: str | None,
    raw_body: bytes,
    *,
    now: int | None = None,
    max_skew_seconds: int = 300,
) -> bool:
    """Verify Slack v0 HMAC-SHA256 signature with 5-minute replay-window protection."""
    secret = signing_secret.strip() if isinstance(signing_secret, str) else ""
    if not secret or not timestamp_header or not signature_header:
        return False
    try:
        req_ts = int(timestamp_header)
    except ValueError:
        return False
    cur_ts = now if now is not None else int(time.time())
    if abs(cur_ts - req_ts) > max_skew_seconds:
        return False
    basestring = b"v0:" + str(req_ts).encode("ascii") + b":" + raw_body
    expected = "v0=" + hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode("utf-8"), signature_header.strip().encode("utf-8"))


def is_slack_actor_allowed(
    settings: Settings, team_id: str | None, user_id: str | None
) -> bool:
    """Fail-closed allowlist check for Slack workspace & user IDs."""
    if not settings.slack_allowed_team_ids or not settings.slack_allowed_user_ids:
        return False
    if not team_id or not user_id:
        return False
    team_b = team_id.strip().encode("utf-8")
    user_b = user_id.strip().encode("utf-8")
    if not team_b or not user_b:
        return False
    allowed_teams = [t.strip().encode("utf-8") for t in settings.slack_allowed_team_ids if t.strip()]
    allowed_users = [u.strip().encode("utf-8") for u in settings.slack_allowed_user_ids if u.strip()]
    if not allowed_teams or not allowed_users:
        return False
    team_ok = any(hmac.compare_digest(t, team_b) for t in allowed_teams)
    user_ok = any(hmac.compare_digest(u, user_b) for u in allowed_users)
    return team_ok and user_ok


def build_slack_blocks(
    summary: dict[str, Any], base_url: str = "", *, include_actions: bool = False
) -> list[dict[str, Any]]:
    safe_text = _trim_slack_mrkdwn(escape_slack_mrkdwn(format_plain_digest(summary, base_url)), 2900)
    try:
        gen_date = sanitize_text(str(summary["generated_at"])[:10], 32)
    except ValueError:
        gen_date = ""
    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"Ops Command Center Summary — {gen_date}"},
        },
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": safe_text},
        },
    ]
    if include_actions:
        action_elements: list[dict[str, Any]] = [
            {
                "type": "button",
                "text": {"type": "plain_text", "text": "Refresh Now"},
                "action_id": "occ_refresh",
                "value": "refresh",
            }
        ]
        open_todos = [t for t in summary["sections"]["todos"] if t.get("status") == "open"]
        if open_todos:
            first_id = open_todos[0].get("id")
            if isinstance(first_id, int) and not isinstance(first_id, bool) and first_id > 0:
                action_elements.append(
                    {
                        "type": "button",
                        "style": "primary",
                        "text": {"type": "plain_text", "text": f"Done T{first_id}"},
                        "action_id": f"todo_done:{first_id}",
                        "value": str(first_id),
                    }
                )
                action_elements.append(
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": f"Snooze T{first_id}"},
                        "action_id": f"todo_snooze:{first_id}",
                        "value": str(first_id),
                    }
                )
        blocks.append({"type": "actions", "elements": action_elements})
    return blocks


def send_slack_digest(settings: Settings, summary: dict[str, Any], channel: str | None = None) -> dict[str, Any]:
    target = channel or settings.slack_default_channel
    if not target:
        return {"sent": False, "detail": "OCC_SLACK_DEFAULT_CHANNEL not configured"}
    include_actions = bool(settings.slack_signing_secret.strip())
    safe_text = _trim_slack_mrkdwn(escape_slack_mrkdwn(format_plain_digest(summary, settings.app_base_url)), 2900)
    payload = {
        "channel": target,
        "text": safe_text,
        "blocks": build_slack_blocks(summary, settings.app_base_url, include_actions=include_actions),
    }
    try:
        with httpx.Client(timeout=5.0, trust_env=False, follow_redirects=False) as client:
            resp = client.post(f"{settings.keyproxy_url}/v1/slack/post", json=payload)
            if not (200 <= resp.status_code < 300):
                return {"sent": False, "status_code": resp.status_code, "detail": "proxy error"}
            if len(resp.content) > _MAX_API_RESP_BYTES:
                return {"sent": False, "status_code": resp.status_code, "detail": "invalid slack response"}
            try:
                body = resp.json()
            except ValueError:
                return {"sent": False, "status_code": resp.status_code, "detail": "invalid slack response"}
            if isinstance(body, dict) and body.get("ok") is True:
                return {"sent": True, "status_code": resp.status_code, "detail": "ok"}
            raw_err = body.get("error") if isinstance(body, dict) else None
            if isinstance(raw_err, str):
                cleaned = raw_err.strip().lower()
                if _SLACK_ERROR_CODE_RE.fullmatch(cleaned):
                    try:
                        safe_err = sanitize_text(cleaned, 64) or "slack api error"
                    except ValueError:
                        safe_err = "slack api error"
                else:
                    safe_err = "slack api error"
            else:
                safe_err = "slack api error"
            return {"sent": False, "status_code": resp.status_code, "detail": safe_err}
    except Exception as exc:
        return {"sent": False, "detail": type(exc).__name__}
