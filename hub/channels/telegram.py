"""Telegram adapter: outbound via occ-keyproxy + secret-token, chat_id & user_id allowlist verification."""

from __future__ import annotations

import hmac
import re
from typing import Any

import httpx

from ..config import Settings
from ..models import sanitize_text
from .base import format_plain_digest

_MAX_API_RESP_BYTES = 64 * 1024
_TG_TOKEN_RE = re.compile(r"(?i)(?:bot)?\d{6,15}(?::|%3a)[A-Za-z0-9_-]{20,100}")


def verify_telegram_webhook(
    expected_secret: str,
    received_secret: str | None,
    allowed_chat_ids: tuple[str, ...],
    chat_id: str | int | None,
    allowed_user_ids: tuple[str, ...] = (),
    user_id: str | int | None = None,
) -> bool:
    """Verify Telegram secret-token header, chat_id allowlist, and optional from.id allowlist."""
    expected = expected_secret.strip() if isinstance(expected_secret, str) else ""
    if not expected or not received_secret or not allowed_chat_ids or chat_id is None:
        return False
    if not hmac.compare_digest(expected.encode("utf-8"), received_secret.strip().encode("utf-8")):
        return False
    cid_b = str(chat_id).strip().encode("utf-8")
    if not any(hmac.compare_digest(allowed.encode("utf-8"), cid_b) for allowed in allowed_chat_ids):
        return False
    if allowed_user_ids:
        if user_id is None:
            return False
        uid_b = str(user_id).strip().encode("utf-8")
        if not any(hmac.compare_digest(allowed.encode("utf-8"), uid_b) for allowed in allowed_user_ids):
            return False
    return True


def build_telegram_keyboard(summary: dict[str, Any]) -> dict[str, Any]:
    buttons: list[list[dict[str, str]]] = [
        [{"text": "Refresh Now", "callback_data": "refresh"}]
    ]
    open_todos = [t for t in summary["sections"]["todos"] if t.get("status") == "open"]
    if open_todos:
        tid = open_todos[0]["id"]
        buttons.append(
            [
                {"text": f"Done T{tid}", "callback_data": f"todo_done:{tid}"},
                {"text": f"Snooze T{tid}", "callback_data": f"todo_snooze:{tid}"},
            ]
        )
    return {"inline_keyboard": buttons}


def send_telegram_digest(
    settings: Settings, summary: dict[str, Any], chat_id: str | None = None
) -> dict[str, Any]:
    target = chat_id or (settings.telegram_allowed_chat_ids[0] if settings.telegram_allowed_chat_ids else "")
    if not target:
        return {"sent": False, "detail": "OCC_TELEGRAM_ALLOWED_CHAT_IDS not configured"}
    payload: dict[str, Any] = {
        "chat_id": target,
        "text": format_plain_digest(summary, settings.app_base_url)[:4000],
        "disable_web_page_preview": True,
    }
    if settings.telegram_webhook_secret.strip():
        payload["reply_markup"] = build_telegram_keyboard(summary)
    try:
        with httpx.Client(timeout=5.0, trust_env=False, follow_redirects=False) as client:
            resp = client.post(f"{settings.keyproxy_url}/v1/telegram/send", json=payload)
            if not (200 <= resp.status_code < 300):
                return {"sent": False, "status_code": resp.status_code, "detail": "proxy error"}
            if len(resp.content) > _MAX_API_RESP_BYTES:
                return {"sent": False, "status_code": resp.status_code, "detail": "invalid telegram response"}
            try:
                body = resp.json()
            except ValueError:
                return {"sent": False, "status_code": resp.status_code, "detail": "invalid telegram response"}
            if isinstance(body, dict) and body.get("ok") is True:
                return {"sent": True, "status_code": resp.status_code, "detail": "ok"}
            raw_err = body.get("description") if isinstance(body, dict) else None
            if isinstance(raw_err, str):
                if _TG_TOKEN_RE.search(raw_err):
                    safe_err = "telegram api error"
                else:
                    try:
                        safe_err = sanitize_text(raw_err, 120) or "telegram api error"
                    except ValueError:
                        safe_err = "telegram api error"
            else:
                safe_err = "telegram api error"
            return {"sent": False, "status_code": resp.status_code, "detail": safe_err}
    except Exception as exc:
        return {"sent": False, "detail": type(exc).__name__}
