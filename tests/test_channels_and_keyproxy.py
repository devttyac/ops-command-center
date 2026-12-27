"""Tests for NFR 3 (occ-keyproxy, Slack HMAC/allowlist/mrkdwn, Telegram auth, Email escaping)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import http.server
import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from fastapi.testclient import TestClient

from hub.aggregator import refresh_on_demand
from hub.app import create_app
from hub.channels.email_channel import render_email_html, send_email_digest
from hub.channels.slack import escape_slack_mrkdwn, send_slack_digest
from hub.channels.telegram import send_telegram_digest
from hub.config import Settings
from hub.db import connect_db
from hub.digest_runner import DIGEST_JOB_KEY, run_morning_digest
from hub.ingest import enroll_host
from hub.models import HostEnrollIn
from proxy.occ_keyproxy import _default_forwarder, _read_key_file, make_server, redact_bytes


def _make_settings(tmp_path: Path) -> Settings:
    w1 = tmp_path / "content-demo"
    w1.mkdir(parents=True)
    return Settings(
        db_path=tmp_path / "cc.db",
        backup_dir=tmp_path / "backups",
        content_dir=w1,
        cookie_secure=False,
        session_secret="test-session-secret-0123456789abcdef",
        totp_enc_key="test-totp-key-0123456789abcdef",
        slack_signing_secret="slack-sign-secret-xyz",
        slack_allowed_team_ids=("T123",),
        slack_allowed_user_ids=("U1",),
        telegram_webhook_secret="tg-webhook-secret-xyz",
        telegram_allowed_chat_ids=("999111",),
        telegram_allowed_user_ids=("999111",),
    )


def _slack_sig(secret: str, ts: int, body: bytes) -> str:
    base = b"v0:" + str(ts).encode() + b":" + body
    return "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()


def test_occ_keyproxy_origin_rejection_and_secret_redaction(tmp_path: Path) -> None:
    key_dir = tmp_path / "keys"
    key_dir.mkdir()
    secret = "xoxb-" + "super-secret-token-1234567890"
    key_path = key_dir / "slack__bot.key"
    key_path.write_text(secret, encoding="utf-8")
    os.chmod(key_path, 0o600)

    # World-readable key MUST be refused by default strict_key_perms=True (R1-02)
    loose_path = key_dir / "telegram__bot.key"
    loose_path.write_text("12345:ABCDEF", encoding="utf-8")
    os.chmod(loose_path, 0o644)
    assert _read_key_file(key_dir, "telegram__bot.key") is None

    def fake_forward(url: str, headers: dict[str, str], body: bytes) -> tuple[int, bytes, str]:
        assert url == "https://slack.com/api/chat.postMessage"
        assert headers["Authorization"] == f"Bearer {secret}"
        return 200, json.dumps({"ok": True, "echo": secret}).encode("utf-8"), "application/json; charset=utf-8"

    srv = make_server(host="127.0.0.1", port=0, key_dir=key_dir, forwarder=fake_forward)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
            hdata = json.loads(resp.read().decode())
            assert hdata["routes"]["/v1/slack/post"] == "present"
            assert hdata["routes"]["/v1/telegram/send"] == "absent"

        # Origin header forbidden
        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/slack/post",
            data=b'{"channel":"C1","text":"hi"}',
            headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
            method="POST",
        )
        try:
            opener.open(bad_req, timeout=5)
            raise AssertionError("Origin header should be rejected")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403

        # Transfer-Encoding rejected (anti-smuggling)
        te_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/slack/post",
            data=b'{"channel":"C1","text":"hi"}',
            headers={"Content-Type": "application/json", "Transfer-Encoding": "gzip, chunked"},
            method="POST",
        )
        try:
            opener.open(te_req, timeout=5)
            raise AssertionError("Transfer-Encoding should be rejected")
        except urllib.error.HTTPError as exc:
            assert exc.code == 400

        # Valid request forwards and redacts reflected secret
        ok_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/slack/post",
            data=b'{"channel":"C1","text":"hi"}',
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(ok_req, timeout=5) as resp:
            body = resp.read().decode()
            assert secret not in body
            assert "[REDACTED]" in body
            assert resp.headers.get("Content-Type") == "application/json; charset=utf-8"
    finally:
        srv.shutdown()
        srv.server_close()

    assert b"abc123456" not in redact_bytes(b'{"k":"abc123456"}', "abc123456")


def test_real_loopback_forwarder_and_redirect_refusal() -> None:
    """Lane A real-TCP wire contract test for occ-keyproxy _default_forwarder (no redirect following)."""

    class UpstreamHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/leak")
                self.end_headers()
                return
            payload = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = http.server.HTTPServer(("127.0.0.1", 0), UpstreamHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        st, body, ct = _default_forwarder(
            f"http://127.0.0.1:{port}/ok",
            {"Content-Type": "application/json"},
            b'{"ping":1}',
        )
        assert st == 200
        assert json.loads(body.decode()) == {"ok": True}
        assert "application/json" in ct

        st_r, body_r, _ = _default_forwarder(
            f"http://127.0.0.1:{port}/redir",
            {"Content-Type": "application/json"},
            b'{"ping":1}',
        )
        assert st_r == 502
        assert b"redirect refused" in body_r
    finally:
        srv.shutdown()
        srv.server_close()


def test_refresh_on_demand_skips_push_only_and_blocks_ssrf(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    create_app(cfg)
    conn = connect_db(cfg.db_path)
    try:
        enroll_host(conn, HostEnrollIn(host_id="workstation-b", display_name="Workstation B", host_class="intermittent"))
        conn.execute(
            "INSERT INTO hosts (host_id, display_name, host_class, capabilities_json, api_key_hash, refresh_url, heartbeat_ttl_minutes, enabled, created_at) "
            "VALUES ('evil','Evil','intermittent','[]','h','http://127.0.0.1:4197/v1/slack/post',60,1,'2026-12-26T00:00:00Z')"
        )
        conn.commit()
        res = asyncio.run(refresh_on_demand(conn, cfg, actor="admin", channel="web"))
        by_id = {r["host_id"]: r["status"] for r in res["poll_results"]}
        assert by_id["workstation-b"] == "skipped"
        assert by_id["evil"] == "blocked_ssrf"
    finally:
        conn.close()


def test_slack_and_telegram_webhooks_allowlist_and_two_way_todo(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app)

    # Slack unauthorized user rejected even with valid signature (F-03)
    now_ts = int(time.time())
    unauth_raw = b"text=add+Hack&team_id=T123&user_id=UEVIL"
    r_unauth = client.post(
        "/webhooks/slack/commands",
        content=unauth_raw,
        headers={
            "X-Slack-Request-Timestamp": str(now_ts),
            "X-Slack-Signature": _slack_sig(cfg.slack_signing_secret, now_ts, unauth_raw),
        },
    )
    assert r_unauth.status_code == 403

    # Slack replay rejected
    old_ts = int(time.time()) - 600
    raw = b"text=add+Buy+milk&team_id=T123&user_id=U1"
    r_replay = client.post(
        "/webhooks/slack/commands",
        content=raw,
        headers={
            "X-Slack-Request-Timestamp": str(old_ts),
            "X-Slack-Signature": _slack_sig(cfg.slack_signing_secret, old_ts, raw),
        },
    )
    assert r_replay.status_code == 401

    # Valid Slack /pa add creates T1; duplicate signature rejected within window
    sig = _slack_sig(cfg.slack_signing_secret, now_ts, raw)
    r_add = client.post(
        "/webhooks/slack/commands",
        content=raw,
        headers={"X-Slack-Request-Timestamp": str(now_ts), "X-Slack-Signature": sig},
    )
    assert r_add.status_code == 200
    assert "T1" in r_add.json()["text"]
    r_dup = client.post(
        "/webhooks/slack/commands",
        content=raw,
        headers={"X-Slack-Request-Timestamp": str(now_ts), "X-Slack-Signature": sig},
    )
    assert r_dup.status_code == 401

    # Slack /pa add with empty/rejected sanitized arg returns explicit error
    rej_raw = b"text=add+%00&team_id=T123&user_id=U1"
    rej_ts = int(time.time()) + 1
    r_rej = client.post(
        "/webhooks/slack/commands",
        content=rej_raw,
        headers={
            "X-Slack-Request-Timestamp": str(rej_ts),
            "X-Slack-Signature": _slack_sig(cfg.slack_signing_secret, rej_ts, rej_raw),
        },
    )
    assert r_rej.status_code == 200
    assert "Invalid or rejected" in r_rej.json()["text"]

    # Valid Slack occ_refresh action returns digest text instead of "Unsupported action"
    import json as _json
    import urllib.parse as _up

    act_raw = (
        "payload="
        + _up.quote(
            _json.dumps(
                {
                    "team": {"id": "T123"},
                    "user": {"id": "U1"},
                    "actions": [{"action_id": "occ_refresh", "value": "refresh"}],
                }
            )
        )
    ).encode("utf-8")
    act_ts = int(time.time()) + 2
    r_act = client.post(
        "/webhooks/slack/actions",
        content=act_raw,
        headers={
            "X-Slack-Request-Timestamp": str(act_ts),
            "X-Slack-Signature": _slack_sig(cfg.slack_signing_secret, act_ts, act_raw),
        },
    )
    assert r_act.status_code == 200
    assert "Unsupported action" not in r_act.json()["text"]

    # Telegram wrong secret fails before JSON parsing (CR-005)
    r_tg_badsec = client.post("/webhooks/telegram", content=b"not-json")
    assert r_tg_badsec.status_code == 403

    # Unauthorized Telegram chat_id or from.id rejected
    r_tg_bad = client.post(
        "/webhooks/telegram",
        headers={"X-Telegram-Bot-Api-Secret-Token": cfg.telegram_webhook_secret},
        json={"message": {"chat": {"id": 999111}, "from": {"id": 222}, "text": "/summary"}},
    )
    assert r_tg_bad.status_code == 403

    # Authorized Telegram inline button marks T1 done across shared SQLite
    r_tg_done = client.post(
        "/webhooks/telegram",
        headers={"X-Telegram-Bot-Api-Secret-Token": cfg.telegram_webhook_secret},
        json={
            "callback_query": {
                "from": {"id": 999111},
                "message": {"chat": {"id": 999111}},
                "data": "todo_done:1",
            }
        },
    )
    assert r_tg_done.status_code == 200
    assert r_tg_done.json()["ok"] is True


def test_slack_mrkdwn_and_email_html_escape_untrusted_content() -> None:
    assert escape_slack_mrkdwn("<!channel> <https://evil|click> & test") == (
        "&lt;!channel&gt; &lt;https://evil|click&gt; &amp; test"
    )
    summary = {
        "generated_at": "2026-12-26T00:00:00Z",
        "hosts": [],
        "conflicts": [],
        "sections": {
            "work_going_on": {"projects": []},
            "where_left_off": [],
            "pending_with_me": [{"id": 1, "title": "<script>alert(1)</script>", "source_host": "vps"}],
            "todos": [],
            "news_and_highlights": {"headlines": [{"title": "<img src=x onerror=alert(2)>"}]},
        },
    }
    html_out = render_email_html(summary, "https://cc.example.ts.net")
    assert "<script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "&lt;img src=x onerror=alert(2)&gt;" in html_out


def test_outbound_digests_and_morning_runner(tmp_path: Path) -> None:
    """Real loopback TCP test for send_slack/telegram/email_digest + morning digest runner."""
    received: list[tuple[str, dict]] = []

    class StubHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                payload = b'{"status":"ok","routes":{}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            received.append((self.path, json.loads(raw.decode("utf-8"))))
            payload = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = http.server.HTTPServer(("127.0.0.1", 0), StubHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        spool_dir = tmp_path / "spool"
        spool_dir.mkdir()
        w1 = tmp_path / "content-demo"
        w1.mkdir()
        stub_url = f"http://127.0.0.1:{port}"
        cfg = Settings(
            db_path=tmp_path / "cc.db",
            backup_dir=tmp_path / "backups",
            content_dir=w1,
            keyproxy_url=stub_url,
            mail_keygate_url=stub_url,
                        session_secret="test-session-secret-0123456789abcdef",
            totp_enc_key="test-totp-key-0123456789abcdef",
            slack_default_channel="C123",
            telegram_allowed_chat_ids=("999111",),
            email_to="operator@example.com",
        )
        summary = {
            "generated_at": "2026-12-26T00:00:00Z",
            "hosts": [],
            "conflicts": [],
            "sections": {
                "work_going_on": {"projects": []},
                "where_left_off": [],
                "pending_with_me": [],
                "todos": [],
                "news_and_highlights": {"headlines": []},
            },
        }
        assert send_slack_digest(cfg, summary)["sent"] is True
        assert send_telegram_digest(cfg, summary)["sent"] is True
        assert send_email_digest(cfg, summary)["sent"] is True
        assert [p for p, _ in received] == ["/v1/slack/post", "/v1/telegram/send", "/v1/smtp/send"]

        # 1-way outbound Slack omits action buttons when slack_signing_secret is unset or whitespace-only
        slack_1way = received[0][1]
        assert all(b.get("type") != "actions" for b in slack_1way["blocks"])
        assert "5. News &amp; Highlights" in slack_1way["text"]
        assert "5. News &amp; Highlights" in slack_1way["blocks"][1]["text"]["text"]
        assert "Untrusted External" not in slack_1way["text"]
        assert "Untrusted External" not in slack_1way["blocks"][1]["text"]["text"]

        # 1-way outbound Telegram omits reply_markup when telegram_webhook_secret is unset, and headings are clean
        tg_1way = received[1][1]
        assert "reply_markup" not in tg_1way
        assert "5. News & Highlights" in tg_1way["text"]
        assert "Untrusted External" not in tg_1way["text"]
        email_body = received[2][1]
        assert "5. News & Highlights" in email_body["text"]
        assert "5. News &amp; Highlights" in email_body["html"]
        assert "Untrusted External" not in email_body["text"]
        assert "Untrusted External" not in email_body["html"]

        # Whitespace-only Slack signing secret stays strictly 1-way; non-empty includes actions block
        from hub.channels.slack import verify_slack_signature
        received.clear()
        cfg.slack_signing_secret = "   "
        try:
            assert send_slack_digest(cfg, summary)["sent"] is True
            assert all(b.get("type") != "actions" for b in received[0][1]["blocks"])
            assert verify_slack_signature("   ", "1700000000", "v0=abc", b"{}", now=1700000000) is False
        finally:
            cfg.slack_signing_secret = ""
        received.clear()
        cfg.slack_signing_secret = "slack-sign-secret-for-test-12345"
        try:
            assert send_slack_digest(cfg, summary)["sent"] is True
            assert any(b.get("type") == "actions" for b in received[0][1]["blocks"])
        finally:
            cfg.slack_signing_secret = ""

        # Whitespace-only webhook secret still stays strictly 1-way (no reply_markup)
        received.clear()
        cfg.telegram_webhook_secret = "   "
        try:
            assert send_telegram_digest(cfg, summary)["sent"] is True
            assert "reply_markup" not in received[0][1]
        finally:
            cfg.telegram_webhook_secret = ""

        # Interactive buttons appear only when telegram_webhook_secret is explicitly configured
        received.clear()
        cfg.telegram_webhook_secret = "tg-webhook-secret-for-test-123456"
        try:
            assert send_telegram_digest(cfg, summary)["sent"] is True
            tg_2way = received[0][1]
            assert "reply_markup" in tg_2way
            assert "inline_keyboard" in tg_2way["reply_markup"]
        finally:
            cfg.telegram_webhook_secret = ""

        # D2-PI-03 regression: CR/LF/control chars stripped, long headlines capped, non-HTTP base_url dropped, mrkdwn escaped
        from hub.channels.base import format_plain_digest
        dirty_summary = {
            "generated_at": "2026-12-27\r\nInjected",
            "hosts": [],
            "conflicts": [],
            "sections": {
                "work_going_on": {"projects": []},
                "where_left_off": [],
                "pending_with_me": [],
                "todos": [],
                "news_and_highlights": {
                    "headlines": [
                        {"title": "Line1\r\nLine2\x00\u202e " + ("X" * 300)},
                    ]
                },
            },
        }
        bad_url_out = format_plain_digest(dirty_summary, "javascript:alert(1)")
        assert "Dashboard:" not in bad_url_out
        assert "\r" not in bad_url_out
        hl_lines = [ln for ln in bad_url_out.splitlines() if ln.startswith("- Line1")]
        assert len(hl_lines) == 1
        assert "Line1 Line2" in hl_lines[0]
        assert "\u202e" not in hl_lines[0]
        assert len(hl_lines[0]) <= 185
        esc_url_out = format_plain_digest(dirty_summary, "https://example.com/?a=1&b=<x>", escape_mrkdwn=True)
        assert "Dashboard: https://example.com/?a=1&amp;b=&lt;x&gt;" in esc_url_out

        # Slack entity-safe truncation (never exceeds 2900 chars or splits &amp;/&lt;/&gt;) & header sanitization
        from hub.channels.slack import build_slack_blocks, _trim_slack_mrkdwn
        heavy_summary = {
            "generated_at": "2026-12-27\x00\r\nBAD",
            "hosts": [],
            "conflicts": [],
            "sections": {
                "work_going_on": {"projects": []},
                "where_left_off": [],
                "pending_with_me": [],
                "todos": [],
                "news_and_highlights": {
                    "headlines": [{"title": "<!channel> & <https://evil|x> " * 30} for _ in range(5)],
                },
            },
        }
        blocks = build_slack_blocks(heavy_summary, "https://example.com/?a=1&b=2", include_actions=False)
        assert "\r" not in blocks[0]["text"]["text"] and "\n" not in blocks[0]["text"]["text"]
        sec_txt = blocks[1]["text"]["text"]
        assert len(sec_txt) <= 2900
        assert "<!channel>" not in sec_txt
        assert "&lt;!channel&gt;" in sec_txt
        assert _trim_slack_mrkdwn("abc&amp;def", 6) == "abc"

        received.clear()
        out = run_morning_digest(cfg)
        assert out["status"] == "succeeded"
        assert sorted(p for p, _ in received) == ["/v1/slack/post", "/v1/smtp/send", "/v1/telegram/send"]

    finally:
        srv.shutdown()
        srv.server_close()


def test_slack_and_telegram_reject_http_200_ok_false_and_bad_json(tmp_path: Path) -> None:
    import subprocess
    from hub.channels.slack import is_slack_actor_allowed, verify_slack_signature
    from hub.channels.telegram import verify_telegram_webhook

    responses: dict[str, tuple[int, bytes]] = {}
    captured_payloads: list[tuple[str, dict[str, object]]] = []

    class StubHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            captured_payloads.append((self.path, json.loads(raw.decode("utf-8"))))
            code, body = responses[self.path]
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.HTTPServer(("127.0.0.1", 0), StubHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        w1 = tmp_path / "content-demo"
        w1.mkdir()
        cfg = Settings(
            db_path=tmp_path / "cc.db",
            backup_dir=tmp_path / "backups",
            content_dir=w1,
            keyproxy_url=f"http://127.0.0.1:{port}",
            session_secret="test-session-secret-0123456789abcdef",
            totp_enc_key="test-totp-key-0123456789abcdef",
            slack_default_channel="C123",
            slack_allowed_team_ids=("T123",),
            slack_allowed_user_ids=("U123",),
            telegram_allowed_chat_ids=("999111",),
        )
        summary = {
            "generated_at": "2026-12-26T00:00:00Z",
            "hosts": [],
            "conflicts": [],
            "sections": {
                "work_going_on": {"projects": []},
                "where_left_off": [],
                "pending_with_me": [],
                "todos": [],
                "news_and_highlights": {"headlines": [{"title": "<!channel> <https://evil.example|Click>"}]},
            },
        }

        responses["/v1/slack/post"] = (200, b'{"ok":false,"error":"not_in_channel"}')
        res = send_slack_digest(cfg, summary)
        assert res == {"sent": False, "status_code": 200, "detail": "not_in_channel"}
        sent_slack = captured_payloads[-1][1]
        assert "<!channel>" not in str(sent_slack["text"])
        assert "&lt;!channel&gt;" in str(sent_slack["text"])
        assert "&lt;https://evil.example|Click&gt;" in str(sent_slack["text"])

        responses["/v1/slack/post"] = (200, b"not-json")
        res = send_slack_digest(cfg, summary)
        assert res == {"sent": False, "status_code": 200, "detail": "invalid slack response"}

        for raw_body in (b"[]", b"null", b'"ok"', b'{"ok":1}', b'{"ok":"true"}'):
            responses["/v1/slack/post"] = (200, raw_body)
            assert send_slack_digest(cfg, summary)["sent"] is False
            responses["/v1/telegram/send"] = (200, raw_body)
            assert send_telegram_digest(cfg, summary)["sent"] is False

        responses["/v1/slack/post"] = (200, ('{"ok":false,"error":"bad ' + 'xoxb-' + '1234567890-abcdef1234567890"}').encode("utf-8"))
        res = send_slack_digest(cfg, summary)
        assert res == {"sent": False, "status_code": 200, "detail": "slack api error"}

        responses["/v1/slack/post"] = (200, b'{"ok":false,"error":"\\u001b[31mnot_ok\\u001b[0m"}')
        assert send_slack_digest(cfg, summary)["detail"] == "slack api error"

        responses["/v1/slack/post"] = (200, b" " * 70000)
        assert send_slack_digest(cfg, summary) == {"sent": False, "status_code": 200, "detail": "invalid slack response"}

        responses["/v1/telegram/send"] = (200, b'{"ok":false,"description":"Forbidden: bot was blocked"}')
        res = send_telegram_digest(cfg, summary)
        assert res == {"sent": False, "status_code": 200, "detail": "Forbidden: bot was blocked"}

        tg_fake_tok = "123456789" + ":" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
        tg_fake_enc = "123456789" + "%3A" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
        responses["/v1/telegram/send"] = (200, json.dumps({"ok": False, "description": f"leak {tg_fake_tok}"}).encode())
        assert send_telegram_digest(cfg, summary) == {"sent": False, "status_code": 200, "detail": "telegram api error"}

        responses["/v1/telegram/send"] = (
            200,
            json.dumps({"ok": False, "description": f"error https://api.telegram.org/bot{tg_fake_tok}/sendMessage"}).encode(),
        )
        assert send_telegram_digest(cfg, summary) == {"sent": False, "status_code": 200, "detail": "telegram api error"}

        responses["/v1/telegram/send"] = (
            200,
            json.dumps({"ok": False, "description": f"error bot{tg_fake_enc}"}).encode(),
        )
        assert send_telegram_digest(cfg, summary) == {"sent": False, "status_code": 200, "detail": "telegram api error"}

        responses["/v1/telegram/send"] = (200, b'{"ok":false,"description":"\\u001b[31m\\u202eBad desc\\u001b[0m"}')
        assert send_telegram_digest(cfg, summary)["detail"] == "Bad desc"

        responses["/v1/telegram/send"] = (200, b"{broken")
        res = send_telegram_digest(cfg, summary)
        assert res == {"sent": False, "status_code": 200, "detail": "invalid telegram response"}

        responses["/v1/telegram/send"] = (200, b" " * 70000)
        assert send_telegram_digest(cfg, summary) == {"sent": False, "status_code": 200, "detail": "invalid telegram response"}

        # Non-ASCII webhook auth headers fail closed without TypeError
        assert verify_slack_signature("secret", "1700000000", "v0=é", b"{}", now=1700000000) is False
        assert is_slack_actor_allowed(cfg, "T123é", "U123é") is False
        assert verify_telegram_webhook("secret", "é-secret", ("999111",), "999111") is False

        # set-channel-key.sh rejects non-TTY / non-root invocations cleanly
        script = Path(__file__).resolve().parents[1] / "deploy" / "docker" / "set-channel-key.sh"
        proc = subprocess.run(["bash", str(script), "slack-bot"], input="xoxb-fake\n", text=True, capture_output=True, check=False)
        assert proc.returncode != 0
    finally:
        srv.shutdown()
        srv.server_close()


def test_occ_host_keygate_security_redaction_and_collector_push(tmp_path: Path) -> None:
    import http.client
    from collector.host_collector import push_snapshot
    from proxy.occ_host_keygate import MAX_REQ_BYTES, make_server, validate_upstream_url

    # Upstream URL validation: allow public HTTPS & Tailscale CGNAT, block loopback/RFC1918/http
    assert validate_upstream_url("https://100.64.0.10/api/v1/ingest") == "https://100.64.0.10/api/v1/ingest"
    for bad in (
        "http://command-center.example.invalid/api/v1/ingest",
        "https://127.0.0.1/api/v1/ingest",
        "https://192.168.1.10/api/v1/ingest",
        "https://user:pass@example.com/api/v1/ingest",
        "https://169.254.169.254/latest/meta-data",
    ):
        try:
            validate_upstream_url(bad)
            raise AssertionError(f"Expected rejection for {bad}")
        except ValueError:
            pass

    key_dir = tmp_path / "kg"
    key_dir.mkdir(mode=0o700)
    secret = "cc_" + "host_SuperSecretKey1234567890"
    key_file = key_dir / "ingest.key"
    key_file.write_text(secret + "\n", encoding="utf-8")
    key_file.chmod(0o640)

    seen: list[tuple[str, dict[str, str], bytes]] = []

    def fake_forwarder(url: str, headers: dict[str, str], body: bytes) -> tuple[int, bytes, str]:
        seen.append((url, headers, body))
        return 200, f'{{"accepted":true,"echo":"{secret}"}}'.encode("utf-8"), "application/json"

    srv = make_server(
        host="127.0.0.1",
        port=0,
        key_dir=key_dir,
        upstream_url="https://100.64.0.10/api/v1/ingest",
        expected_host_id="workstation-a",
        forwarder=fake_forwarder,
        strict_key_perms=True,
    )
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # /health reports present without exposing key bytes
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", "/health")
        r = c.getresponse()
        body = r.read().decode("utf-8")
        assert r.status == 200
        assert '"present"' in body and secret not in body
        c.close()

        # Origin header rejected
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/v1/ingest", body='{"host_id":"workstation-a"}', headers={"Origin": "https://evil.example", "Content-Type": "application/json"})
        assert c.getresponse().status == 403
        c.close()

        # Mismatched host_id rejected
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/v1/ingest", body='{"host_id":"workstation-b"}', headers={"Content-Type": "application/json"})
        assert c.getresponse().status == 403
        c.close()

        # Transfer-Encoding rejected
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/v1/ingest", body="{}", headers={"Transfer-Encoding": "chunked"})
        assert c.getresponse().status == 400
        c.close()

        # Oversized body rejected (413)
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("POST", "/v1/ingest", body="x" * (MAX_REQ_BYTES + 1), headers={"Content-Type": "application/json"})
        assert c.getresponse().status == 413
        c.close()

        # Host collector push via loopback keygate injects Bearer and redacts echoed secret
        status, resp_text = push_snapshot(
            "",
            "",
            {"host_id": "workstation-a", "sequence_no": 1},
            keygate_url=f"http://127.0.0.1:{port}/v1/ingest",
        )
        assert status == 200
        assert "[REDACTED]" in resp_text and secret not in resp_text
        assert seen[0][1]["Authorization"] == f"Bearer {secret}"

        # Collector rejects non-loopback keygate URL
        try:
            push_snapshot("", "", {"host_id": "workstation-a"}, keygate_url="http://example.com/v1/ingest")
            raise AssertionError("Expected ValueError for non-loopback keygate_url")
        except ValueError:
            pass
    finally:
        srv.shutdown()
        srv.server_close()
