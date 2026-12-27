"""Tests for Ops Command Center public-edition features: RSS/Atom, REST push, scheduler, channel wizard, setup.sh."""

from __future__ import annotations

import datetime as dt
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from hub.app import create_app
from hub.auth import compute_totp
from hub.config import Settings
from hub.content import load_all_content
from hub.db import connect_db, init_db
from hub.ingest import enroll_host
from hub.models import HostEnrollIn
from hub.rss import parse_feed_xml, poll_feed
from hub.scheduler import run_scheduler_tick
from scripts import channel_setup

ROOT = Path(__file__).resolve().parents[1]

SAMPLE_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Security Engineering Feed</title>
    <item>
      <title>Zero-Trust Proxies in Practice</title>
      <link>https://example.org/posts/zero-trust</link>
      <description>&lt;p&gt;Keep tokens out of web workers.&lt;/p&gt;</description>
      <pubDate>Sun, 27 Dec 2026 08:00:00 GMT</pubDate>
      <guid>post-001</guid>
    </item>
    <item>
      <title>Bad Scheme Item</title>
      <link>javascript:alert(1)</link>
      <description>Unsafe link should be stripped.</description>
      <guid>post-002</guid>
    </item>
  </channel>
</rss>
"""

SAMPLE_ATOM = b"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Platform Release Notes</title>
  <entry>
    <id>tag:example.org,2026:release-1</id>
    <title>Release v1.0 Ships</title>
    <link rel="alternate" href="https://example.org/releases/1.0" />
    <updated>2026-12-27T07:30:00Z</updated>
    <summary>Highlights from the v1.0 release.</summary>
  </entry>
</feed>
"""


def _make_settings(tmp_path: Path) -> Settings:
    content_dir = tmp_path / "content"
    for sub in ("news", "concepts", "briefings", "inbox"):
        (content_dir / sub).mkdir(parents=True, exist_ok=True)
    return Settings(
        db_path=tmp_path / "occ.db",
        backup_dir=tmp_path / "backups",
        content_dir=content_dir,
        cookie_secure=False,
        session_secret="s" * 64,
        totp_enc_key="t" * 64,
        app_base_url="http://127.0.0.1:8440",
    )


def _setup_and_login(client: TestClient) -> str:
    resp = client.post(
        "/setup",
        data={"username": "admin", "password": "correct-horse-battery-staple"},
        follow_redirects=False,
    )
    assert resp.status_code == 200
    import re

    m = re.search(r'id="setup-totp-secret"[^>]*>([A-Z2-7]+)<', resp.text)
    assert m, "TOTP secret missing from setup response"
    code = compute_totp(m.group(1))
    login = client.post(
        "/login",
        data={"username": "admin", "password": "correct-horse-battery-staple", "mfa_code": code},
        follow_redirects=False,
    )
    assert login.status_code == 303
    dash = client.get("/")
    cm = re.search(r'name="csrf_token" value="([^"]+)"', dash.text)
    assert cm
    return cm.group(1)


def test_rss_and_atom_parsing_and_xxe_rejection() -> None:
    rss_items = parse_feed_xml(SAMPLE_RSS, kind="news", category="Security")
    assert len(rss_items) == 2
    assert rss_items[0].title == "Zero-Trust Proxies in Practice"
    assert rss_items[0].source_url == "https://example.org/posts/zero-trust"
    assert "<p>" not in rss_items[0].excerpt
    assert rss_items[1].source_url == ""

    atom_items = parse_feed_xml(SAMPLE_ATOM, kind="concept")
    assert len(atom_items) == 1
    assert atom_items[0].title == "Release v1.0 Ships"
    assert atom_items[0].source_url == "https://example.org/releases/1.0"

    xxe = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rss><channel></channel></rss>'
    with pytest.raises(ValueError, match="DOCTYPE|ENTITY"):
        parse_feed_xml(xxe)


def test_rss_poll_and_admin_feeds_crud(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app)
    csrf = _setup_and_login(client)

    bad = client.post(
        "/admin/feeds",
        data={"csrf_token": csrf, "name": "Local", "url": "http://127.0.0.1/feed.xml", "kind": "news"},
        follow_redirects=False,
    )
    assert bad.status_code == 303
    assert "error=feed_invalid" in bad.headers["location"]

    with patch("hub.models.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
        ok = client.post(
            "/admin/feeds",
            data={
                "csrf_token": csrf,
                "name": "Example Feed",
                "url": "https://example.org/feed.xml",
                "kind": "news",
                "category": "Security",
            },
            follow_redirects=False,
        )
    assert ok.status_code == 303
    assert "notice=feed_added" in ok.headers["location"]

    page = client.get("/admin/feeds")
    assert page.status_code == 200
    assert "Example Feed" in page.text

    conn = connect_db(cfg.db_path)
    try:
        row = dict(conn.execute("SELECT * FROM feed_sources LIMIT 1").fetchone())
        res = poll_feed(conn, row, fetcher=lambda _u: SAMPLE_RSS)
        assert res["ok"] is True
        assert res["items"] == 2
        merged = load_all_content(conn, cfg.content_dir)
        assert any(h["title"] == "Zero-Trust Proxies in Practice" for h in merged["headlines"])
    finally:
        conn.close()

    toggle = client.post(f"/admin/feeds/{row['id']}/toggle", data={"csrf_token": csrf}, follow_redirects=False)
    assert "notice=feed_toggled" in toggle.headers["location"]
    deleted = client.post(f"/admin/feeds/{row['id']}/delete", data={"csrf_token": csrf}, follow_redirects=False)
    assert "notice=feed_deleted" in deleted.headers["location"]


def test_content_push_api_auth_capability_and_secret_rejection(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app)

    conn = connect_db(cfg.db_path)
    try:
        _, no_cap_key = enroll_host(
            conn,
            HostEnrollIn(host_id="git-only", display_name="Git Only", capabilities=["git"]),
        )
        _, content_key = enroll_host(
            conn,
            HostEnrollIn(host_id="publisher-01", display_name="Publisher", capabilities=["content"]),
        )
    finally:
        conn.close()

    payload = {
        "host_id": "git-only",
        "items": [{"kind": "news", "title": "Should be forbidden"}],
    }
    r403 = client.post("/api/v1/content", json=payload, headers={"Authorization": f"Bearer {no_cap_key}"})
    assert r403.status_code == 403

    bad_secret = "sk-" + ("A" * 24)
    r422 = client.post(
        "/api/v1/content",
        json={"host_id": "publisher-01", "items": [{"kind": "news", "title": f"Leak {bad_secret}"}]},
        headers={"Authorization": f"Bearer {content_key}"},
    )
    assert r422.status_code == 422
    assert bad_secret not in r422.text

    ok_payload = {
        "host_id": "publisher-01",
        "items": [
            {
                "kind": "concept",
                "title": "Idempotent Schedulers",
                "external_id": "sched-01",
                "category": "Architecture",
                "excerpt": "Store slot keys in SQLite so restarts never duplicate jobs.",
                "source_url": "https://example.org/schedulers",
            }
        ],
    }
    r200 = client.post("/api/v1/content", json=ok_payload, headers={"Authorization": f"Bearer {content_key}"})
    assert r200.status_code == 200
    assert r200.json()["stored"] == 1


def test_scheduler_tick_timezone_and_idempotency(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    cfg.timezone = "Asia/Tokyo"
    cfg.digest_time = "08:00"
    cfg.housekeeping_time = "03:30"
    cfg.feed_poll_minutes = 60
    init_db(cfg.db_path)

    calls: list[str] = []

    def fake_digest(_s, **kwargs):
        calls.append(f"digest:{kwargs.get('slot')}")
        return {"status": "succeeded"}

    def fake_hk(_s, **kwargs):
        calls.append(f"hk:{kwargs.get('slot')}")
        return {"status": "succeeded"}

    def fake_feeds(_c):
        calls.append("feeds")
        return {"polled": 0, "succeeded": 0, "failed": 0}

    # 2026-12-27 00:05 UTC == 2026-12-27 09:05 JST -> both housekeeping (03:30) and digest (08:00) due
    t1 = dt.datetime(2026, 12, 27, 0, 5, tzinfo=dt.timezone.utc)
    out1 = run_scheduler_tick(cfg, now_utc=t1, digest_fn=fake_digest, housekeeping_fn=fake_hk, feed_poll_fn=fake_feeds)
    assert set(out1["ran"].keys()) == {"housekeeping", "digest", "rss_feeds"}

    # Simulate persisted slots; second tick in same day must not re-run daily jobs
    conn = connect_db(cfg.db_path)
    try:
        conn.execute(
            "INSERT OR REPLACE INTO scheduler_runs VALUES ('digest', '2026-12-27', ?, 'succeeded', 'ok')",
            (t1.strftime("%Y-%m-%dT%H:%M:%SZ"),),
        )
        conn.execute(
            "INSERT OR REPLACE INTO scheduler_runs VALUES ('housekeeping', '2026-12-27', ?, 'succeeded', 'ok')",
            (t1.strftime("%Y-%m-%dT%H:%M:%SZ"),),
        )
        conn.commit()
    finally:
        conn.close()

    t2 = dt.datetime(2026, 12, 27, 0, 15, tzinfo=dt.timezone.utc)
    out2 = run_scheduler_tick(cfg, now_utc=t2, digest_fn=fake_digest, housekeeping_fn=fake_hk, feed_poll_fn=fake_feeds)
    assert out2["ran"] == {}


def test_channel_setup_telegram_and_slack_and_env_upsert(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    key_dir = tmp_path / "keyproxy"
    fake_tg_token = "123456789:" + ("A" * 26) + ("b" * 9)

    def tg_http(method: str, url: str, **_kw):
        if url.endswith("/getMe"):
            return 200, {"ok": True, "result": {"username": "ops_demo_bot"}}
        if url.endswith("/getUpdates"):
            return 200, {"ok": True, "result": [{"message": {"chat": {"id": 99887766, "first_name": "Demo"}}}]}
        if url.endswith("/sendMessage"):
            return 200, {"ok": True}
        return 404, {}

    tg_out = channel_setup.setup_telegram(
        env_path=env_file,
        key_dir=key_dir,
        http_fn=tg_http,
        input_fn=lambda _p: "n",
        secret_fn=lambda _p: fake_tg_token,
        print_fn=lambda _m: None,
    )
    assert tg_out["bot"] == "ops_demo_bot"
    assert tg_out["chat_id"] == "99887766"
    assert stat.S_IMODE((key_dir / "telegram__bot.key").stat().st_mode) == 0o600
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600

    fake_slack_token = "xoxb" + "-111111111111-222222222222-testTokenValueOnly1234"

    def slack_http(method: str, url: str, **_kw):
        if url.endswith("/auth.test"):
            return 200, {"ok": True, "team": "DemoTeam", "user": "opsbot"}
        if "conversations.list" in url:
            return 200, {"ok": False, "error": "missing_scope"}
        if url.endswith("/chat.postMessage"):
            return 200, {"ok": True}
        return 404, {}

    inputs = iter(["C0123456789", "n"])
    sl_out = channel_setup.setup_slack(
        env_path=env_file,
        key_dir=key_dir,
        http_fn=slack_http,
        input_fn=lambda _p: next(inputs),
        secret_fn=lambda _p: fake_slack_token,
        print_fn=lambda _m: None,
    )
    assert sl_out["channel_id"] == "C0123456789"
    env_text = env_file.read_text(encoding="utf-8")
    assert "OCC_TELEGRAM_ALLOWED_CHAT_IDS=99887766" in env_text
    assert "OCC_SLACK_DEFAULT_CHANNEL=C0123456789" in env_text

    # Re-upsert replaces in place with zero duplicate keys
    channel_setup.upsert_env_vars(env_file, {"OCC_SLACK_DEFAULT_CHANNEL": "C9876543210"})
    assert env_file.read_text(encoding="utf-8").count("OCC_SLACK_DEFAULT_CHANNEL=") == 1

    # Symlink refusal
    sym = tmp_path / "sym.env"
    os.symlink(env_file, sym)
    with pytest.raises(ValueError, match="symlink"):
        channel_setup.upsert_env_vars(sym, {"OCC_TZ": "UTC"})


def test_setup_sh_non_interactive_smoke(tmp_path: Path) -> None:
    import shutil

    stage = tmp_path / "occ"
    stage.mkdir()
    shutil.copy2(ROOT / "setup.sh", stage / "setup.sh")
    shutil.copytree(ROOT / "seeds", stage / "seeds")
    shutil.copytree(ROOT / "scripts", stage / "scripts")
    proc = subprocess.run(
        ["/bin/bash", str(stage / "setup.sh"), "init", "--non-interactive", "--no-up"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert (stage / ".env").is_file()
    assert stat.S_IMODE((stage / ".env").stat().st_mode) == 0o600
    assert (stage / "data/creds/session_secret").is_file()
    assert (stage / "data/creds/totp_enc_key").is_file()
    assert (stage / "data/creds/setup_bootstrap_token").is_file()
    assert stat.S_IMODE((stage / "data/creds/session_secret").stat().st_mode) == 0o600
    assert any((stage / "data/content/news").glob("*.md"))
    assert any((stage / "data/content/concepts").glob("*.md"))


def test_remediation_regressions_xxe_regex_caps_pins_and_urls(tmp_path: Path) -> None:
    import json

    from collector import host_collector, occ_cli
    from hub.content import _safe_external_https_url
    from hub.ingest import IngestError, enroll_host, ingest_snapshot
    from hub.models import ContentPushItem, HostEnrollIn, HostSnapshotIn, sanitize_text
    from hub.rss import parse_feed_xml, poll_feed

    # 1. CR-002 / D4-01: UTF-16 XML DOCTYPE/ENTITY rejected at expat parser level
    utf16_xxe = (
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<!DOCTYPE rss [<!ENTITY x "EXPANDED">]>'
        '<rss version="2.0"><channel><title>T</title>'
        '<item><title>&x;</title></item></channel></rss>'
    ).encode("utf-16")
    with pytest.raises(ValueError, match="DOCTYPE|ENTITY"):
        parse_feed_xml(utf16_xxe)

    # 2. CR-003: Benign hyphenated slug passes; real token prefix fails
    assert sanitize_text("ai-risk-management-framework") == "ai-risk-management-framework"
    fake_sk = "sk-" + ("A1b2" * 6)
    with pytest.raises(ValueError, match="secret-like"):
        sanitize_text(fake_sk)

    # 3. CR-004 / CR-007: Non-DNS source_url validation + IPv6 zone-ID & port checks
    item = ContentPushItem(kind="news", title="Valid item", source_url="https://nonexistent.invalid/post")
    assert item.source_url == "https://nonexistent.invalid/post"
    with pytest.raises(ValueError):
        ContentPushItem(kind="news", title="Zone ID", source_url="https://[2001:db8::1%25eth0]/")
    assert _safe_external_https_url("https://example.com:abc/") == ("", "")
    assert _safe_external_https_url("https://[2001:db8::1%eth0]/") == ("", "")

    # 4. CR-005: poll_feed catches secret-bearing ValueError without crashing
    cfg = _make_settings(tmp_path)
    init_db(cfg.db_path)
    conn = connect_db(cfg.db_path)
    try:
        conn.execute(
            "INSERT INTO feed_sources (name, url, kind, category, enabled, created_at, updated_at) "
            "VALUES ('bad', 'https://example.org/f.xml', 'news', '', 1, '2026-12-27T00:00:00Z', '2026-12-27T00:00:00Z')"
        )
        conn.commit()
        feed_row = dict(conn.execute("SELECT * FROM feed_sources LIMIT 1").fetchone())

        def bad_fetch(_url: str) -> bytes:
            raise ValueError(f"leaked {fake_sk}")

        res = poll_feed(conn, feed_row, fetcher=bad_fetch)
        assert res["ok"] is False
        assert res["error"] == "Feed validation error"
        assert fake_sk not in res["error"]

        # 5. D2-PI-01 & D3-01: Ingest capability checks + host-namespaced canonical_key
        enroll_host(conn, HostEnrollIn(host_id="lowpriv", display_name="Low", capabilities=["projects"]))
        with pytest.raises(IngestError) as ei:
            ingest_snapshot(
                conn,
                "lowpriv",
                HostSnapshotIn(
                    host_id="lowpriv",
                    sequence_no=1,
                    collected_at="2026-12-27T00:00:00Z",
                    pending_pins=[{"id": "p1", "title": "Spoof"}],
                ),
            )
        assert ei.value.status_code == 403

        enroll_host(conn, HostEnrollIn(host_id="proj-a", display_name="A", capabilities=["projects"]))
        enroll_host(conn, HostEnrollIn(host_id="proj-b", display_name="B", capabilities=["projects"]))
        for hid in ("proj-a", "proj-b"):
            ingest_snapshot(
                conn,
                hid,
                HostSnapshotIn(
                    host_id=hid,
                    sequence_no=1,
                    collected_at="2026-12-27T00:00:00Z",
                    projects=[
                        {
                            "id": "same-id",
                            "title": f"Proj from {hid}",
                            "stage": "design",
                            "approval_status": "pending",
                            "updated": "2026-12-27",
                        }
                    ],
                ),
            )
        keys = {
            r["canonical_key"]
            for r in conn.execute("SELECT canonical_key FROM pending_items WHERE source_type='project_gate'").fetchall()
        }
        assert "project:attention:proj-a:same-id:design" in keys
        assert "project:attention:proj-b:same-id:design" in keys
    finally:
        conn.close()

    # 6. D2-PI-02 & D2-PI-03: pending_pins sanitization/redaction + occ_cli refusal
    pins_file = tmp_path / "pins.json"
    pins_file.write_text(
        json.dumps(
            [
                "not-a-dict",
                {"id": "p-bad", "title": f"Leak {fake_sk}", "detail": "", "session_ref": ""},
                {"id": "p-ok", "title": "Clean\x1b[31m\u200b pin", "detail": "note", "session_ref": "s1"},
            ]
        ),
        encoding="utf-8",
    )
    payload = host_collector.build_payload(host_id="ws1", sequence_no=1, repos=[], pins_file=pins_file)
    assert len(payload["pending_pins"]) == 1
    assert payload["pending_pins"][0]["title"] == "Clean pin"

    with pytest.raises(ValueError, match="secret-like"):
        occ_cli._add_local_pin(tmp_path / "cli-pins.json", f"bad {fake_sk}", "", "")
    added = occ_cli._add_local_pin(tmp_path / "cli-pins.json", "Check\x1b[32m\u200b rollout", "", "")
    assert added["title"] == "Check rollout"


def test_conformance_url_port_redaction_and_scanner_regressions(tmp_path: Path) -> None:
    import argparse

    from collector import host_collector, occ_cli
    from hub.config import _validate_service_url
    from hub.models import resolve_and_validate_safe_https_url
    from proxy import occ_host_keygate, occ_keyproxy
    from scripts import channel_setup, check_static_leaks

    # 1. DCV-HYG-01: IP-literal malformed/zero ports and :0 host ports rejected across all 4 HTTPS validators
    bad_https_urls = [
        "https://1.1.1.1:99999/",
        "https://1.1.1.1:abc/",
        "https://1.1.1.1:0/",
        "https://example.com:0/",
    ]
    for validator in (
        resolve_and_validate_safe_https_url,
        occ_keyproxy._resolve_and_validate_https_url,
        occ_host_keygate.resolve_and_validate_upstream_url,
        channel_setup.resolve_public_https,
    ):
        for bad_url in bad_https_urls:
            with pytest.raises(ValueError):
                validator(bad_url)

    # 2. DCV-HYG-02: _validate_service_url, push_snapshot, and occ_cli._push_content reject :0, :99999, :abc, % zone IDs
    for bad_svc in (
        "http://127.0.0.1:0/v1/ingest",
        "http://127.0.0.1:99999/v1/ingest",
        "http://127.0.0.1:abc/v1/ingest",
        "http://[::1%25lo0]:4197/v1/ingest",
    ):
        with pytest.raises(ValueError):
            _validate_service_url(bad_svc, "TEST_SVC_URL")
        with pytest.raises(ValueError):
            host_collector.push_snapshot(
                "https://ops.example.com",
                "k",
                {"host_id": "ws1"},
                keygate_url=bad_svc,
            )

    for bad_hub in (
        "https://ops.example.com:0",
        "https://ops.example.com:99999",
        "https://ops.example.com:abc",
        "https://[2001:db8::1%25eth0]",
    ):
        with pytest.raises(ValueError):
            host_collector.push_snapshot(bad_hub, "k", {"host_id": "ws1"})

    orig_env = occ_cli.os.environ.get("OCC_HOST_API_KEY")
    occ_cli.os.environ["OCC_HOST_API_KEY"] = "test-placeholder-key"
    try:
        for bad_hub in (
            "https://ops.example.com:0",
            "https://ops.example.com:99999",
            "https://ops.example.com:abc",
            "https://[2001:db8::1%25eth0]",
        ):
            ns = argparse.Namespace(
                hub_url=bad_hub,
                host_id="ws1",
                allow_insecure_loopback=False,
                body="ok",
                body_file="",
                kind="news",
                title="t",
                category="",
                excerpt="",
                why="",
                source_name="",
                source_url="",
            )
            with pytest.raises(SystemExit):
                occ_cli._push_content(ns)
    finally:
        if orig_env is None:
            occ_cli.os.environ.pop("OCC_HOST_API_KEY", None)
        else:
            occ_cli.os.environ["OCC_HOST_API_KEY"] = orig_env

    # 3. DCV-HYG-03: _redact_clean scans raw un-truncated text before truncating
    fake_sk = "sk-" + ("Z9y8" * 6)
    huge_prefix = "a" * 20000 + " "
    assert fake_sk not in host_collector._redact_clean(huge_prefix + fake_sk, 20050)
    assert "[REDACTED]" in host_collector._redact_clean(huge_prefix + fake_sk, 20050)
    # Secret split right across the final max_len boundary is still redacted before slicing
    boundary_str = ("b" * 10) + " " + fake_sk
    boundary_out = host_collector._redact_clean(boundary_str, 18)
    assert "sk-" not in boundary_out
    assert boundary_out.startswith("bbbbbbbbbb [REDACT")

    # 4. DCV-SAN-01: legacy_scheduler_ref catches underscore-joined tokens
    legacy_rx = dict(check_static_leaks.COMPILED)["legacy_scheduler_ref"]
    assert legacy_rx.search("as" + "of_spool") is not None
    assert legacy_rx.search("events_spool") is None

    # 5. CR-001 / PI-ADV-10: ProjectItem._clean_artifacts does not pre-slice before secret scan
    from hub.models import ProjectItem

    with pytest.raises(ValueError, match="secret-like"):
        ProjectItem(id="p1", title="T", artifacts=[("\u200b" * 1006) + fake_sk])

    # 6. PI-ADV-01..04: bot-prefixed / %3a Telegram tokens, ASIA AWS keys, underscore-joined tokens
    fake_tg_bot = "bot" + "123456" + ":" + ("AbCdEf" * 4)
    fake_tg_enc = "1234567" + "%3a" + ("GhIjKl" * 4)
    fake_aws_sts = "ASIA" + ("0123456789ABCDEF")
    for sample in (fake_tg_bot, fake_tg_enc, fake_aws_sts, "x_" + fake_aws_sts):
        assert host_collector._SECRET_LEAK_RE.search(sample) is not None, sample
        assert occ_cli._SECRET_LEAK_RE.search(sample) is not None, sample
    assert dict(check_static_leaks.COMPILED)["secret_telegram_bot_token"].search(fake_tg_bot) is not None
    assert dict(check_static_leaks.COMPILED)["secret_aws_access_key"].search("x_" + fake_aws_sts) is not None

    # 7. PI-ADV-05..07: percent-encoding redaction preserves mixed-case secret body
    mixed_secret = "AbC:DeF:GhI"
    mixed_lower_hex = "AbC%3aDeF%3aGhI"
    assert mixed_lower_hex.encode("utf-8") in occ_keyproxy.secret_variants(mixed_secret)
    assert mixed_lower_hex.encode("utf-8") in occ_host_keygate.secret_variants(mixed_secret)
    assert channel_setup.redact_text(f"err {mixed_lower_hex}", mixed_secret) == "err [REDACTED]"

    # 8. PI-ADV-08, PI-ADV-09, PI-ADV-12: backslash, empty host, userinfo/@, query/fragment rejected
    for bad_u in (
        "https://evil.example\\@good.example",
        "https:///missing-host",
        "https://user:pass@ops.example.com",
        "https://ops.example.com?q=1",
    ):
        with pytest.raises(ValueError):
            _validate_service_url(bad_u, "TEST_SVC_URL")
        with pytest.raises(ValueError):
            host_collector.push_snapshot(bad_u, "k", {"host_id": "ws1"})
    for bad_https_bs in ("https://example.com\\path",):
        for validator in (
            resolve_and_validate_safe_https_url,
            occ_keyproxy._resolve_and_validate_https_url,
            occ_host_keygate.resolve_and_validate_upstream_url,
            channel_setup.resolve_public_https,
        ):
            with pytest.raises(ValueError):
                validator(bad_https_bs)

    # 9. PI-ADV-11: pending_pins drops secret even when [REDACTED] would truncate at max_len
    pin_path = tmp_path / "pins-boundary.json"
    pin_path.write_text(
        json.dumps([{"id": "p-bound", "title": ("x" * 236) + " " + fake_sk, "detail": "", "session_ref": ""}]),
        encoding="utf-8",
    )
    assert host_collector.build_payload(host_id="ws1", sequence_no=1, repos=[], pins_file=pin_path)["pending_pins"] == []
