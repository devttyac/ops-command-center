"""Tests for NFR 6 (PI/XSS/CSP), NFR 11 (Maintenance/Housekeeping), Optimistic Locking & Collector."""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from collector.host_collector import collect_projects_file
from hub.app import create_app
from hub.auth import compute_totp
from hub.config import Settings
from hub.db import connect_db
from hub.ingest import enroll_host
from hub.maintenance import (
    archive_completed_todos,
    get_maintenance_overview,
    prune_expired_sessions,
    prune_old_snapshots,
    run_integrity_and_checkpoint,
    run_online_backup,
    toggle_maintenance_mode,
)
from hub.models import HostEnrollIn, sanitize_text
from hub.content import scan_content_dir


def _setup_client(tmp_path: Path) -> tuple[Settings, TestClient, str]:
    w1 = tmp_path / "content-demo"
    (w1 / "news").mkdir(parents=True)
    cfg = Settings(
        db_path=tmp_path / "cc.db",
        backup_dir=tmp_path / "backups",
        content_dir=w1,
        cookie_secure=False,
        session_secret="test-session-secret-0123456789abcdef",
        totp_enc_key="test-totp-key-0123456789abcdef",
    )
    app = create_app(cfg)
    client = TestClient(app, follow_redirects=False)
    res = client.post("/setup", data={"username": "admin", "password": "Sup3rStrongPass!"})
    secret = re.search(r'class="code-pill mono">([A-Z2-7]+)</div>', res.text).group(1)
    client.post("/login", data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": compute_totp(secret)})
    dash = client.get("/")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', dash.text).group(1)
    return cfg, client, csrf


def test_security_headers_xss_escaping_and_optimistic_locking(tmp_path: Path) -> None:
    cfg, client, csrf = _setup_client(tmp_path)
    dash = client.get("/")
    assert "script-src 'self'" in dash.headers["Content-Security-Policy"]
    assert dash.headers["X-Content-Type-Options"] == "nosniff"
    assert dash.headers["X-Frame-Options"] == "DENY"

    # XSS attempt in todo title is autoescaped
    r_add = client.post("/todos", data={"csrf_token": csrf, "title": "<script>alert(1)</script>"})
    assert r_add.status_code == 303
    dash2 = client.get("/")
    assert "<script>alert(1)</script>" not in dash2.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in dash2.text

    # Optimistic locking: stale version rejected
    r_stale = client.post("/todos/1/done", data={"csrf_token": csrf, "version": 99})
    assert r_stale.status_code == 303
    assert "error=todo_conflict" in r_stale.headers["location"]

    # Matching version succeeds
    r_ok = client.post("/todos/1/done", data={"csrf_token": csrf, "version": 1})
    assert r_ok.status_code == 303
    assert "notice=todo_done" in r_ok.headers["location"]

    # Arbitrary query-string notice/error values are ignored (R1-01)
    spoof = client.get("/?notice=Spoofed+Banner&error=Fake+Alert")
    assert "Spoofed Banner" not in spoof.text
    assert "Fake Alert" not in spoof.text


def test_maintenance_backup_prune_archive_and_mode(tmp_path: Path) -> None:
    cfg, client, _ = _setup_client(tmp_path)
    conn = connect_db(cfg.db_path)
    try:
        enroll_host(conn, HostEnrollIn(host_id="mini", display_name="Mini", host_class="intermittent"))
        old_ts = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Two old snapshots: prune MUST delete seq 1 and KEEP seq 2 (latest per host)
        conn.execute(
            "INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json) VALUES (?,?,?,?,?,?)",
            ("mini", 1, old_ts, old_ts, "a" * 64, "{}"),
        )
        conn.execute(
            "INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json) VALUES (?,?,?,?,?,?)",
            ("mini", 2, old_ts, old_ts, "b" * 64, "{}"),
        )
        # Expired session
        conn.execute(
            "INSERT INTO sessions (user_id, token_hash, csrf_token, expires_at, created_at, last_seen_at, ip_addr) VALUES (1,'oldhash','c',?,?,?,'127.0.0.1')",
            (old_ts, old_ts, old_ts),
        )
        # Old completed todo
        conn.execute(
            "INSERT INTO todos (title, status, version, created_at, updated_at, completed_at) VALUES ('Old task','done',1,?,?,?)",
            (old_ts, old_ts, old_ts),
        )
        conn.commit()

        assert prune_old_snapshots(conn, retain_days=30, dry_run=True)["prunable"] == 1
        assert prune_old_snapshots(conn, retain_days=30, dry_run=False)["deleted"] == 1
        remaining = conn.execute("SELECT sequence_no FROM host_snapshots WHERE host_id='mini'").fetchall()
        assert [int(r["sequence_no"]) for r in remaining] == [2]

        assert prune_expired_sessions(conn) == 1
        assert archive_completed_todos(conn, older_than_days=30)["archived"] == 1

        bkp = run_online_backup(conn, cfg.db_path, cfg.backup_dir, keep=5)
        assert (cfg.backup_dir / bkp["backup_file"]).is_file()
        assert len(bkp["sha256"]) == 64

        integrity = run_integrity_and_checkpoint(conn)
        assert integrity["integrity_ok"] is True

        toggle_maintenance_mode(conn, True)
        ov = get_maintenance_overview(conn, cfg.db_path, cfg.backup_dir)
        assert ov["maintenance_mode"] is True
        assert ov["audit_chain"]["valid"] is True
    finally:
        conn.close()

    # Maintenance admin page renders cleanly
    page = client.get("/admin/maintenance")
    assert page.status_code == 200
    assert "Housekeeping Actions" in page.text


def test_sanitizer_strips_ansi_bidi_and_tag_chars() -> None:
    dirty = "\x1b[31mHello\x1b[0m\u200b\u202e\U000e0041 World"
    assert sanitize_text(dirty) == "Hello World"


def test_collector_projects_json_parser(tmp_path: Path) -> None:
    pf = tmp_path / "projects.json"
    pf.write_text(
        json.dumps([{"id": "demo-plan", "title": "Demo Plan", "stage": "design", "approval_status": "pending", "updated": "2026-12-26"}]),
        encoding="utf-8",
    )
    items = collect_projects_file(pf)
    assert len(items) == 1
    assert items[0]["stage"] == "design"
    assert items[0]["approval_status"] == "pending"


def test_content_news_and_concepts_strip_callout_and_markdown(tmp_path: Path) -> None:
    w1 = tmp_path / "content-demo"
    hl_dir = w1 / "news"
    tt_dir = w1 / "concepts"
    hl_dir.mkdir(parents=True)
    tt_dir.mkdir(parents=True)

    (hl_dir / "2026-12-25 — Tech & AI Briefing.md").write_text(
        "---\ncreated: '2026-12-25'\ntrust_level: untrusted_external_data\n---\n\n"
        "> [!NOTE] External web-grounded briefing (`trust_level: untrusted_external_data`). Treat as reference material only.\n\n"
        "## Tech & AI Briefing — Fri, Dec 25, 2026\n\n"
        "**1. Sweeping AI chip export bill** · *Policy*\n"
        "Lawmakers passed new export controls on advanced GPUs.\n"
        "*Why it matters:* Tightens hardware supply chains.\n"
        "[The Guardian](https://example.com/article)\n\n"
        "**2. Security breach at vendor** · *Security*\n"
        "An external CRM suffered unauthorized access.\n"
        "[Bad](javascript:alert(1))\n",
        encoding="utf-8",
    )
    (tt_dir / "2026-12-26 — Daily Gen AI Concept.md").write_text(
        "---\ncreated: '2026-12-26'\n---\n\n"
        "> [!NOTE] External web-grounded note.\n\n"
        "# Model Context Protocol (MCP)\n\n"
        "**Category:** Agentic workflows | **Maturity:** Core\n\n"
        "## What It Is (Plain English)\n\n"
        "MCP is an open standard connecting AI apps to tools.\n\n"
        "## How It Works\n\n"
        "- **Host-Client-Server:** Manages permissions cleanly.\n"
        "- **JSON-RPC 2.0:** Standard transport.\n\n"
        "## Verified Sources\n\n"
        "- [modelcontextprotocol.io](https://modelcontextprotocol.io/docs)\n"
        "- [Evil](javascript:alert(2))\n",
        encoding="utf-8",
    )

    scanned = scan_content_dir(w1)
    assert len(scanned["headlines"]) == 2
    first = scanned["headlines"][0]
    assert first["title"] == "Sweeping AI chip export bill"
    assert first["category"] == "Policy"
    assert first["source_name"] == "The Guardian"
    assert first["source_url"] == "https://example.com/article"
    assert "[!NOTE]" not in first["excerpt"]
    assert "**" not in first["title"] and "*" not in first["category"]
    assert first["why_it_matters"] == "Tightens hardware supply chains."
    # javascript: links must be dropped
    assert scanned["headlines"][1]["source_url"] == ""

    assert len(scanned["concepts"]) == 1
    tip = scanned["concepts"][0]
    assert tip["title"] == "Model Context Protocol (MCP)"
    assert tip["excerpt"] == "MCP is an open standard connecting AI apps to tools."
    assert tip["sources"] == [{"label": "modelcontextprotocol.io", "url": "https://modelcontextprotocol.io/docs", "host": "modelcontextprotocol.io"}]
    assert tip["meta"] == "Category: Agentic workflows | Maturity: Core"
    headings = [s["heading"] for s in tip["sections"]]
    assert headings == ["What It Is (Plain English)", "How It Works"]
    assert "Verified Sources" not in headings
    assert tip["sections"][1]["blocks"] == [
        {"type": "ul", "items": ["Host-Client-Server: Manages permissions cleanly.", "JSON-RPC 2.0: Standard transport."]}
    ]
    assert "[!NOTE]" not in tip["excerpt"]
    assert "Category:" not in tip["excerpt"]


def test_service_controls_allowlist_and_relay_static_assets(tmp_path: Path) -> None:
    _, client, csrf = _setup_client(tmp_path)

    # Maintenance page renders Services & Process Controls
    page = client.get("/admin/maintenance")
    assert page.status_code == 200
    assert "Services &amp; Process Controls" in page.text
    assert "Run Morning Digest Now" in page.text
    assert "Status only" in page.text

    # Unknown and status-only (tailscale) services are strictly rejected
    for key in ("nginx", "tailscale", "../etc/passwd"):
        r = client.post(f"/admin/maintenance/service/{key}/restart", data={"csrf_token": csrf})
        if key == "../etc/passwd":
            assert r.status_code in (404, 303)
        else:
            assert r.status_code == 303
            assert "error=service_unknown" in r.headers["location"]

    # Relay static JS and all 6 cropped editorial images serve with HTTP 200
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/app.css").status_code == 200
    for img in (
        "news-policy.jpg",
        "news-security.jpg",
        "news-hardware.jpg",
        "news-markets.jpg",
        "concept-ai.jpg",
        "work-pulse.jpg",
    ):
        resp = client.get(f"/static/img/{img}")
        assert resp.status_code == 200, img
        assert resp.headers["content-type"].startswith("image/jpeg")

    # Dashboard omits the old "Untrusted External" pill and exposes theme toggle + external JS
    dash = client.get("/")
    assert dash.status_code == 200
    assert "Untrusted External" not in dash.text
    assert 'data-theme-toggle' in dash.text
    assert 'src="/static/app.js"' in dash.text
    assert "style=" not in dash.text
    assert 'placeholder="DD-MM-YYYY"' in dash.text
    assert "data-date-input" in dash.text
    assert "data-date-trigger" in dash.text
    assert "data-date-popover" in dash.text


def test_due_date_dmy_parsing_validation_and_display(tmp_path: Path) -> None:
    cfg, client, csrf = _setup_client(tmp_path)

    # DD-MM-YYYY accepted, stored canonically as YYYY-MM-DD, displayed as DD-MM-YYYY
    r_dmy = client.post("/todos", data={"csrf_token": csrf, "title": "Renew cert", "due_at": "28-12-2026"})
    assert r_dmy.status_code == 303
    assert "notice=todo_added" in r_dmy.headers["location"]

    # Invalid calendar date rejected
    r_bad = client.post("/todos", data={"csrf_token": csrf, "title": "Bad date", "due_at": "31-02-2026"})
    assert r_bad.status_code == 303
    assert "error=invalid_todo" in r_bad.headers["location"]

    # Legacy ISO YYYY-MM-DD still accepted and displayed as DD-MM-YYYY
    r_iso = client.post("/todos", data={"csrf_token": csrf, "title": "Legacy ISO", "due_at": "2026-12-30"})
    assert r_iso.status_code == 303
    assert "notice=todo_added" in r_iso.headers["location"]

    conn = connect_db(cfg.db_path)
    try:
        rows = {r["title"]: r["due_at"] for r in conn.execute("SELECT title, due_at FROM todos").fetchall()}
    finally:
        conn.close()
    assert rows["Renew cert"] == "2026-12-28"
    assert rows["Legacy ISO"] == "2026-12-30"
    assert "Bad date" not in rows

    dash = client.get("/")
    assert "Due 28-12-2026" in dash.text
    assert "Due 30-12-2026" in dash.text
    assert "style=" not in dash.text


def test_reader_dialog_full_content_template(tmp_path: Path) -> None:
    cfg, client, _ = _setup_client(tmp_path)
    tt_dir = cfg.content_dir / "concepts"
    tt_dir.mkdir(parents=True, exist_ok=True)
    (tt_dir / "2026-12-26 — Daily Gen AI Concept.md").write_text(
        "---\ncreated: '2026-12-26'\n---\n\n"
        "# Model Context Protocol (MCP)\n\n"
        "**Category:** Agentic workflows | **Maturity:** Core\n\n"
        "## What It Is (Plain English)\n\n"
        "MCP connects AI apps to tools cleanly.\n\n"
        "## How It Works\n\n"
        "- **Discovery:** Lists server tools dynamically.\n\n"
        "## Practical Example\n\n"
        "Query CI logs safely via <script>alert(1)</script> escaping.\n\n"
        "## Verified Sources\n\n"
        "- [modelcontextprotocol.io](https://modelcontextprotocol.io/docs)\n",
        encoding="utf-8",
    )

    dash = client.get("/")
    assert dash.status_code == 200
    assert '<dialog id="reader-dialog"' in dash.text
    assert 'closedby="any"' in dash.text
    assert 'class="reader-tpl"' in dash.text
    assert "data-open-reader" in dash.text
    assert "Discovery: Lists server tools dynamically." in dash.text
    assert "<script>alert(1)</script>" not in dash.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in dash.text
    assert "style=" not in dash.text


def test_board_tabs_fix_agent_null_guards_and_mrkdwn_escape(tmp_path: Path, monkeypatch) -> None:
    from collector import host_collector
    from hub.channels.base import format_plain_digest
    from hub.content import _safe_external_https_url

    _, client, _ = _setup_client(tmp_path)
    dash = client.get("/")
    # Segmented tab bar removed in favor of clickable stat pills and section page links
    assert "data-board" in dash.text
    assert 'data-section="board"' not in dash.text
    assert 'class="segmented"' not in dash.text
    for href in ('href="/work"', 'href="/todos"', 'href="/pending"', 'href="/news"', 'href="/concepts"'):
        assert href in dash.text, href

    # BF-06: collect_local_agents tolerates null result/agents/non-dict entries
    fake_agent_bin = tmp_path / "agent-list-tool"
    fake_agent_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_agent_bin.chmod(0o700)
    monkeypatch.setenv("OCC_AGENT_LIST_CMD", f"{fake_agent_bin} agent list")
    for payload in ({"result": None}, {"result": {"agents": None}}, {"result": {"agents": [None, "bad", 42]}}):
        monkeypatch.setattr(host_collector, "_run_json_cmd", lambda _args, p=payload: p)
        assert host_collector.collect_local_agents() == []

    # PI-ADV-01: Slack mrkdwn escaping neutralizes angle brackets and ampersands
    fake_summary = {
        "generated_at": "2026-12-26T00:00:00Z",
        "hosts": [],
        "conflicts": [],
        "sections": {
            "work_going_on": {"projects": []},
            "where_left_off": [],
            "pending_with_me": [],
            "todos": [],
            "news_and_highlights": {"headlines": [{"title": "<https://evil.example|Click> & <!channel>"}]},
        },
    }
    esc = format_plain_digest(fake_summary, escape_mrkdwn=True)
    assert "<https://evil.example|Click>" not in esc
    assert "&lt;https://evil.example|Click&gt; &amp; &lt;!channel&gt;" in esc

    # PI-ADV-02: private/loopback/tailnet/control/secret URLs rejected
    assert _safe_external_https_url("https://127.0.0.1/a") == ("", "")
    assert _safe_external_https_url("https://100.64.0.10/a") == ("", "")
    assert _safe_external_https_url("https://example.com/\u202ea") == ("", "")
    assert _safe_external_https_url("https://example.com/\\evil") == ("", "")
    assert _safe_external_https_url("https://2130706433/a") == ("", "")
    assert _safe_external_https_url("https://0x7f000001/a") == ("", "")
    assert _safe_external_https_url("https://intranet/a") == ("", "")
    assert _safe_external_https_url("https://host.local/a") == ("", "")
    url, host = _safe_external_https_url("https://modelcontextprotocol.io/docs")
    assert url == "https://modelcontextprotocol.io/docs" and host == "modelcontextprotocol.io"


def test_projects_file_checkpoints_and_dedicated_pages(tmp_path: Path) -> None:
    from collector.host_collector import collect_session_checkpoints

    pf = tmp_path / "projects.json"
    pf.write_text(
        json.dumps([
            {
                "id": "clean-room-gate",
                "title": "Clean Room Gate",
                "stage": "design",
                "approval_status": "pending",
                "source_ref": "2026-12-25 — Clean Room Gate",
                "next_step": "Stage 3 Solution Design",
                "artifacts": ["Baseline", "Options"],
                "objective": "Build gate <img src=x onerror=alert(1)>",
            },
            {
                "id": "secret-plan",
                "title": "Long Secret Plan",
                "stage": "active",
                "objective": "sk-\u200bFAKE12345678901234567890 " + ("word " * 100),
            },
        ]),
        encoding="utf-8",
    )
    items = collect_projects_file(pf)
    assert len(items) == 2
    assert items[0]["title"] == "Clean Room Gate"
    assert items[0]["stage"] == "design"
    assert items[0]["approval_status"] == "pending"
    assert ("sk-" + "FAKE12345678901234567890") not in items[1]["objective"]
    assert "[REDACTED]" in items[1]["objective"]

    # Direct HostSnapshotIn validation: legacy minimal item & Cf-only artifact stripped
    from hub.models import HostSnapshotIn
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    snap_ok = HostSnapshotIn.model_validate(
        {
            "host_id": "workstation-b",
            "sequence_no": 1,
            "collected_at": now_iso,
            "projects": [
                {"id": "legacy-plan", "title": "Legacy Plan", "stage": "active", "artifacts": ["\u200b", "Keep Me"]},
            ],
        }
    )
    assert snap_ok.projects[0].artifacts == ["Keep Me"]
    assert snap_ok.projects[0].objective == ""

    # Content briefing & inbox enrichment + README.md exclusion + javascript: link filtering
    w1_dir = tmp_path / "content-demo"
    (w1_dir / "briefings").mkdir(parents=True, exist_ok=True)
    (w1_dir / "inbox").mkdir(parents=True, exist_ok=True)
    (w1_dir / "inbox" / "README.md").write_text("# Ignore me\n", encoding="utf-8")
    (w1_dir / "briefings" / "2026-12-26 — Morning Brief.md").write_text(
        "# Morning Brief\n\n## Summary\n\nCheck [Safe](https://example.com) and [Bad](javascript:alert(1)).\n\n## Verified Sources\n\n- [Example](https://example.com/brief)\n- [Evil](javascript:alert(2))\n",
        encoding="utf-8",
    )
    w1_scanned = scan_content_dir(w1_dir)
    assert w1_scanned["inbox"] == []
    assert len(w1_scanned["briefings"]) == 1
    assert w1_scanned["briefings"][0]["sections"][0]["heading"] == "Summary"
    assert w1_scanned["briefings"][0]["sources"] == [{"label": "Example", "url": "https://example.com/brief", "host": "example.com"}]

    # Paused session checkpoints collected; archived skipped
    cp_dir = tmp_path / "outputs" / "session-checkpoints" / "sessions"
    (cp_dir / "paused-one").mkdir(parents=True)
    (cp_dir / "paused-one" / "manifest.json").write_text(
        json.dumps(
            {
                "handle": "paused-one",
                "project": "Demo Project",
                "session_state": "paused",
                "updated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "first_step": "`Run next slice`",
                "snapshot": {"git": {"branch": "master"}},
            }
        ),
        encoding="utf-8",
    )
    (cp_dir / "archived-one").mkdir(parents=True)
    (cp_dir / "archived-one" / "manifest.json").write_text(
        json.dumps({"handle": "archived-one", "session_state": "archived"}),
        encoding="utf-8",
    )
    cps = collect_session_checkpoints(cp_dir)
    assert len(cps) == 1
    assert cps[0]["handle"] == "paused-one"
    assert cps[0]["first_step"] == "Run next slice"

    # Dedicated /work, /todos, /pending, /news, /concepts pages render cleanly with Back to Overview
    cfg, client, csrf = _setup_client(tmp_path)
    conn = connect_db(cfg.db_path)
    try:
        enroll_host(conn, HostEnrollIn(host_id="workstation-b", display_name="Workstation B", host_class="intermittent"))
        now_ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute(
            "INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json) VALUES (?,?,?,?,?,?)",
            (
                "workstation-b",
                1,
                now_ts,
                now_ts,
                "c" * 64,
                json.dumps(
                    {
                        "local_agents": [],
                        "checkpoints": cps,
                        "projects": [
                            items[0],
                            {"id": "legacy-plan", "title": "Legacy Plan", "stage": "active"},
                        ],
                        "git_pulse": [{"repo": "OpsHub", "branch": "master", "dirty_count": 0, "head_sha": "abc12345"}],
                    }
                ),
            ),
        )
        conn.execute(
            "INSERT INTO pending_items (canonical_key, category, source_type, source_host, title, detail, resume_cmd, conflict_flag, status, collected_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                "checkpoint:workstation-b:paused-one",
                "Projects",
                "session_checkpoint",
                "workstation-b",
                "Demo Pending Checkpoint",
                "Resume Demo Project safely",
                "echo check-first",
                0,
                "open",
                now_ts,
                now_ts,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    dash = client.get("/")
    assert 'href="/work"' in dash.text
    assert 'href="/todos"' in dash.text
    assert 'href="/pending"' in dash.text
    assert 'href="/news"' in dash.text
    assert 'href="/concepts"' in dash.text
    assert "View all →" not in dash.text
    assert "intermittent" not in dash.text
    assert 'data-reader-card' in dash.text
    assert 'Read full' in dash.text
    assert 'Options' in dash.text
    assert '2026-12-25 — Clean Room Gate' in dash.text
    assert 'Stage 3 Solution Design' in dash.text
    assert 'Legacy Plan' in dash.text
    assert '<img src=x onerror=alert(1)>' not in dash.text
    assert '&lt;img src=x onerror=alert(1)&gt;' in dash.text
    for route in ("/work", "/todos", "/pending", "/news", "/concepts"):
        resp = client.get(route)
        assert resp.status_code == 200, route
        assert "Back to Overview" in resp.text
        assert "style=" not in resp.text
        if route == "/work":
            assert "intermittent" not in resp.text
            assert "Waiting for first snapshot." not in resp.text
            assert "OpsHub (master)" in resp.text
            assert "paused-one" in resp.text
            assert 'id="reader-dialog"' in resp.text
            assert 'data-reader-card' in resp.text
            assert 'Read full' in resp.text
            assert 'Options' in resp.text
            assert '2026-12-25 — Clean Room Gate' in resp.text
            assert 'Stage 3 Solution Design' in resp.text
            assert 'Legacy Plan' in resp.text
            assert '<img src=x onerror=alert(1)>' not in resp.text
            assert '&lt;img src=x onerror=alert(1)&gt;' in resp.text
        if route == "/pending":
            assert 'id="reader-dialog"' in resp.text
            assert 'data-reader-card' in resp.text
            assert 'Read full' in resp.text
            assert 'Demo Pending Checkpoint' in resp.text
            assert 'Resume Demo Project safely' in resp.text

    # return_to allows /todos and blocks open redirects
    r_local = client.post("/todos", data={"csrf_token": csrf, "title": "On todos page", "return_to": "/todos"})
    assert r_local.status_code == 303
    assert r_local.headers["location"] == "/todos?notice=todo_added"
    r_evil = client.post("/todos", data={"csrf_token": csrf, "title": "Safe fallback", "return_to": "https://evil.example"})
    assert r_evil.status_code == 303
    assert r_evil.headers["location"] == "/?notice=todo_added"


def test_news_and_concepts_auto_pagination_over_six(tmp_path: Path) -> None:
    cfg, client, _ = _setup_client(tmp_path)
    hl_dir = cfg.content_dir / "news"
    tt_dir = cfg.content_dir / "concepts"
    hl_dir.mkdir(parents=True, exist_ok=True)
    tt_dir.mkdir(parents=True, exist_ok=True)

    def _write_headlines(count: int) -> None:
        lines = ["---", "created: '2026-12-26'", "---", "", "## Briefing"]
        for i in range(1, count + 1):
            lines.append(f"\n**{i}. Headline {i}** · *Policy*\nSummary {i}.\n[Src](https://example.com/{i})")
        (hl_dir / "2026-12-26 — Tech & AI Briefing.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _write_concepts(count: int) -> None:
        for i in range(1, count + 1):
            (tt_dir / f"2026-12-{i:02d} — Daily Gen AI Concept.md").write_text(
                f"---\ncreated: '2026-12-{i:02d}'\n---\n\n# Concept {i}\n\n## What It Is\n\nBody {i}.\n",
                encoding="utf-8",
            )

    # <= 6 items: no pagination bar shown
    _write_headlines(5)
    _write_concepts(4)
    n_small = client.get("/news")
    c_small = client.get("/concepts")
    assert n_small.status_code == 200 and c_small.status_code == 200
    assert '<nav class="pagination"' not in n_small.text
    assert '<nav class="pagination"' not in c_small.text
    assert n_small.text.count("data-reader-card") == 5
    assert c_small.text.count("data-reader-card") == 4

    # > 6 items: automatic pagination appears with 6 per page
    _write_headlines(9)
    _write_concepts(8)
    n_p1 = client.get("/news")
    assert n_p1.status_code == 200
    assert '<nav class="pagination"' in n_p1.text
    assert "Showing 1–6 of 9 · Page 1 of 2" in n_p1.text
    assert n_p1.text.count("data-reader-card") == 6
    assert 'href="/news?page=2"' in n_p1.text
    assert "style=" not in n_p1.text

    n_p2 = client.get("/news?page=2")
    assert n_p2.status_code == 200
    assert "Showing 7–9 of 9 · Page 2 of 2" in n_p2.text
    assert n_p2.text.count("data-reader-card") == 3
    assert 'href="/news?page=1"' in n_p2.text

    c_p1 = client.get("/concepts")
    assert c_p1.status_code == 200
    assert '<nav class="pagination"' in c_p1.text
    assert "Showing 1–6 of 8 · Page 1 of 2" in c_p1.text
    assert c_p1.text.count("data-reader-card") == 6
    assert 'href="/concepts?page=2"' in c_p1.text
    assert "style=" not in c_p1.text

    c_p2 = client.get("/concepts?page=2")
    assert c_p2.status_code == 200
    assert "Showing 7–8 of 8 · Page 2 of 2" in c_p2.text
    assert c_p2.text.count("data-reader-card") == 2

    # Invalid / out-of-range / huge / Unicode / metachar page params clamp safely with HTTP 200
    for bad, expect in (
        ("abc", "Page 1 of 2"),
        ("-1", "Page 1 of 2"),
        ("0", "Page 1 of 2"),
        ("999", "Page 2 of 2"),
        ("9999999", "Page 2 of 2"),
        ("٢", "Page 1 of 2"),
        ("%3Cscript%3E", "Page 1 of 2"),
    ):
        r_n = client.get(f"/news?page={bad}")
        r_c = client.get(f"/concepts?page={bad}")
        assert r_n.status_code == 200 and expect in r_n.text
        assert r_c.status_code == 200 and expect in r_c.text
        assert "<script>" not in r_n.text and "<script>" not in r_c.text

    # Accessibility markers on pagination bar
    assert 'aria-label="Headlines pagination"' in n_p1.text
    assert 'aria-label="Concepts pagination"' in c_p1.text
    assert 'aria-current="page"' in n_p1.text
    assert 'aria-disabled="true"' in n_p1.text
    assert 'aria-label="Page 2"' in n_p1.text

    # Direct _paginate boundary & 10-page ellipsis invariant (zero un-ellipsized gaps)
    from hub.app import _paginate
    assert _paginate([], "1", 6)["total_pages"] == 1
    assert _paginate([1], "1", 6)["total_pages"] == 1
    assert _paginate(list(range(6)), "1", 6)["total_pages"] == 1
    assert _paginate(list(range(7)), "1", 6)["total_pages"] == 2
    assert _paginate(list(range(54)), "1", 6)["total_pages"] == 9
    assert _paginate(list(range(55)), "1", 6)["total_pages"] == 10
    p60_list = list(range(60))
    for cur in range(1, 11):
        res = _paginate(p60_list, str(cur), 6)
        assert res["page"] == cur and res["total_pages"] == 10
        seq = res["pages"]
        assert seq[0] == 1 and seq[-1] == 10
        for a, b in zip(seq, seq[1:]):
            if a is not None and b is not None:
                assert b - a == 1, f"un-ellipsized gap on page {cur}: {seq}"
    assert _paginate(p60_list, "4", 6)["pages"] == [1, None, 3, 4, 5, None, 10]
    assert _paginate(p60_list, "7", 6)["pages"] == [1, None, 6, 7, 8, None, 10]
    assert _paginate(p60_list, "9999999", 6)["page"] == 10


def test_overview_compact_and_pending_todos_auto_pagination(tmp_path: Path) -> None:
    import re as _re

    cfg, client, _ = _setup_client(tmp_path)
    conn = connect_db(cfg.db_path)
    try:
        enroll_host(conn, HostEnrollIn(host_id="workstation-b", display_name="Workstation B", host_class="intermittent"))
        now_ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        cps = [
            {"handle": f"cp-{i}", "project": f"Proj {i}", "branch": "main", "age_days": i, "first_step": f"Step {i}"}
            for i in range(1, 8)
        ]
        conn.execute(
            "INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json) VALUES (?,?,?,?,?,?)",
            ("workstation-b", 1, now_ts, now_ts, "d" * 64, json.dumps({"checkpoints": cps})),
        )
        for idx in range(1, 9):
            conn.execute(
                "INSERT INTO pending_items (canonical_key, category, source_type, source_host, title, detail, resume_cmd, conflict_flag, status, collected_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    f"checkpoint:workstation-b:cp-{idx}",
                    "Projects",
                    "session_checkpoint",
                    "workstation-b",
                    f"Pending Item {idx}",
                    f"Long detail line for item {idx}.",
                    f"echo cmd-{idx}",
                    0,
                    "open",
                    now_ts,
                    now_ts,
                ),
            )
            conn.execute(
                "INSERT INTO todos (title, due_at, priority, status, version, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                (f"Todo Item {idx}", "2026-12-30", "normal", "open", 1, now_ts, now_ts),
            )
        conn.commit()
    finally:
        conn.close()

    dash = client.get("/")
    assert dash.status_code == 200
    assert "style=" not in dash.text
    assert "View all →" not in dash.text

    # Pending column compacted to 3 cards + +5 more link; zero resume_cmd on any card face
    pending_section = dash.text.split('<section data-section="pending">', 1)[1].split("</section>", 1)[0]
    assert pending_section.count("data-reader-card") == 3
    assert "+5 more pending items →" in pending_section
    assert 'class="more-link-card" href="/pending"' in pending_section
    assert "line-clamp-2" in pending_section
    pending_faces = _re.sub(r'<template class="reader-tpl">.*?</template>', "", pending_section, flags=_re.DOTALL)
    assert "echo cmd-" not in pending_faces
    assert "echo cmd-" in pending_section
    assert "Inspect suggested commands before pasting into a terminal." in pending_section

    # To-Dos column compacted to 3 open cards + +5 more link
    todos_section = dash.text.split('<section data-section="todos">', 1)[1].split("</section>", 1)[0]
    assert todos_section.count("Todo Item ") == 3
    assert "+5 more to-dos →" in todos_section
    assert 'class="more-link-card" href="/todos"' in todos_section

    # /pending automatic >6 pagination
    p1 = client.get("/pending")
    assert p1.status_code == 200
    assert p1.text.count("data-reader-card") == 6
    assert '<nav class="pagination"' in p1.text
    assert "Showing 1–6 of 8 · Page 1 of 2" in p1.text
    assert 'href="/pending?page=2"' in p1.text
    assert 'aria-label="Pending items pagination"' in p1.text
    p2 = client.get("/pending?page=2")
    assert p2.status_code == 200
    assert p2.text.count("data-reader-card") == 2
    assert "Showing 7–8 of 8 · Page 2 of 2" in p2.text

    # /todos automatic >6 pagination
    t1 = client.get("/todos")
    assert t1.status_code == 200
    assert t1.text.count("Todo Item ") == 6
    assert '<nav class="pagination"' in t1.text
    assert "Showing 1–6 of 8 · Page 1 of 2" in t1.text
    assert 'href="/todos?page=2"' in t1.text
    assert 'aria-label="To-dos pagination"' in t1.text
    t2 = client.get("/todos?page=2")
    assert t2.status_code == 200
    assert t2.text.count("Todo Item ") == 2
    assert "Showing 7–8 of 8 · Page 2 of 2" in t2.text

    # /work checkpoints automatic >6 pagination
    w1 = client.get("/work")
    assert w1.status_code == 200
    assert 'aria-label="Checkpoints pagination"' in w1.text
    assert "Showing 1–6 of 7 · Page 1 of 2" in w1.text
    assert 'href="/work?cp_page=2"' in w1.text
    w2 = client.get("/work?cp_page=2")
    assert w2.status_code == 200
    assert "Showing 7–7 of 7 · Page 2 of 2" in w2.text

    # Invalid & zero-padded >6-digit page params clamp cleanly to page 1
    for url in ("/pending?page=abc", "/pending?page=0000001", "/todos?page=abc", "/todos?page=0000001", "/work?cp_page=abc", "/work?cp_page=0000001"):
        r = client.get(url)
        assert r.status_code == 200 and "Page 1 of 2" in r.text, url


def test_decluttered_header_pill_colors_filters_and_global_search(tmp_path: Path) -> None:
    cfg, client, _ = _setup_client(tmp_path)
    hl_dir = cfg.content_dir / "news"
    tt_dir = cfg.content_dir / "concepts"
    br_dir = cfg.content_dir / "briefings"
    hl_dir.mkdir(parents=True, exist_ok=True)
    tt_dir.mkdir(parents=True, exist_ok=True)
    br_dir.mkdir(parents=True, exist_ok=True)

    # Create 8 headlines (5 Policy, 3 Security) and 2 concepts
    hl_lines = ["---", "created: '2026-12-26'", "---", "", "## Briefing"]
    for i in range(1, 9):
        cat = "Policy" if i <= 5 else "Security"
        hl_lines.append(f"\n**{i}. AlphaBrief Headline {i}** · *{cat}*\nSummary {i}.\n[Src](https://example.com/h{i})")
    (hl_dir / "2026-12-26 — Tech & AI Briefing.md").write_text("\n".join(hl_lines) + "\n", encoding="utf-8")
    (tt_dir / "2026-12-26 — Daily Gen AI Concept.md").write_text(
        "---\ncreated: '2026-12-26'\n---\n\n# AlphaConcept One\n\n## What It Is\n\nExplains RAG.\n",
        encoding="utf-8",
    )
    for i in range(1, 9):
        (br_dir / f"2026-12-{i:02d} — AlphaBriefing {i}.md").write_text(
            f"# AlphaBriefing {i}\n\n## Summary\n\nDaily note {i}.\n",
            encoding="utf-8",
        )

    conn = connect_db(cfg.db_path)
    try:
        enroll_host(conn, HostEnrollIn(host_id="workstation-b", display_name="Workstation B", host_class="intermittent"))
        enroll_host(conn, HostEnrollIn(host_id="workstation-a", display_name="Workstation A", host_class="intermittent"))
        now_ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        w2_plans = [
            {"id": f"plan-{i}", "title": f"AlphaPlan {i}", "stage": "design" if i <= 4 else "executing", "source_host": "workstation-b", "objective": f"Build feature {i}"}
            for i in range(1, 9)
        ]
        cps = [
            {"handle": f"alpha-cp-{i}", "project": f"AlphaCP {i}", "branch": "main", "age_days": i, "first_step": f"Run step {i}"}
            for i in range(1, 9)
        ]
        conn.execute(
            "INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json) VALUES (?,?,?,?,?,?)",
            ("workstation-b", 1, now_ts, now_ts, "e" * 64, json.dumps({"projects": w2_plans, "checkpoints": cps})),
        )
        conn.execute(
            "INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json) VALUES (?,?,?,?,?,?)",
            ("workstation-a", 1, now_ts, now_ts, "f" * 64, json.dumps({"projects": [], "checkpoints": []})),
        )
        for i in range(1, 9):
            conn.execute(
                "INSERT INTO pending_items (canonical_key, category, source_type, source_host, title, detail, resume_cmd, conflict_flag, status, collected_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    f"checkpoint:workstation-b:alpha-cp-{i}",
                    "Projects",
                    "session_checkpoint" if i <= 5 else "review_gate",
                    "workstation-b" if i <= 6 else "workstation-a",
                    f"AlphaPending {i}",
                    f"Detail {i}",
                    f"echo alpha-cmd-{i}",
                    0,
                    "open",
                    now_ts,
                    now_ts,
                ),
            )
            conn.execute(
                "INSERT INTO todos (title, due_at, priority, status, version, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                (
                    f"AlphaTodo {i}",
                    "2026-12-30",
                    "high" if i <= 2 else "normal",
                    "open" if i <= 6 else "snoozed",
                    1,
                    now_ts,
                    now_ts,
                ),
            )
        conn.commit()
    finally:
        conn.close()

    # 1. De-cluttered topbar & Overview + column pill colors (mint Work, pink Pending, blue To-Dos)
    dash = client.get("/")
    assert dash.status_code == 200
    assert 'class="primary-nav"' in dash.text
    assert 'class="nav-menu ' in dash.text
    assert 'href="/admin"' in dash.text
    assert 'href="/admin/maintenance"' in dash.text
    assert 'action="/refresh"' in dash.text
    assert 'action="/logout"' in dash.text
    assert 'class="overview-bar"' in dash.text
    assert 'class="host-chip"' in dash.text
    assert 'action="/search"' in dash.text
    assert 'class="search-submit"' in dash.text
    assert "data-live-search" not in dash.text
    assert 'class="stat-pills"' not in dash.text
    assert 'class="host-strip"' not in dash.text
    assert "View all →" not in dash.text
    assert "intermittent" not in dash.text
    assert "style=" not in dash.text

    work_sec = dash.text.split('<section data-section="work">', 1)[1].split("</section>", 1)[0]
    todos_sec = dash.text.split('<section data-section="todos">', 1)[1].split("</section>", 1)[0]
    pending_sec = dash.text.split('<section data-section="pending">', 1)[1].split("</section>", 1)[0]
    assert "pill-markets" in work_sec
    assert "pill-hardware" not in work_sec
    assert "pill-concept" not in work_sec
    assert "pill-concept" in todos_sec
    assert "pill-security" in pending_sec
    assert "pill-hardware" not in pending_sec

    # Dark-mode CSS pill tokens: Work=mint, To-Dos=blue, Pending=pink
    css = client.get("/static/app.css")
    assert css.status_code == 200
    assert "--pill-markets-bg: #0f3831;" in css.text
    assert "--pill-concept-bg: #172a46;" in css.text
    assert "--pill-security-bg: #3f1822;" in css.text

    # 2. Global /search: empty prompt, cross-section results, scopes, invalid scope, >6 pagination, XSS
    s_empty = client.get("/search")
    assert s_empty.status_code == 200
    assert "Enter a keyword above" in s_empty.text
    assert "style=" not in s_empty.text

    s_all = client.get("/search?q=Alpha")
    assert s_all.status_code == 200
    assert "External sources and suggested commands" in s_all.text
    assert 'aria-label="Search results pagination"' in s_all.text
    assert 'href="/search?q=Alpha&amp;page=2"' in s_all.text
    assert 'data-view-btn="list"' in s_all.text
    assert "data-view-container" in s_all.text
    assert "pre-wrap" in s_all.text
    assert "pill-security" in s_all.text

    s_scope = client.get("/search?q=Alpha&scope=work&page=2")
    assert s_scope.status_code == 200
    assert 'href="/search?q=Alpha&amp;scope=work&amp;page=1"' in s_scope.text
    assert "Page 2 of " in s_scope.text

    s_bad_scope = client.get("/search?q=Alpha&scope=bogus")
    assert s_bad_scope.status_code == 200
    assert "Results for &ldquo;Alpha&rdquo;" in s_bad_scope.text

    s_xss = client.get("/search?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert s_xss.status_code == 200
    assert "<script>alert(1)</script>" not in s_xss.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in s_xss.text

    # 3. /work: w2_page, cp_page, w1_page pagination + filters + PI-ADV-02 unconditional warning
    w_p1 = client.get("/work")
    assert w_p1.status_code == 200
    assert 'aria-label="Projects pagination"' in w_p1.text
    assert 'aria-label="Checkpoints pagination"' in w_p1.text
    assert 'aria-label="Notes pagination"' in w_p1.text
    assert "Review suggested next steps before running commands." in w_p1.text
    assert "pill-markets" in w_p1.text
    assert "intermittent" not in w_p1.text
    assert 'data-view-btn="list"' in w_p1.text
    assert "data-view-container" in w_p1.text
    assert "style=" not in w_p1.text

    w_filt = client.get("/work?q=AlphaPlan&stage=design&host=workstation-b")
    assert w_filt.status_code == 200
    assert "AlphaPlan 1" in w_filt.text and "AlphaPlan 5" not in w_filt.text

    # 4. /pending: filters, filter-preserving pagination, pink pill, PI-ADV-01 warning + pre-wrap
    p_all = client.get("/pending")
    assert p_all.status_code == 200
    assert "Inspect suggested commands before pasting into a terminal." in p_all.text
    assert 'class="kcard-desc mono break-all pre-wrap"' in p_all.text
    assert "pill-security" in p_all.text
    assert "Showing 1–6 of 8 · Page 1 of 2" in p_all.text
    p_filt = client.get("/pending?q=AlphaPending&source_type=review_gate&host=workstation-a")
    assert p_filt.status_code == 200
    assert "AlphaPending 7" in p_filt.text and "AlphaPending 1" not in p_filt.text

    # 5. /todos: filters & pagination
    t_filt = client.get("/todos?q=AlphaTodo&priority=high&status=open")
    assert t_filt.status_code == 200
    assert "AlphaTodo 1" in t_filt.text and "AlphaTodo 4" not in t_filt.text
    assert 'data-view-btn="list"' in t_filt.text

    # 6. /news & /concepts: filters & pagination URL preservation
    n_filt = client.get("/news?category=Security")
    assert n_filt.status_code == 200
    assert "AlphaBrief Headline 6" in n_filt.text and "AlphaBrief Headline 1" not in n_filt.text
    n_page = client.get("/news?q=AlphaBrief&page=2")
    assert n_page.status_code == 200
    assert 'href="/news?q=AlphaBrief&amp;page=1"' in n_page.text

    c_filt = client.get("/concepts?q=AlphaConcept")
    assert c_filt.status_code == 200
    assert "AlphaConcept One" in c_filt.text
    c_miss = client.get("/concepts?q=NoSuchConceptXYZ")
    assert c_miss.status_code == 200
    assert "No concepts match the current filter." in c_miss.text

    # 7. Multi-paginator sibling param preservation + invalid sibling clamping on /work
    w_sib = client.get("/work?q=Alpha&proj_page=2&cp_page=2&notes_page=2")
    assert w_sib.status_code == 200
    assert 'href="/work?q=Alpha&amp;cp_page=2&amp;notes_page=2&amp;proj_page=1"' in w_sib.text
    w_bad_sib = client.get("/work?q=Alpha&proj_page=abc&cp_page=999")
    assert w_bad_sib.status_code == 200
    assert "Page 1 of 2" in w_bad_sib.text and "Page 2 of 2" in w_bad_sib.text

    # 8. /pending and /todos filtered pagination URL preservation + /search inbox/README.md exclusion & host filter
    p_filt_pg = client.get("/pending?q=AlphaPending&page=2")
    assert p_filt_pg.status_code == 200
    assert 'href="/pending?q=AlphaPending&amp;page=1"' in p_filt_pg.text
    t_filt_pg = client.get("/todos?q=AlphaTodo&page=2")
    assert t_filt_pg.status_code == 200
    assert 'href="/todos?q=AlphaTodo&amp;page=1"' in t_filt_pg.text
    ib_dir = cfg.content_dir / "inbox"
    ib_dir.mkdir(parents=True, exist_ok=True)
    (ib_dir / "README.md").write_text("# AlphaReadmeSentinel\n", encoding="utf-8")
    s_readme = client.get("/search?q=AlphaReadmeSentinel")
    assert s_readme.status_code == 200
    assert "No results found" in s_readme.text

    # 9. Template safe_https filter reuses strict public-HTTPS validator (blocks loopback/tailnet/userinfo/bidi)
    from hub.content import _safe_external_https_url
    for bad_url in (
        "https://127.0.0.1/x",
        "https://100.64.0.10/x",
        "https://user:pass@example.com/x",
        "https://example.com/\\evil",
        "https://example.com/\u202ex",
    ):
        assert _safe_external_https_url(bad_url) == ("", ""), bad_url

    # 10. List-view CSS keeps pre-wrap suggested commands unclamped & light --muted meets AA contrast
    assert ".cards-3.view-list .kcard-desc.pre-wrap" in css.text
    assert "--muted: #5b6472;" in css.text
    assert "Vault/collector data" in s_all.text
    assert "External web source" in client.get("/news").text
    assert "External/vault note" in client.get("/concepts").text


def test_client_features_fluidity_batch_a_b_c(tmp_path: Path, monkeypatch) -> None:
    from hub import app as hub_app

    cfg, client, csrf = _setup_client(tmp_path)

    # 1. Blocking /static/theme-init.js loaded BEFORE app.css to prevent dark-mode white flash
    ti = client.get("/static/theme-init.js")
    assert ti.status_code == 200
    assert "occ_theme" in ti.text and "data-theme" in ti.text
    dash = client.get("/")
    ti_pos = dash.text.find('<script src="/static/theme-init.js"></script>')
    css_pos = dash.text.find('<link rel="stylesheet" href="/static/app.css">')
    assert ti_pos != -1 and css_pos != -1 and ti_pos < css_pos

    # 2. Landmarks, skip link, single shared reader & confirm dialogs, Snooze 1d on Overview Pending
    assert '<main id="main-content" tabindex="-1">' in dash.text
    assert 'class="skip-link" href="#main-content"' in dash.text
    assert dash.text.count('<dialog id="reader-dialog"') == 1
    assert dash.text.count('<dialog id="confirm-dialog"') == 1
    assert 'data-loading-label="Adding…"' in dash.text
    assert 'data-loading-label="Refreshing…"' in dash.text
    assert 'name="return_to" value="/"' in dash.text
    assert 'width="640" height="210"' in dash.text
    assert 'decoding="async" alt=""' in dash.text
    assert "data-searchable" not in dash.text

    # 3. manifest.json matches dark-green palette
    manifest = client.get("/static/manifest.json")
    assert manifest.status_code == 200
    mj = manifest.json()
    assert mj["background_color"] == "#07120d"
    assert mj["theme_color"] == "#34d399"

    # 4. integrity_failed renders as error banner (role="alert") not info notice
    monkeypatch.setattr(hub_app, "run_integrity_and_checkpoint", lambda *_a, **_kw: {"integrity_ok": False})
    r_int = client.post("/admin/maintenance/integrity", data={"csrf_token": csrf})
    assert r_int.status_code == 303
    assert r_int.headers["location"] == "/admin/maintenance?error=integrity_failed"
    maint_err = client.get("/admin/maintenance?error=integrity_failed")
    assert maint_err.status_code == 200
    assert 'class="flash flash-err" role="alert"' in maint_err.text
    assert "SQLite integrity check FAILED" in maint_err.text

    # 5. /refresh preserves allowlisted return_to and reports refreshed_partial on host poll error
    async def _fake_refresh_partial(*_a, **_kw):
        return {"refreshed_at": "2026-12-26T00:00:00Z", "poll_results": [{"host_id": "mini", "status": "offline"}], "summary": {}}

    monkeypatch.setattr(hub_app, "refresh_on_demand", _fake_refresh_partial)
    r_ref = client.post("/refresh", data={"csrf_token": csrf, "return_to": "/work"})
    assert r_ref.status_code == 303
    assert r_ref.headers["location"] == "/work?notice=refreshed_partial"
    # Verify refreshed_partial banner actually renders on /work, /news, /concepts, and /search
    for dest in ("/work", "/news", "/concepts", "/search"):
        r_dest = client.get(f"{dest}?notice=refreshed_partial")
        assert r_dest.status_code == 200, dest
        assert "unreachable or returned an error" in r_dest.text, dest
    r_ref_evil = client.post("/refresh", data={"csrf_token": csrf, "return_to": "https://evil.example"})
    assert r_ref_evil.status_code == 303
    assert r_ref_evil.headers["location"] == "/?notice=refreshed_partial"

    # 6. HTML error page for browser Accept: text/html; JSON preserved for /api/*, /webhooks/*, and non-HTML
    r_404_html = client.get("/does-not-exist", headers={"Accept": "text/html"})
    assert r_404_html.status_code == 404
    assert "Page not found" in r_404_html.text
    assert "style=" not in r_404_html.text
    r_403_html = client.post("/todos", data={"csrf_token": "bad", "title": "x"}, headers={"Accept": "text/html"})
    assert r_403_html.status_code == 403
    assert "Access or session expired" in r_403_html.text
    r_404_api = client.get("/api/v1/does-not-exist", headers={"Accept": "text/html"})
    assert r_404_api.status_code == 404
    assert r_404_api.json() == {"detail": "Not Found"}
    r_404_wh = client.post("/webhooks/does-not-exist", headers={"Accept": "text/html"})
    assert r_404_wh.status_code == 404
    assert r_404_wh.json() == {"detail": "Not Found"}
    r_404_json = client.get("/does-not-exist", headers={"Accept": "application/json"})
    assert r_404_json.status_code == 404
    assert r_404_json.json() == {"detail": "Not Found"}

    # 7. Admin pages: .page-head, confirmations, copy buttons, formatted row_counts, active_nav on POST, 404 redirect
    maint = client.get("/admin/maintenance")
    assert "Back to Overview" in maint.text
    assert 'data-confirm-title="Prune Old Host Snapshots"' in maint.text
    assert 'data-confirm-title="Archive Completed To-Dos"' in maint.text
    assert "Rows: {" not in maint.text
    assert 'aria-label="Database row counts"' in maint.text
    assert "style=" not in maint.text

    r_enroll = client.post(
        "/admin/hosts",
        data={"csrf_token": csrf, "host_id": "test-box", "display_name": "Test Box", "host_class": "intermittent"},
    )
    assert r_enroll.status_code == 200
    assert 'class="nav-menu is-active"' in r_enroll.text
    assert 'name="return_to" value="/admin"' in r_enroll.text
    assert 'data-copy-target="issued-key-val"' in r_enroll.text
    assert "Clear your clipboard history" in r_enroll.text
    assert 'data-confirm-title="Rotate Host API Key"' in r_enroll.text
    assert 'data-confirm-title="Revoke Host"' in r_enroll.text
    assert 'data-confirm-title="Reset Authenticator &amp; Recovery Codes"' in r_enroll.text

    r_rot = client.post("/admin/hosts/test-box/rotate", data={"csrf_token": csrf})
    assert r_rot.status_code == 200
    assert 'class="nav-menu is-active"' in r_rot.text
    assert 'name="return_to" value="/admin"' in r_rot.text

    r_miss_rot = client.post("/admin/hosts/no-such-host/rotate", data={"csrf_token": csrf})
    assert r_miss_rot.status_code == 303
    assert r_miss_rot.headers["location"] == "/admin?error=host_not_found"
    r_miss_rev = client.post("/admin/hosts/no-such-host/revoke", data={"csrf_token": csrf})
    assert r_miss_rev.status_code == 303
    assert r_miss_rev.headers["location"] == "/admin?error=host_not_found"

    # 8. Login echoes sanitized username on failure; setup hides bootstrap token when unconfigured
    r_bad_login = client.post("/login", data={"username": "admin", "password": "wrong-password", "mfa_code": "000000"})
    assert r_bad_login.status_code == 401
    assert 'value="admin"' in r_bad_login.text
    assert "wrong-password" not in r_bad_login.text
    assert 'role="alert"' in r_bad_login.text

    fresh_dir = tmp_path / "fresh"
    fresh_w1 = fresh_dir / "content-demo"
    fresh_w1.mkdir(parents=True)
    cfg_fresh = Settings(
        db_path=fresh_dir / "cc.db",
        backup_dir=fresh_dir / "backups",
        content_dir=fresh_w1,
        cookie_secure=False,
        session_secret="test-session-secret-0123456789abcdef",
        totp_enc_key="test-totp-key-0123456789abcdef",
    )
    fresh_client = TestClient(hub_app.create_app(cfg_fresh), follow_redirects=False)
    sp = fresh_client.get("/setup")
    assert sp.status_code == 200
    assert 'name="bootstrap_token"' not in sp.text
    sp_bad = fresh_client.post("/setup", data={"username": "myadmin", "password": "short"})
    assert sp_bad.status_code == 400
    assert 'value="myadmin"' in sp_bad.text
    sp_ok = fresh_client.post("/setup", data={"username": "myadmin", "password": "Sup3rStrongPass!"})
    assert sp_ok.status_code == 200
    assert 'data-copy-target="setup-totp-secret"' in sp_ok.text
    assert 'data-copy-join="setup-recovery-grid"' in sp_ok.text
    assert "clear your clipboard history" in sp_ok.text
    assert 'viewport-fit=cover' in dash.text

    # Configured setup_bootstrap_token: shown on GET /setup, non-ASCII token fails closed with 403 (not 500)
    boot_dir = tmp_path / "boot"
    boot_w1 = boot_dir / "content-demo"
    boot_w1.mkdir(parents=True)
    cfg_boot = Settings(
        db_path=boot_dir / "cc.db",
        backup_dir=boot_dir / "backups",
        content_dir=boot_w1,
        cookie_secure=False,
        setup_bootstrap_token="ascii-boot-token-1234",
        session_secret="test-session-secret-0123456789abcdef",
        totp_enc_key="test-totp-key-0123456789abcdef",
    )
    boot_client = TestClient(hub_app.create_app(cfg_boot), follow_redirects=False)
    assert 'name="bootstrap_token"' in boot_client.get("/setup").text
    r_nonascii = boot_client.post(
        "/setup",
        data={"username": "admin", "password": "Sup3rStrongPass!", "bootstrap_token": "é-non-ascii-token"},
    )
    assert r_nonascii.status_code == 403

    # Non-ASCII Telegram webhook secret token header fails closed with HTTP 403 (not TypeError/500)
    tg_dir = tmp_path / "tg"
    tg_w1 = tg_dir / "content-demo"
    tg_w1.mkdir(parents=True)
    cfg_tg = Settings(
        db_path=tg_dir / "cc.db",
        backup_dir=tg_dir / "backups",
        content_dir=tg_w1,
        cookie_secure=False,
        telegram_webhook_secret="ascii-tg-secret",
        session_secret="test-session-secret-0123456789abcdef",
        totp_enc_key="test-totp-key-0123456789abcdef",
    )
    tg_client = TestClient(hub_app.create_app(cfg_tg), follow_redirects=False)
    r_tg_nonascii = tg_client.post(
        "/webhooks/telegram",
        headers={"X-Telegram-Bot-Api-Secret-Token": b"\xe9"},
        json={},
    )
    assert r_tg_nonascii.status_code == 403

    # 9. Pending Snooze 1d present on Overview Pending card
    conn = connect_db(cfg.db_path)
    try:
        now_ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        enroll_host(conn, HostEnrollIn(host_id="mini2", display_name="Mini 2", host_class="intermittent"))
        conn.execute(
            "INSERT INTO pending_items (canonical_key, category, source_type, source_host, title, detail, resume_cmd, conflict_flag, status, collected_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("cp:mini2:1", "Projects", "session_checkpoint", "mini2", "OvPend", "Detail", "echo hi", 0, "open", now_ts, now_ts),
        )
        conn.commit()
    finally:
        conn.close()
    dash_p = client.get("/")
    pend_sec = dash_p.text.split('<section data-section="pending">', 1)[1].split("</section>", 1)[0]
    assert 'value="snoozed"' in pend_sec and "Snooze 1d" in pend_sec
    assert dash_p.text.count('<dialog id="reader-dialog"') == 1
    assert "style=" not in dash_p.text


def test_recurring_reminders_and_docker_service_fallback(tmp_path: Path, monkeypatch) -> None:
    import sqlite3
    from hub import app as hub_app
    from hub import maintenance as hub_maint
    from hub.db import init_db
    from hub.models import compute_next_due_date, format_recurrence_label

    # 1. Idempotent SQLite migration on a legacy pre-recurrence todos table
    legacy_db = tmp_path / "legacy.db"
    lconn = sqlite3.connect(str(legacy_db))
    lconn.execute(
        """
        CREATE TABLE todos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            notes TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'open',
            priority TEXT NOT NULL DEFAULT 'normal',
            due_at TEXT,
            snoozed_until TEXT,
            world TEXT,
            source_host TEXT,
            source_session TEXT,
            version INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            completed_at TEXT
        )
        """
    )
    lconn.commit()
    lconn.close()
    init_db(legacy_db)
    init_db(legacy_db)  # second run must stay idempotent
    lconn = connect_db(legacy_db)
    try:
        cols = {str(r["name"]) for r in lconn.execute("PRAGMA table_info(todos)").fetchall()}
        assert "recurrence_rule" in cols and "recurrence_interval" in cols
    finally:
        lconn.close()

    # 2. compute_next_due_date rules, edge cases & overdue catch-up
    today = dt.date(2026, 12, 26)  # Saturday
    assert compute_next_due_date("2026-12-26", "daily", today=today) == "2026-12-27"
    assert compute_next_due_date("2026-12-25", "weekdays", today=dt.date(2026, 12, 25)) == "2026-12-28"  # Fri -> Mon
    assert compute_next_due_date("2026-12-26", "weekdays", today=today) == "2026-12-28"  # Sat -> Mon
    assert compute_next_due_date("2026-12-27", "weekdays", today=today) == "2026-12-28"  # Sun -> Mon
    assert compute_next_due_date("2026-12-26", "weekly", today=today) == "2027-01-02"
    assert compute_next_due_date("2026-01-31", "monthly", today=dt.date(2026, 1, 31)) == "2026-02-28"
    assert compute_next_due_date("2026-12-15", "monthly", today=today) == "2027-01-15"
    assert compute_next_due_date("2024-02-29", "yearly", today=dt.date(2024, 2, 29)) == "2025-02-28"
    assert compute_next_due_date("2026-12-26", "custom_days", 14, today=today) == "2027-01-09"
    # Overdue catch-up anchored at today (including >120 step cap)
    assert compute_next_due_date("2026-12-20", "daily", today=today) == "2026-12-26"
    assert compute_next_due_date("2020-01-01", "daily", today=today) == "2026-12-27"
    # Empty due date defaults to today anchor; dt.date.max clamps cleanly instead of raising OverflowError
    assert compute_next_due_date("", "weekly", today=today) == "2027-01-02"
    assert compute_next_due_date("9999-12-31", "daily", today=today) == "9999-12-31"
    assert compute_next_due_date("9999-12-31", "yearly", today=today) == "9999-12-31"

    # 3. format_recurrence_label
    assert format_recurrence_label("") == ""
    assert format_recurrence_label("daily") == "Daily"
    assert format_recurrence_label("weekdays") == "Weekdays"
    assert format_recurrence_label("weekly") == "Weekly"
    assert format_recurrence_label("monthly") == "Monthly"
    assert format_recurrence_label("yearly") == "Yearly"
    assert format_recurrence_label("custom_days", 1) == "Every 1 day"
    assert format_recurrence_label("custom_days", 10) == "Every 10 days"

    # 4. End-to-end Web flow: create, invalid reject, filter, done respawn, no double-spawn, stop-repeat
    cfg, client, csrf = _setup_client(tmp_path)
    r_bad_rule = client.post(
        "/todos",
        data={"csrf_token": csrf, "title": "Bad rule", "recurrence_rule": "hourly", "return_to": "/todos"},
    )
    assert r_bad_rule.status_code == 303 and "error=invalid_todo" in r_bad_rule.headers["location"]
    for bad_int in ("0", "366", "abc", "9" * 5000):
        r_bad_int = client.post(
            "/todos",
            data={
                "csrf_token": csrf,
                "title": "Bad int",
                "recurrence_rule": "custom_days",
                "recurrence_interval": bad_int,
                "return_to": "/todos",
            },
        )
        assert r_bad_int.status_code == 303 and "error=invalid_todo" in r_bad_int.headers["location"]

    # Create one-time + recurring reminder
    r_one = client.post("/todos", data={"csrf_token": csrf, "title": "One-time Task", "return_to": "/todos"})
    assert r_one.status_code == 303 and "notice=todo_added" in r_one.headers["location"]
    r_rec = client.post(
        "/todos",
        data={
            "csrf_token": csrf,
            "title": "Rotate Keys",
            "due_at": "26-12-2026",
            "priority": "high",
            "recurrence_rule": "custom_days",
            "recurrence_interval": "10",
            "return_to": "/todos",
        },
    )
    assert r_rec.status_code == 303 and "notice=todo_added" in r_rec.headers["location"]

    dash = client.get("/")
    assert dash.status_code == 200
    assert "↻ Every 10 days" in dash.text
    assert "data-recurrence-select" in dash.text
    assert "data-recurrence-interval-wrap" in dash.text
    assert "style=" not in dash.text

    t_all = client.get("/todos")
    assert "One-time Task" in t_all.text and "Rotate Keys" in t_all.text
    assert "Stop repeat" in t_all.text
    assert "style=" not in t_all.text

    t_rec = client.get("/todos?recurrence=recurring")
    assert "Rotate Keys" in t_rec.text and "One-time Task" not in t_rec.text
    assert 'href="/todos">Clear</a>' in t_rec.text

    t_one = client.get("/todos?recurrence=one_time")
    assert "One-time Task" in t_one.text and "Rotate Keys" not in t_one.text

    # Mark recurring reminder done -> spawns next occurrence and audits todo.recurrence_spawned
    conn = connect_db(cfg.db_path)
    try:
        rec_row = conn.execute("SELECT id, version FROM todos WHERE title = 'Rotate Keys'").fetchone()
        rec_id, rec_ver = int(rec_row["id"]), int(rec_row["version"])
    finally:
        conn.close()

    r_done = client.post(
        f"/todos/{rec_id}/done",
        data={"csrf_token": csrf, "version": rec_ver, "return_to": "/todos"},
    )
    assert r_done.status_code == 303 and "notice=todo_done_recurred" in r_done.headers["location"]
    assert "next recurring reminder created" in client.get("/todos?notice=todo_done_recurred").text

    # Duplicate HTTP POST /todos/{id}/done (stale version) AND direct backend call on already-done row must NOT double-spawn
    r_dup_http = client.post(
        f"/todos/{rec_id}/done",
        data={"csrf_token": csrf, "version": rec_ver, "return_to": "/todos"},
    )
    assert r_dup_http.status_code == 303 and "error=todo_conflict" in r_dup_http.headers["location"]
    r_dup_curr = client.post(
        f"/todos/{rec_id}/done",
        data={"csrf_token": csrf, "version": rec_ver + 1, "return_to": "/todos"},
    )
    assert r_dup_curr.status_code == 303 and "notice=todo_done" in r_dup_curr.headers["location"]
    conn = connect_db(cfg.db_path)
    try:
        assert hub_app._mutate_todo_status(conn, rec_id, "done", expected_version=None, actor="slack-u", channel="slack") is True
        rows = conn.execute("SELECT * FROM todos WHERE title = 'Rotate Keys' ORDER BY id ASC").fetchall()
        assert len(rows) == 2
        assert rows[0]["status"] == "done"
        assert rows[1]["status"] == "open"
        assert rows[1]["recurrence_rule"] == "custom_days"
        assert int(rows[1]["recurrence_interval"]) == 10
        assert rows[1]["due_at"] == compute_next_due_date("2026-12-26", "custom_days", 10)
        spawn_id, spawn_ver = int(rows[1]["id"]), int(rows[1]["version"])
        audits = [
            str(r["action"])
            for r in conn.execute("SELECT action FROM audit_log WHERE action = 'todo.recurrence_spawned'").fetchall()
        ]
        assert len(audits) == 1
    finally:
        conn.close()

    # Stop repeat optimistic lock conflict + success + audit
    r_stop_bad = client.post(
        f"/todos/{spawn_id}/stop-repeat",
        data={"csrf_token": csrf, "version": 99, "return_to": "/todos"},
    )
    assert r_stop_bad.status_code == 303 and "error=todo_conflict" in r_stop_bad.headers["location"]

    r_stop_ok = client.post(
        f"/todos/{spawn_id}/stop-repeat",
        data={"csrf_token": csrf, "version": spawn_ver, "return_to": "/todos"},
    )
    assert r_stop_ok.status_code == 303 and "notice=recurrence_stopped" in r_stop_ok.headers["location"]
    conn = connect_db(cfg.db_path)
    try:
        stopped = conn.execute("SELECT recurrence_rule, recurrence_interval FROM todos WHERE id = ?", (spawn_id,)).fetchone()
        assert stopped["recurrence_rule"] == "" and int(stopped["recurrence_interval"]) == 1
        assert conn.execute("SELECT COUNT(*) AS c FROM audit_log WHERE action = 'todo.stop_repeat'").fetchone()["c"] == 1
    finally:
        conn.close()

    # 5. Docker container fallback in get_managed_services_status() when systemctl is absent
    svcs = {s["key"]: s for s in hub_maint.get_managed_services_status()}
    assert svcs["hub"]["state"] == "active"
    assert svcs["hub"]["is_active"] is True
    assert svcs["hub"]["self_restart"] is True
    for sibling in ("keyproxy", "scheduler"):
        assert svcs[sibling]["state"] == "compose-managed"
        assert svcs[sibling]["status_only"] is True
    maint_docker = client.get("/admin/maintenance")
    assert maint_docker.status_code == 200
    assert "compose-managed" in maint_docker.text


def test_automated_housekeeping_retention_and_web_trigger(tmp_path: Path, monkeypatch) -> None:
    import pytest
    from hub import housekeeping_runner as hk_runner

    w1 = tmp_path / "content-demo"
    w1.mkdir()
    spool_dir = tmp_path / "spool"
    spool_dir.mkdir()
    cfg = Settings(
        db_path=tmp_path / "cc.db",
        backup_dir=tmp_path / "backups",
        content_dir=w1,
        cookie_secure=False,
        session_secret="test-session-secret-0123456789abcdef",
        totp_enc_key="test-totp-key-0123456789abcdef",
        snapshot_retain_days=30,
        todo_archive_days=30,
        archived_todo_retain_days=90,
        closed_pending_retain_days=60,
        backup_keep_count=2,
    )
    from hub.app import create_app as _create_app
    app = _create_app(cfg)
    client = TestClient(app, follow_redirects=False)
    res_setup = client.post("/setup", data={"username": "admin", "password": "Sup3rStrongPass!"})
    secret = re.search(r'class="code-pill mono">([A-Z2-7]+)</div>', res_setup.text).group(1)
    client.post("/login", data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": compute_totp(secret)})
    dash = client.get("/")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', dash.text).group(1)

    now = dt.datetime.now(dt.timezone.utc)
    ts_old_100 = (now - dt.timedelta(days=100)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_old_70 = (now - dt.timedelta(days=70)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_old_45 = (now - dt.timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_fresh_10 = (now - dt.timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

    conn = connect_db(cfg.db_path)
    try:
        enroll_host(conn, HostEnrollIn(host_id="mini", display_name="Mini", host_class="intermittent"))
        # Expired session + old login attempt
        conn.execute(
            "INSERT INTO sessions (user_id, token_hash, csrf_token, expires_at, created_at, last_seen_at, ip_addr) VALUES (1,'exphash','c',?,?,?,'127.0.0.1')",
            (ts_old_45, ts_old_45, ts_old_45),
        )
        conn.execute(
            "INSERT INTO login_attempts (ip_addr, username, attempted_at, success) VALUES ('127.0.0.1','admin',?,0)",
            (ts_old_45,),
        )
        # Two old snapshots: seq 1 deleted, seq 2 (latest) kept
        conn.execute(
            "INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json) VALUES (?,?,?,?,?,?)",
            ("mini", 1, ts_old_45, ts_old_45, "a" * 64, "{}"),
        )
        conn.execute(
            "INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json) VALUES (?,?,?,?,?,?)",
            ("mini", 2, ts_old_45, ts_old_45, "b" * 64, "{}"),
        )
        # Todos: old done (-> archived), old archived (-> deleted), fresh archived (kept)
        conn.execute(
            "INSERT INTO todos (title, status, version, created_at, updated_at, completed_at) VALUES ('OldDone','done',1,?,?,?)",
            (ts_old_45, ts_old_45, ts_old_45),
        )
        conn.execute(
            "INSERT INTO todos (title, status, version, created_at, updated_at, completed_at) VALUES ('OldArch','archived',1,?,?,?)",
            (ts_old_100, ts_old_100, ts_old_100),
        )
        conn.execute(
            "INSERT INTO todos (title, status, version, created_at, updated_at, completed_at) VALUES ('FreshArch','archived',1,?,?,?)",
            (ts_fresh_10, ts_fresh_10, ts_fresh_10),
        )
        # Pending items: old done/dismissed (-> deleted), fresh done & open (kept)
        for key, status, upd in (
            ("k:old-done", "done", ts_old_70),
            ("k:old-dismiss", "dismissed", ts_old_70),
            ("k:fresh-done", "done", ts_fresh_10),
            ("k:open-old", "open", ts_old_100),
        ):
            conn.execute(
                "INSERT INTO pending_items (canonical_key, category, source_host, source_type, title, status, collected_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
                (key, "Projects", "mini", "checkpoint", key, status, upd, upd),
            )
        conn.commit()

        # 1. Maintenance mode skips scheduled run cleanly
        toggle_maintenance_mode(conn, True)
        skipped = hk_runner.run_scheduled_housekeeping(cfg)
        assert skipped["status"] == "succeeded"
        assert skipped["skipped"] is True
        assert skipped["summary"] == "skipped: maintenance_mode"

        # 2. Seed 2 pre-existing older backups so backup_keep_count=2 actually exercises rotation
        (cfg.backup_dir).mkdir(parents=True, exist_ok=True)
        (cfg.backup_dir / "ops_command_center-20250101T000000Z.db").write_bytes(b"old1")
        (cfg.backup_dir / "ops_command_center-20250102T000000Z.db").write_bytes(b"old2")
        audit_before = int(conn.execute("SELECT COUNT(*) AS c FROM audit_log").fetchone()["c"])

        # Scheduled run when maintenance mode is off prunes accurately, rotates backups & keeps audit chain valid
        toggle_maintenance_mode(conn, False)
        out = hk_runner.run_scheduled_housekeeping(cfg)
        assert out["status"] == "succeeded"
        assert out["skipped"] is False
        hk = out["housekeeping"]
        assert hk["precheck_ok"] is True
        assert hk["sessions_deleted"] == 1
        assert hk["snapshots_deleted"] == 1
        assert hk["todos_archived"] == 1
        assert hk["archived_todos_deleted"] == 1
        assert hk["closed_pending_deleted"] == 2
        assert len(hk["backup"]["rotated_removed"]) == 1
        assert hk["backup"]["rotated_removed"] == ["ops_command_center-20250101T000000Z.db"]
        assert hk["integrity"]["integrity_ok"] is True
        assert hk["audit_chain"]["valid"] is True
        assert int(conn.execute("SELECT COUNT(*) AS c FROM login_attempts WHERE attempted_at = ?", (ts_old_45,)).fetchone()["c"]) == 0
        assert int(conn.execute("SELECT COUNT(*) AS c FROM login_attempts WHERE success = 1").fetchone()["c"]) == 1
        assert int(conn.execute("SELECT COUNT(*) AS c FROM audit_log").fetchone()["c"]) > audit_before

        # Remaining rows match retention policy
        assert [int(r["sequence_no"]) for r in conn.execute("SELECT sequence_no FROM host_snapshots").fetchall()] == [2]
        todo_map = {r["title"]: r["status"] for r in conn.execute("SELECT title, status FROM todos").fetchall()}
        assert todo_map == {"OldDone": "archived", "FreshArch": "archived"}
        pend_keys = {str(r["canonical_key"]) for r in conn.execute("SELECT canonical_key FROM pending_items").fetchall()}
        assert pend_keys == {"k:fresh-done", "k:open-old"}

        # scheduler_runs recorded in SQLite
        sr = conn.execute("SELECT last_status FROM scheduler_runs WHERE job_key = 'housekeeping'").fetchone()
        assert sr is not None and sr["last_status"] == "succeeded"
    finally:
        conn.close()

    # 3. Web trigger ignores maintenance mode and updates /admin/maintenance UI cleanly (zero style=)
    conn = connect_db(cfg.db_path)
    try:
        toggle_maintenance_mode(conn, True)
    finally:
        conn.close()
    r_web = client.post("/admin/maintenance/run-housekeeping", data={"csrf_token": csrf})
    assert r_web.status_code == 303
    assert r_web.headers["location"] == "/admin/maintenance?notice=housekeeping_ran"
    page = client.get("/admin/maintenance?notice=housekeeping_ran")
    assert page.status_code == 200
    assert "Run All Housekeeping Now" in page.text
    assert "Last Housekeeping" in page.text
    assert "Full housekeeping completed" in page.text
    assert "style=" not in page.text

    # 4. Real run_full_housekeeping skips destructive prunes AND backup rotation when integrity check fails
    from hub import maintenance as hub_maint
    conn = connect_db(cfg.db_path)
    try:
        conn.execute(
            "INSERT INTO todos (title, status, version, created_at, updated_at, completed_at) VALUES ('KeepOnCorrupt','archived',1,?,?,?)",
            (ts_old_100, ts_old_100, ts_old_100),
        )
        conn.commit()
        bak_before = sorted(p.name for p in cfg.backup_dir.glob("ops_command_center-*.db"))
        monkeypatch.setattr(
            hub_maint,
            "run_integrity_and_checkpoint",
            lambda *_a, **_kw: {"integrity_ok": False, "integrity_detail": "corrupt page", "wal_checkpoint": []},
        )
        alerts_seen: list[str] = []
        monkeypatch.setattr(
            hk_runner,
            "dispatch_alert_if_needed",
            lambda _c, _s, key, _d: alerts_seen.append(key) or {"sent": True},
        )
        failed_out = hk_runner.run_scheduled_housekeeping(cfg, ignore_maintenance_mode=True)
        assert failed_out["status"] == "failed"
        assert failed_out["housekeeping"]["precheck_ok"] is False
        assert failed_out["housekeeping"]["archived_todos_deleted"] == 0
        assert failed_out["housekeeping"]["backup"]["backup_file"] == ""
        assert sorted(p.name for p in cfg.backup_dir.glob("ops_command_center-*.db")) == bak_before
        assert conn.execute("SELECT COUNT(*) AS c FROM todos WHERE title = 'KeepOnCorrupt'").fetchone()["c"] == 1
        assert "integrity" in failed_out["alerts"]
        assert "housekeeping:integrity" in alerts_seen
    finally:
        conn.close()


def test_configurable_housekeeping_policy_ui_validation_and_runner(tmp_path: Path):
    """UI policy overrides persist in SQLite, reject bad input, audit changes, and govern runner + UI actions."""
    import pytest
    from hub import housekeeping_runner as hk_runner
    from hub.db import connect_db, get_setting
    from hub.maintenance import get_effective_housekeeping_policy

    w1 = tmp_path / "content-demo"
    w1.mkdir()
    spool_dir = tmp_path / "events_spool"
    spool_dir.mkdir(mode=0o770)
    cfg = Settings(
        db_path=tmp_path / "cc.db",
        backup_dir=tmp_path / "backups",
        content_dir=w1,
        cookie_secure=False,
        session_secret="test-session-secret-0123456789abcdef",
        totp_enc_key="test-totp-key-0123456789abcdef",
    )
    from hub.app import create_app as _create_app
    app = _create_app(cfg)
    client = TestClient(app, follow_redirects=False)
    res_setup = client.post("/setup", data={"username": "admin", "password": "Sup3rStrongPass!"})
    secret = re.search(r'class="code-pill mono">([A-Z2-7]+)</div>', res_setup.text).group(1)
    client.post("/login", data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": compute_totp(secret)})
    dash = client.get("/")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', dash.text).group(1)

    # 1. GET renders all 10 policy rows and defaults with zero inline styles/scripts
    page = client.get("/admin/maintenance")
    assert page.status_code == 200
    for label in (
        "Retention &amp; Housekeeping Policy",
        "Expired sessions",
        "Login attempts",
        "Host snapshots",
        "Completed to-dos (done)",
        "Archived to-dos (archived)",
        "Closed pending items (done / dismissed)",
        "Online SQLite backups",
        "SQLite WAL &amp; Audit Chain",
        "audit_log",
        "Docker container logs",
        "10 MB × 3 files",
    ):
        assert label in page.text
    assert 'style="' not in page.text
    assert re.findall(r"<script(?![^>]*\bsrc=)[^>]*>", page.text, re.I) == []

    # 2. Invalid submissions redirect cleanly to ?error=policy_invalid without altering DB
    base_form = {
        "csrf_token": csrf,
        "login_attempt_retain_days": "14",
        "snapshot_retain_days": "15",
        "todo_archive_days": "10",
        "archived_todo_retain_days": "45",
        "closed_pending_retain_days": "20",
        "content_retain_days": "90",
        "backup_keep_count": "3",
    }
    for bad_field, bad_val in (
        ("login_attempt_retain_days", "0"),
        ("login_attempt_retain_days", "abc"),
        ("snapshot_retain_days", "99999"),
        ("todo_archive_days", "-5"),
        ("archived_todo_retain_days", "3.5"),
        ("snapshot_retain_days", "9" * 5000),
        ("backup_keep_count", "101"),
    ):
        bad_payload = dict(base_form)
        bad_payload[bad_field] = bad_val
        r_bad = client.post("/admin/maintenance/policy", data=bad_payload)
        assert r_bad.status_code == 303, f"expected 303 for {bad_field}={bad_val}"
        assert r_bad.headers["location"] == "/admin/maintenance?error=policy_invalid"

    # Bad CSRF rejected with 403; unauthenticated client redirected to /login
    bad_csrf = dict(base_form, csrf_token="invalid-csrf-token")
    assert client.post("/admin/maintenance/policy", data=bad_csrf).status_code == 403
    assert client.post("/admin/maintenance/policy/reset", data={"csrf_token": "invalid-csrf-token"}).status_code == 403
    anon = TestClient(app, follow_redirects=False)
    r_anon = anon.post("/admin/maintenance/policy", data=base_form)
    assert r_anon.status_code == 303 and r_anon.headers["location"] == "/login"
    r_anon_rst = anon.post("/admin/maintenance/policy/reset", data={"csrf_token": csrf})
    assert r_anon_rst.status_code == 303 and r_anon_rst.headers["location"] == "/login"

    conn = connect_db(cfg.db_path)
    try:
        assert get_setting(conn, "hk.snapshot_retain_days", "") == ""
    finally:
        conn.close()

    # 3. Floor check: login_attempt_retain_days cannot be smaller than ceil(login_window_minutes/1440)
    from hub.maintenance import save_housekeeping_policy
    conn = connect_db(cfg.db_path)
    try:
        orig_win = cfg.login_window_minutes
        cfg.login_window_minutes = 2880  # 2 days
        try:
            with pytest.raises(ValueError):
                save_housekeeping_policy(
                    conn,
                    {
                        "login_attempt_retain_days": 1,
                        "snapshot_retain_days": 15,
                        "todo_archive_days": 10,
                        "archived_todo_retain_days": 45,
                        "closed_pending_retain_days": 20,
                        "backup_keep_count": 3,
                    },
                    cfg,
                )
        finally:
            cfg.login_window_minutes = orig_win
    finally:
        conn.close()

    # 4. Valid save persists overrides, logs audit entry, and updates page rendering
    r_save = client.post("/admin/maintenance/policy", data=base_form)
    assert r_save.status_code == 303
    assert r_save.headers["location"] == "/admin/maintenance?notice=policy_saved"

    page_saved = client.get("/admin/maintenance?notice=policy_saved")
    assert page_saved.status_code == 200
    assert "Custom overrides active" in page_saved.text
    assert "Reset to Defaults" in page_saved.text
    assert 'name="login_attempt_retain_days" value="14"' in page_saved.text
    assert 'name="snapshot_retain_days" value="15"' in page_saved.text
    assert 'name="backup_keep_count" value="3"' in page_saved.text
    assert "keep last 0/3" in page_saved.text

    # 5. Seed age-bracketed rows and confirm scheduled runner honors saved custom policy (not cfg defaults)
    now = dt.datetime.now(dt.timezone.utc)
    ts_16d = (now - dt.timedelta(days=16)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_10d = (now - dt.timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_12d = (now - dt.timedelta(days=12)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_50d = (now - dt.timedelta(days=50)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_25d = (now - dt.timedelta(days=25)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_now = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    conn = connect_db(cfg.db_path)
    try:
        # Host snapshot: seq 1 at 16d (>15d custom, <30d default) deleted; seq 2 (latest) kept
        enroll_host(conn, HostEnrollIn(host_id="mini", display_name="Mini", host_class="intermittent"))
        conn.execute(
            "INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json) "
            "VALUES ('mini', 1, ?, ?, 'sha1', '{}')",
            (ts_16d, ts_16d),
        )
        conn.execute(
            "INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json) "
            "VALUES ('mini', 2, ?, ?, 'sha2', '{}')",
            (ts_now, ts_now),
        )
        # login_attempts: 16d deleted (>14d), 10d kept (<=14d)
        conn.execute(
            "INSERT INTO login_attempts (ip_addr, username, attempted_at, success) VALUES ('127.0.0.1','a',?,0)",
            (ts_16d,),
        )
        conn.execute(
            "INSERT INTO login_attempts (ip_addr, username, attempted_at, success) VALUES ('127.0.0.1','b',?,0)",
            (ts_10d,),
        )
        # done todo 12d old (>10d custom, <30d default) -> archived
        conn.execute(
            "INSERT INTO todos (title, status, version, created_at, updated_at, completed_at) VALUES ('Done12d','done',1,?,?,?)",
            (ts_12d, ts_12d, ts_12d),
        )
        # archived todo 50d old (>45d custom, <90d default) -> deleted
        conn.execute(
            "INSERT INTO todos (title, status, version, created_at, updated_at, completed_at) VALUES ('Arch50d','archived',1,?,?,?)",
            (ts_50d, ts_50d, ts_50d),
        )
        # closed pending 25d old (>20d custom, <60d default) -> deleted
        conn.execute(
            "INSERT INTO pending_items (canonical_key, category, source_host, source_type, title, status, collected_at, updated_at) "
            "VALUES ('pk-25d','w2','mac','task','Pend25d','dismissed',?,?)",
            (ts_25d, ts_25d),
        )
        # Seed 3 existing backups so running backup rotates down to keep=3
        cfg.backup_dir.mkdir(parents=True, exist_ok=True)
        for idx in (1, 2, 3):
            p = cfg.backup_dir / f"ops_command_center-2026010{idx}T000000Z.db"
            p.write_bytes(b"old-backup")
        # Also verify audit record exists with before/after diff
        upd_row = conn.execute(
            "SELECT details_json FROM audit_log WHERE action = 'maintenance.policy_update'"
        ).fetchone()
        assert upd_row is not None
        upd_details = json.loads(upd_row["details_json"])
        assert upd_details["before"]["snapshot_retain_days"] == 30
        assert upd_details["after"]["snapshot_retain_days"] == 15
        conn.commit()
    finally:
        conn.close()

    out = hk_runner.run_scheduled_housekeeping(cfg, ignore_maintenance_mode=True)
    assert out["status"] == "succeeded"
    assert out["housekeeping"]["snapshots_deleted"] == 1
    assert out["housekeeping"]["todos_archived"] == 1
    assert out["housekeeping"]["archived_todos_deleted"] == 1
    assert out["housekeeping"]["closed_pending_deleted"] == 1
    assert len(out["housekeeping"]["backup"]["rotated_removed"]) == 1
    assert len(list(cfg.backup_dir.glob("ops_command_center-*.db"))) == 3

    conn = connect_db(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) AS c FROM login_attempts WHERE attempted_at = ?", (ts_16d,)).fetchone()["c"] == 0
        assert conn.execute("SELECT COUNT(*) AS c FROM login_attempts WHERE attempted_at = ?", (ts_10d,)).fetchone()["c"] == 1
        assert conn.execute("SELECT status FROM todos WHERE title = 'Done12d'").fetchone()["status"] == "archived"
        assert conn.execute("SELECT COUNT(*) AS c FROM todos WHERE title = 'Arch50d'").fetchone()["c"] == 0
        assert conn.execute("SELECT COUNT(*) AS c FROM pending_items WHERE canonical_key = 'pk-25d'").fetchone()["c"] == 0
    finally:
        conn.close()

    # 6. Reset restores defaults and logs maintenance.policy_reset
    r_reset = client.post("/admin/maintenance/policy/reset", data={"csrf_token": csrf})
    assert r_reset.status_code == 303
    assert r_reset.headers["location"] == "/admin/maintenance?notice=policy_reset"

    conn = connect_db(cfg.db_path)
    try:
        pol = get_effective_housekeeping_policy(conn, cfg)
        assert pol["has_overrides"] is False
        assert pol["values"]["snapshot_retain_days"] == cfg.snapshot_retain_days
        assert pol["values"]["backup_keep_count"] == cfg.backup_keep_count
        rst_row = conn.execute(
            "SELECT details_json FROM audit_log WHERE action = 'maintenance.policy_reset'"
        ).fetchone()
        assert rst_row is not None
        rst_details = json.loads(rst_row["details_json"])
        assert rst_details["before"]["snapshot_retain_days"] == 15
        assert rst_details["after"]["snapshot_retain_days"] == 30
    finally:
        conn.close()

    # 7. Individual UI prune-sessions honors custom override
    conn = connect_db(cfg.db_path)
    try:
        conn.execute(
            "INSERT INTO login_attempts (ip_addr, username, attempted_at, success) VALUES ('127.0.0.1','c',?,0)",
            (ts_12d,),
        )
        conn.execute(
            "INSERT INTO login_attempts (ip_addr, username, attempted_at, success) VALUES ('127.0.0.1','d',?,0)",
            (ts_now,),
        )
        conn.commit()
    finally:
        conn.close()
    client.post("/admin/maintenance/policy", data=base_form)
    # 12d < 14d override -> kept by UI prune-sessions
    client.post("/admin/maintenance/prune-sessions", data={"csrf_token": csrf})
    conn = connect_db(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) AS c FROM login_attempts WHERE attempted_at = ?", (ts_12d,)).fetchone()["c"] == 1
    finally:
        conn.close()





