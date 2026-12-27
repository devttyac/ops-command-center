"""Regression tests for pre-publish security and correctness hardening."""

from __future__ import annotations

import http.client
import json
import os
import stat
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

from collector.host_collector import (
    _redact_clean,
    collect_local_agents,
    collect_session_checkpoints,
)
from hub.aggregator import build_summary
from hub.channels.base import _clean_line
from hub.config import Settings, _validate_service_url
from hub.db import connect_db, init_db
from hub.entrypoint import build_uvicorn_argv
from hub.ingest import enroll_host, ingest_snapshot
from hub.models import HostEnrollIn, HostSnapshotIn
from proxy import occ_host_keygate, occ_keyproxy


def test_entrypoint_validates_host_port_and_forwarded_ips() -> None:
    argv = build_uvicorn_argv(
        {
            "OCC_LISTEN_HOST": "127.0.0.1",
            "OCC_LISTEN_PORT": "8440",
            "OCC_FORWARDED_ALLOW_IPS": "127.0.0.1,10.0.0.0/8",
        }
    )
    assert "--host" in argv and "127.0.0.1" in argv
    assert "--forwarded-allow-ips=127.0.0.1,10.0.0.0/8" in argv

    for bad_env in (
        {"OCC_LISTEN_HOST": "--reload"},
        {"OCC_LISTEN_HOST": "0.0.0.0 evil"},
        {"OCC_LISTEN_PORT": "0"},
        {"OCC_LISTEN_PORT": "70000"},
        {"OCC_LISTEN_PORT": "+8440"},
        {"OCC_FORWARDED_ALLOW_IPS": "*"},
        {"OCC_FORWARDED_ALLOW_IPS": "127.0.0.1,*"},
        {"OCC_FORWARDED_ALLOW_IPS": "0.0.0.0/0"},
        {"OCC_FORWARDED_ALLOW_IPS": "::/0"},
        {"OCC_FORWARDED_ALLOW_IPS": "--help"},
        {"OCC_FORWARDED_ALLOW_IPS": "127.0.0.1, "},
    ):
        with pytest.raises(SystemExit):
            build_uvicorn_argv(bad_env)


def test_checkpoint_dir_rejects_traversal_and_symlinks(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "sess").mkdir()
    (outside / "sess" / "manifest.json").write_text(json.dumps({"session_state": "paused", "handle": "leak"}))
    link_dir = tmp_path / "linked_sessions"
    link_dir.symlink_to(outside)
    assert collect_session_checkpoints(link_dir) == []
    assert collect_session_checkpoints(tmp_path / "missing") == []


def test_checkpoint_and_local_agents_redact_secrets_and_enforce_abs_cmd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_tok = "sk-" + "A" * 24
    vault = tmp_path / "vault"
    sess = vault / "outputs" / "session-checkpoints" / "sessions" / "s1"
    sess.mkdir(parents=True)
    (sess / "manifest.json").write_text(
        json.dumps(
            {
                "session_state": "paused",
                "handle": "safe-handle",
                "project": f"proj {fake_tok}",
                "first_step": f"run with {fake_tok}",
                "snapshot": {"git": {"branch": f"feat-{fake_tok}"}},
            }
        )
    )
    cps = collect_session_checkpoints(vault / "outputs" / "session-checkpoints" / "sessions")
    assert len(cps) == 1
    assert fake_tok not in json.dumps(cps)
    assert "[REDACTED]" in cps[0]["first_step"]

    snap = HostSnapshotIn(
        host_id="mac-test",
        sequence_no=1,
        collected_at="2026-12-27T04:00:00Z",
        checkpoints=cps,
    )
    assert snap.checkpoints[0].handle == "safe-handle"

    # Relative OCC_AGENT_LIST_CMD must be refused
    monkeypatch.setenv("OCC_AGENT_LIST_CMD", "python3 -c 'print(1)'")
    assert collect_local_agents() == []

    # Absolute helper script emitting secret-like fields gets scrubbed and defaults empty kind
    helper = tmp_path / "emit_agents.py"
    helper.write_text(
        f"#!{sys.executable}\n"
        "import json\n"
        "print(json.dumps({'result': {'agents': ["
        f"{{'name': 'ag1', 'kind': '', 'state': 'idle', 'workspace': 'ws-{fake_tok}', 'pane_id': 'p-{fake_tok}'}}"
        "]}}))\n"
    )
    helper.chmod(0o700)
    monkeypatch.setenv("OCC_AGENT_LIST_CMD", str(helper))
    agents = collect_local_agents()
    assert len(agents) == 1
    assert agents[0]["kind"] == "agent"
    assert fake_tok not in json.dumps(agents)


def test_ingest_gate_stage_scoping_and_auto_resolve(tmp_path: Path) -> None:
    db_path = tmp_path / "cc.db"
    init_db(db_path)
    conn = connect_db(db_path)
    enroll_host(
        conn,
        HostEnrollIn(
            host_id="mac-w2",
            display_name="Mac W2",
            capabilities=["projects", "checkpoints", "git"],
        ),
    )

    s1 = HostSnapshotIn(
        host_id="mac-w2",
        sequence_no=1,
        collected_at="2026-12-27T04:00:00Z",
        projects=[
            {
                "id": "plan-a",
                "title": "Plan A",
                "stage": "requirements",
                "approval_status": "pending",
                "updated": "2026-12-27",
            }
        ],
        checkpoints=[{"handle": "cp-1", "project": "p1", "branch": "main", "age_days": 0, "first_step": "go"}],
    )
    ingest_snapshot(conn, "mac-w2", s1)
    conn.execute("UPDATE pending_items SET status = 'done' WHERE canonical_key = 'project:attention:mac-w2:plan-a:requirements'")
    conn.commit()

    # Advancing to design stage opens a fresh gate item even though requirements was marked done
    s2 = HostSnapshotIn(
        host_id="mac-w2",
        sequence_no=2,
        collected_at="2026-12-27T04:05:00Z",
        projects=[
            {
                "id": "plan-a",
                "title": "Plan A",
                "stage": "design",
                "approval_status": "pending",
                "updated": "2026-12-27",
            }
        ],
        checkpoints=[],
    )
    ingest_snapshot(conn, "mac-w2", s2)
    rows = {r["canonical_key"]: r["status"] for r in conn.execute("SELECT canonical_key, status FROM pending_items")}
    assert rows["project:attention:mac-w2:plan-a:requirements"] == "done"
    assert rows["project:attention:mac-w2:plan-a:design"] == "open"
    assert rows["host:mac-w2:checkpoint:cp-1"] == "done"

    # CR-001: System-resolved checkpoint reopens when it recurs; operator-done gate stays done
    conn.execute(
        "UPDATE pending_items SET status = 'done', detail = 'operator closed' WHERE canonical_key = 'project:attention:mac-w2:plan-a:requirements'"
    )
    conn.execute(
        "UPDATE pending_items SET status = 'snoozed', snoozed_until = '2020-01-01T00:00:00Z' WHERE canonical_key = 'project:attention:mac-w2:plan-a:design'"
    )
    conn.commit()
    s3 = HostSnapshotIn(
        host_id="mac-w2",
        sequence_no=3,
        collected_at="2026-12-27T04:10:00Z",
        projects=[
            {
                "id": "plan-a",
                "title": "Plan A",
                "stage": "requirements",
                "approval_status": "pending",
                "updated": "2026-12-27",
            }
        ],
        checkpoints=[{"handle": "cp-1", "project": "p1", "branch": "main", "age_days": 0, "first_step": "go again"}],
    )
    ingest_snapshot(conn, "mac-w2", s3)
    rows3 = {r["canonical_key"]: r["status"] for r in conn.execute("SELECT canonical_key, status FROM pending_items")}
    assert rows3["project:attention:mac-w2:plan-a:requirements"] == "done"
    assert rows3["project:attention:mac-w2:plan-a:design"] == "done"
    assert rows3["host:mac-w2:checkpoint:cp-1"] == "open"
    cfg = Settings(
        db_path=db_path,
        backup_dir=tmp_path / "backups",
        content_dir=tmp_path / "content",
        session_secret="a" * 32,
        totp_enc_key="b" * 32,
    )
    pending_keys = [
        p["canonical_key"] for p in build_summary(conn, cfg)["sections"]["pending_with_me"]
    ]
    assert "project:attention:mac-w2:plan-a:design" not in pending_keys
    assert "host:mac-w2:checkpoint:cp-1" in pending_keys


def test_keyproxy_perms_content_length_nosniff_and_pinned_urls(tmp_path: Path) -> None:
    key_dir = tmp_path / "keys"
    key_dir.mkdir(mode=0o700)
    key_file = key_dir / "telegram__bot.key"
    fake_tg = "12345678" + ":" + "testsecretvalue1234567890"
    key_file.write_text(fake_tg)
    os.chmod(key_file, 0o660)
    assert occ_keyproxy._read_key_file(key_dir, "telegram__bot.key", require_strict_perms=True) is None
    os.chmod(key_file, 0o640)
    assert occ_keyproxy._read_key_file(key_dir, "telegram__bot.key", require_strict_perms=True) is not None
    # PI-ADV-03: reject path delimiters and non-ASCII in telegram__bot.key
    key_file.write_text("12345678:bad/token?x=1")
    os.chmod(key_file, 0o640)
    assert occ_keyproxy._read_key_file(key_dir, "telegram__bot.key", require_strict_perms=True) is None
    key_file.write_text(fake_tg)
    os.chmod(key_file, 0o640)
    # PI-ADV-01: redact token straddling max_len before slicing
    boundary_tok = "sk-" + "Z" * 24
    assert boundary_tok[:6] not in _redact_clean(("a" * 18) + " " + boundary_tok, 24)

    srv = occ_keyproxy.make_server(
        host="127.0.0.1",
        port=0,
        key_dir=key_dir,
        forwarder=lambda url, hdrs, body: (200, b'{"ok":true}', "application/json"),
    )
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("POST", "/v1/telegram/send", body=b"{}", headers={"Content-Length": "+2"})
        resp = conn.getresponse()
        assert resp.status == 400
        assert resp.getheader("X-Content-Type-Options") == "nosniff"
        resp.read()

        conn.request("POST", "/v1/telegram/send", body=b'{"chat_id":"1","text":"hi"}')
        resp2 = conn.getresponse()
        assert resp2.status == 200
        assert resp2.getheader("X-Content-Type-Options") == "nosniff"
        resp2.read()
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()

    with pytest.raises(ValueError):
        occ_keyproxy._resolve_and_validate_https_url("https://100.64.0.1/hook")
    with pytest.raises(ValueError):
        occ_keyproxy._resolve_and_validate_https_url("https://127.0.0.1/hook")
    with pytest.raises(ValueError):
        occ_keyproxy._resolve_and_validate_https_url("https://@example.com/hook")
    with pytest.raises(ValueError):
        occ_keyproxy.make_server(host="0.0.0.0", port=0, key_dir=key_dir)
    assert occ_host_keygate.resolve_and_validate_upstream_url("https://100.64.0.10/api/v1/ingest")[1] == "100.64.0.10"


def test_keyproxy_rejects_non_object_json_and_userinfo_and_email_sanitization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hub.channels.email_channel import render_email_html
    from hub.models import validate_safe_https_url

    with pytest.raises(ValueError):
        validate_safe_https_url("https://@example.com/refresh")

    monkeypatch.setenv("OCC_DEV_EPHEMERAL_SECRETS", "true")
    monkeypatch.setenv("OCC_APP_BASE_URL", "http://remote.example.com")
    with pytest.raises(ValueError):
        Settings.from_env()

    key_dir = tmp_path / "keys2"
    key_dir.mkdir(mode=0o700)
    kf = key_dir / "telegram__bot.key"
    kf.write_text("12345678" + ":" + "testsecretvalue1234567890")
    os.chmod(kf, 0o640)
    srv = occ_keyproxy.make_server(
        host="127.0.0.1",
        port=0,
        key_dir=key_dir,
        forwarder=lambda url, hdrs, body: (200, b'{"ok":true}', "application/json"),
    )
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("POST", "/v1/telegram/send", body=b"[1, 2]")
        resp = conn.getresponse()
        assert resp.status == 400
        resp.read()
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()

    html_out = render_email_html(
        {
            "generated_at": "2026-12-27T04:00:00Z",
            "hosts": [{"display_name": "H1\u202e\nX", "badge": "ok"}],
            "conflicts": [],
            "sections": {
                "work_going_on": {"projects": []},
                "where_left_off": [],
                "pending_with_me": [],
                "todos": [],
                "news_and_highlights": {"headlines": [{"title": "News\x00\u200bTitle"}]},
            },
        },
        base_url="https://example.com bad",
    )
    assert "\u202e" not in html_out
    assert "\x00" not in html_out
    assert "\u200b" not in html_out
    assert "Open Command Center" not in html_out


def test_service_url_validation_and_slack_mrkdwn_escape() -> None:
    assert _validate_service_url("http://127.0.0.1:4197/", "OCC_KEYPROXY_URL") == "http://127.0.0.1:4197"
    assert _validate_service_url("https://mail.example.com", "OCC_MAIL_KEYGATE_URL") == "https://mail.example.com"
    assert _validate_service_url("", "OCC_MAIL_KEYGATE_URL") == ""
    with pytest.raises(ValueError):
        _validate_service_url("http://remote.example.com", "OCC_MAIL_KEYGATE_URL")
    with pytest.raises(ValueError):
        _validate_service_url("https://user:pass@remote.example.com", "OCC_MAIL_KEYGATE_URL")
    for bad_svc in (
        "https://example.com\r\n/x",
        "https://ex ample.com/x",
        "https://example.com/\u202ex",
        "https://example.com?a=1",
        "https://example.com#frag",
        "https://@example.com",
    ):
        with pytest.raises(ValueError):
            _validate_service_url(bad_svc, "OCC_APP_BASE_URL")
    assert _clean_line("<!channel> a & b <https://x|y>", True, 160) == "&lt;!channel&gt; a &amp; b &lt;https://x|y&gt;"


def test_leak_scanner_no_line_echo_and_extra_rules(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    token = "NEVER_MATCH_" + "TOKEN_XYZ"
    extra = tmp_path / "extra.json"
    extra.write_text(json.dumps([{"name": "custom_test_rule", "pattern": token, "ignorecase": False}]))
    proc = subprocess.run(
        [sys.executable, str(repo / "scripts" / "check_static_leaks.py"), "--extra-rules", str(extra)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "PASS: 0 static leak findings" in proc.stdout

    # Verify matched content is never echoed when a rule fires
    extra_hit = tmp_path / "extra_hit.json"
    extra_hit.write_text(json.dumps([{"name": "hit_rule", "pattern": "check_static_leaks", "ignorecase": False}]))
    proc_hit = subprocess.run(
        [sys.executable, str(repo / "scripts" / "check_static_leaks.py"), "--extra-rules", str(extra_hit)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_hit.returncode == 1
    assert "[hit_rule]" in proc_hit.stdout
    assert "check_static_leaks" not in proc_hit.stdout.replace("scripts/check_static_leaks.py", "").replace(
        "tests/test_release_hardening.py", ""
    )
