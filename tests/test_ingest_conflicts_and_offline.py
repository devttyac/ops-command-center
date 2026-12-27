"""Tests for NFR 2 (Conflicts/Ordering), NFR 7 (Offline Graceful), NFR 9 (Dynamic Hosts), NFR 10 (Accuracy)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from fastapi.testclient import TestClient

from hub.aggregator import build_summary
from hub.app import create_app
from hub.config import Settings
from hub.db import connect_db
from hub.ingest import enroll_host, revoke_host, rotate_host_key
from hub.models import HostEnrollIn, validate_safe_https_url
from hub.monitor import check_dependencies


def _make_settings(tmp_path: Path) -> Settings:
    w1 = tmp_path / "OpsHub-PA"
    (w1 / "news").mkdir(parents=True)
    (w1 / "news" / "2026-12-26 — AI Brief.md").write_text(
        "---\ncreated: 2026-12-26\ntags: [news]\nstatus: permanent\n---\n# Big Release\nSummary line.\n",
        encoding="utf-8",
    )
    return Settings(
        db_path=tmp_path / "cc.db",
        backup_dir=tmp_path / "backups",
        content_dir=w1,
        cookie_secure=False,
        session_secret="test-session-secret-0123456789abcdef",
        totp_enc_key="test-totp-key-0123456789abcdef",
        keyproxy_url="http://127.0.0.1:19999",
    )


def _now_iso(offset_min: int = 0) -> str:
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=offset_min)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_ssrf_refresh_url_blocks_loopback_and_metadata() -> None:
    for bad in (
        "http://127.0.0.1:4197/v1/slack/post",
        "https://127.0.0.1/refresh",
        "https://[::ffff:127.0.0.1]/refresh",
        "https://169.254.169.254/latest/meta-data/",
        "https://user:pass@example.com/refresh",
    ):
        try:
            validate_safe_https_url(bad, allow_tailscale_cgnat=True)
            raise AssertionError(f"Should have blocked SSRF URL: {bad}")
        except ValueError:
            pass
    # CGNAT 100.64.0.0/10 (and IPv4-mapped form) MUST be blocked when allow_tailscale_cgnat=False
    for cgnat in ("https://100.64.0.1/refresh", "https://[::ffff:100.64.0.1]/refresh"):
        try:
            validate_safe_https_url(cgnat, allow_tailscale_cgnat=False)
            raise AssertionError(f"Should have blocked CGNAT SSRF URL: {cgnat}")
        except ValueError:
            pass
    # Tailscale CGNAT IP allowed when explicitly opted in for refresh_url
    assert validate_safe_https_url("https://100.64.0.10/refresh", allow_tailscale_cgnat=True)


def test_ingest_ordering_authority_conflicts_secret_no_echo_and_session_pending(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app)

    conn = connect_db(cfg.db_path)
    try:
        _, ws_b_key = enroll_host(
            conn,
            HostEnrollIn(
                host_id="workstation-b",
                display_name="Workstation B",
                host_class="intermittent",
                capabilities=["projects", "agents", "git", "checkpoints", "commitments", "renewals"],
            ),
        )
        _, ws_a_key = enroll_host(
            conn,
            HostEnrollIn(
                host_id="workstation-a",
                display_name="Workstation A",
                host_class="intermittent",
                capabilities=["agents", "git", "checkpoints"],
            ),
        )
    finally:
        conn.close()

    # Valid Workstation B push with non-UTC +08:00 timestamp (normalized to UTC 'Z' on ingest)
    plus8_ts = (dt.datetime.now(dt.timezone(dt.timedelta(hours=8))) - dt.timedelta(minutes=10)).isoformat()
    r1 = client.post(
        "/api/v1/ingest",
        headers={"Authorization": f"Bearer {ws_b_key}"},
        json={
            "host_id": "workstation-b",
            "sequence_no": 1,
            "collected_at": plus8_ts,
            "projects": [
                {"id": "cr-1", "title": "CR Test", "stage": "design", "approval_status": "pending", "updated": "2026-12-26"}
            ],
            "local_agents": [
                {"name": "worker-1", "kind": "worker", "state": "blocked", "workspace": "w1", "pane_id": "w1:p2"}
            ],
            "checkpoints": [
                {"handle": "cc__init", "project": "cc", "branch": "main", "age_days": 1, "first_step": "Run pytest"}
            ],
            "git_pulse": [{"repo": "ops-demo", "branch": "master", "dirty_count": 0, "head_sha": "aaa11111"}],
            "pending_pins": [{"id": "pin-1", "title": "Check PR", "detail": "non-SDLC", "session_ref": "agy"}],
        },
    )
    assert r1.status_code == 200, r1.text
    conn_chk = connect_db(cfg.db_path)
    try:
        stored_ts = conn_chk.execute("SELECT collected_at FROM host_snapshots WHERE host_id='workstation-b' AND sequence_no=1").fetchone()["collected_at"]
        assert str(stored_ts).endswith("Z")
    finally:
        conn_chk.close()

    # Stale sequence_no rejected with 409
    r_stale = client.post(
        "/api/v1/ingest",
        headers={"Authorization": f"Bearer {ws_b_key}"},
        json={"host_id": "workstation-b", "sequence_no": 1, "collected_at": _now_iso(-5)},
    )
    assert r_stale.status_code == 409

    # Out-of-order collected_at rejected with 409
    r_ooo = client.post(
        "/api/v1/ingest",
        headers={"Authorization": f"Bearer {ws_b_key}"},
        json={"host_id": "workstation-b", "sequence_no": 2, "collected_at": _now_iso(-20)},
    )
    assert r_ooo.status_code == 409

    # Workstation A lacks projects capability -> 403
    r_unauth = client.post(
        "/api/v1/ingest",
        headers={"Authorization": f"Bearer {ws_a_key}"},
        json={
            "host_id": "workstation-a",
            "sequence_no": 1,
            "collected_at": _now_iso(-5),
            "projects": [{"id": "x", "title": "Spoof", "stage": "done"}],
        },
    )
    assert r_unauth.status_code == 403

    # Cross-host git conflict detected
    r_conflict = client.post(
        "/api/v1/ingest",
        headers={"Authorization": f"Bearer {ws_a_key}"},
        json={
            "host_id": "workstation-a",
            "sequence_no": 1,
            "collected_at": _now_iso(-2),
            "git_pulse": [{"repo": "ops-demo", "branch": "master", "dirty_count": 2, "head_sha": "bbb22222"}],
        },
    )
    assert r_conflict.status_code == 200
    assert len(r_conflict.json()["conflicts"]) == 1

    # CR-007: dismissed conflict & dismissed agent_blocked item MUST stay dismissed when unchanged,
    # and MUST reopen only when underlying detail actually changes.
    conn_d = connect_db(cfg.db_path)
    try:
        conn_d.execute("UPDATE pending_items SET status = 'dismissed' WHERE source_type IN ('conflict','agent_blocked')")
        conn_d.commit()
    finally:
        conn_d.close()

    r_same = client.post(
        "/api/v1/ingest",
        headers={"Authorization": f"Bearer {ws_a_key}"},
        json={
            "host_id": "workstation-a",
            "sequence_no": 2,
            "collected_at": _now_iso(-1),
            "git_pulse": [{"repo": "ops-demo", "branch": "master", "dirty_count": 2, "head_sha": "bbb22222"}],
        },
    )
    assert r_same.status_code == 200
    r_ws_b_same = client.post(
        "/api/v1/ingest",
        headers={"Authorization": f"Bearer {ws_b_key}"},
        json={
            "host_id": "workstation-b",
            "sequence_no": 2,
            "collected_at": _now_iso(-1),
            "local_agents": [
                {"name": "worker-1", "kind": "worker", "state": "blocked", "workspace": "w1", "pane_id": "w1:p2"}
            ],
            "git_pulse": [{"repo": "ops-demo", "branch": "master", "dirty_count": 0, "head_sha": "aaa11111"}],
        },
    )
    assert r_ws_b_same.status_code == 200
    conn_d2 = connect_db(cfg.db_path)
    try:
        statuses = {
            r["source_type"]: r["status"]
            for r in conn_d2.execute("SELECT source_type, status FROM pending_items WHERE source_type IN ('conflict','agent_blocked')").fetchall()
        }
        assert statuses["conflict"] == "dismissed"
        assert statuses["agent_blocked"] == "dismissed"
    finally:
        conn_d2.close()

    # Changing commit SHA reopens conflict
    r_changed = client.post(
        "/api/v1/ingest",
        headers={"Authorization": f"Bearer {ws_a_key}"},
        json={
            "host_id": "workstation-a",
            "sequence_no": 3,
            "collected_at": _now_iso(0),
            "git_pulse": [{"repo": "ops-demo", "branch": "master", "dirty_count": 2, "head_sha": "ccc33333"}],
        },
    )
    assert r_changed.status_code == 200
    conn_d3 = connect_db(cfg.db_path)
    try:
        st_c = conn_d3.execute("SELECT status FROM pending_items WHERE source_type='conflict'").fetchone()["status"]
        assert st_c == "open"
    finally:
        conn_d3.close()

    # Secret-like string rejected with 422 AND never echoed in response body (CR-004)
    leaked = "sk-" + "abcdefghijklmnopqrstuvwxyz123456"
    r_secret = client.post(
        "/api/v1/ingest",
        headers={"Authorization": f"Bearer {ws_a_key}"},
        json={
            "host_id": "workstation-a",
            "sequence_no": 4,
            "collected_at": _now_iso(1),
            "pending_pins": [{"id": "p", "title": f"Leak {leaked}"}],
        },
    )
    assert r_secret.status_code == 422
    assert leaked not in r_secret.text

    # Uniform 401 on rotated old key and revoked host (F-13) & conflict hidden after host revoke (CR-007)
    conn = connect_db(cfg.db_path)
    try:
        new_key = rotate_host_key(conn, "workstation-a")
        r_old = client.post(
            "/api/v1/ingest",
            headers={"Authorization": f"Bearer {ws_a_key}"},
            json={"host_id": "workstation-a", "sequence_no": 4, "collected_at": _now_iso(1)},
        )
        assert r_old.status_code == 401
        r_new = client.post(
            "/api/v1/ingest",
            headers={"Authorization": f"Bearer {new_key}"},
            json={"host_id": "workstation-a", "sequence_no": 4, "collected_at": _now_iso(1)},
        )
        assert r_new.status_code == 200

        revoke_host(conn, "workstation-a")
        summary_after_revoke = build_summary(conn, cfg)
        assert summary_after_revoke["conflicts"] == []
        r_rev = client.post(
            "/api/v1/ingest",
            headers={"Authorization": f"Bearer {new_key}"},
            json={"host_id": "workstation-a", "sequence_no": 5, "collected_at": _now_iso(2)},
        )
        assert r_rev.status_code == 401
    finally:
        conn.close()


def test_intermittent_offline_host_does_not_fire_down_alert(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    create_app(cfg)
    conn = connect_db(cfg.db_path)
    try:
        enroll_host(
            conn,
            HostEnrollIn(
                host_id="laptop-a",
                display_name="Laptop A",
                host_class="intermittent",
                heartbeat_ttl_minutes=5,
            ),
        )
        old_ts = _now_iso(-1440)
        conn.execute("UPDATE hosts SET last_seen_at = ?, last_collected_at = ? WHERE host_id = 'laptop-a'", (old_ts, old_ts))
        conn.commit()
        report = check_dependencies(conn, cfg)
        assert report["checks"]["always_on_hosts"]["ok"] is True
        assert "laptop-a" in report["checks"]["always_on_hosts"]["intermittent_offline_suppressed"]
    finally:
        conn.close()
