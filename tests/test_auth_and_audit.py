"""Tests for NFR 1 (Admin/MFA/Recovery/Replay/CSRF/Lockout) and NFR 5 (Immutable Hash-Chained Audit)."""

from __future__ import annotations

import re
import sqlite3
import time
from pathlib import Path

from fastapi.testclient import TestClient

from hub.app import create_app
from hub.audit import verify_audit_chain
from hub.auth import compute_totp, hash_password, verify_password
from hub.config import Settings
from hub.db import connect_db
from hub.qr import encode_qr_matrix, qr_svg_data_uri


def _make_settings(tmp_path: Path) -> Settings:
    w1 = tmp_path / "OpsHub-PA"
    (w1 / "news").mkdir(parents=True)
    return Settings(
        db_path=tmp_path / "cc.db",
        backup_dir=tmp_path / "backups",
        content_dir=w1,
        cookie_secure=False,
        session_secret="test-session-secret-0123456789abcdef",
        totp_enc_key="test-totp-key-0123456789abcdef",
        slack_signing_secret="slack-test-secret",
        slack_allowed_team_ids=("T123",),
        slack_allowed_user_ids=("U1",),
        telegram_webhook_secret="tg-test-secret",
        telegram_allowed_chat_ids=("424242",),
    )


def _setup_admin(client: TestClient, password: str = "Sup3rStrongPass!") -> tuple[str, list[str]]:
    res = client.post("/setup", data={"username": "admin", "password": password})
    assert res.status_code == 200
    assert "data:image/svg+xml;base64," in res.text
    secret_m = re.search(r'class="code-pill mono">([A-Z2-7]+)</div>', res.text)
    assert secret_m, "TOTP secret missing"
    codes = re.findall(r'class="code-pill mono">([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})</div>', res.text)
    assert len(codes) == 10
    return secret_m.group(1), codes


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', html_text)
    assert m, "CSRF token missing"
    return m.group(1)


def test_setup_login_mfa_replay_and_single_use_recovery(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app, follow_redirects=False)

    totp_secret, recovery_codes = _setup_admin(client)
    res_dup = client.post("/setup", data={"username": "evil", "password": "AnotherLongPassword!"})
    assert res_dup.status_code == 403

    # Valid password + TOTP succeeds
    code = compute_totp(totp_secret)
    login = client.post("/login", data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": code})
    assert login.status_code == 303
    dash = client.get("/")
    assert dash.status_code == 200
    assert dash.headers["Cache-Control"] == "no-store"

    # Logout enforces CSRF
    bad_logout = client.post("/logout", data={"csrf_token": "wrong"})
    assert bad_logout.status_code == 403
    csrf = _extract_csrf(dash.text)
    ok_logout = client.post("/logout", data={"csrf_token": csrf})
    assert ok_logout.status_code == 303

    # Replaying the exact same TOTP code in the same 30s step MUST fail (F-07 / CR-009)
    replay = client.post("/login", data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": code})
    assert replay.status_code == 401

    # Recovery code works once, then fails on replay
    rec_code = recovery_codes[0]
    r1 = client.post("/login", data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": rec_code})
    assert r1.status_code == 303
    dash2 = client.get("/")
    client.post("/logout", data={"csrf_token": _extract_csrf(dash2.text)})

    r2 = client.post("/login", data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": rec_code})
    assert r2.status_code == 401


def test_login_rate_limiting_lockout(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    cfg.login_max_failures = 3
    app = create_app(cfg)
    client = TestClient(app, follow_redirects=False)
    totp_secret, _ = _setup_admin(client)

    for _ in range(3):
        res = client.post("/login", data={"username": "admin", "password": "wrong-password", "mfa_code": "000000"})
        assert res.status_code == 401

    locked = client.post(
        "/login",
        data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": compute_totp(totp_secret)},
    )
    assert locked.status_code == 429


def test_audit_log_immutability_and_chain_verification(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app, follow_redirects=False)
    totp_secret, _ = _setup_admin(client)
    client.post(
        "/login",
        data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": compute_totp(totp_secret, for_time=int(time.time()))},
    )

    conn = connect_db(cfg.db_path)
    try:
        status = verify_audit_chain(conn)
        assert status["valid"] is True
        assert status["total_entries"] >= 2

        try:
            conn.execute("UPDATE audit_log SET action = 'tampered' WHERE id = 1")
            raise AssertionError("UPDATE should have raised IntegrityError")
        except sqlite3.IntegrityError:
            pass

        try:
            conn.execute("DELETE FROM audit_log WHERE id = 1")
            raise AssertionError("DELETE should have raised IntegrityError")
        except sqlite3.IntegrityError:
            pass
    finally:
        conn.close()


def test_scrypt_password_roundtrip() -> None:
    h = hash_password("CorrectHorseBatteryStaple!")
    assert verify_password("CorrectHorseBatteryStaple!", h)
    assert not verify_password("WrongPassword", h)


def test_config_fails_closed_without_secrets(monkeypatch) -> None:
    monkeypatch.delenv("OCC_SESSION_SECRET", raising=False)
    monkeypatch.delenv("OCC_TOTP_ENC_KEY", raising=False)
    monkeypatch.delenv("OCC_DEV_EPHEMERAL_SECRETS", raising=False)
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    try:
        Settings.from_env()
        raise AssertionError("Expected RuntimeError when secrets missing in prod mode")
    except RuntimeError:
        pass


def test_local_qr_and_admin_mfa_reset_verify(tmp_path: Path) -> None:
    import base64

    uri = "otpauth://totp/OpsHub%20Command%20Center:admin?secret=JBSWY3DPEHPK3PXP&issuer=OpsHub%20Command%20Center"
    mat = encode_qr_matrix(uri)
    size = len(mat)
    assert size in (33, 37, 41)  # V4-V6 for ~100 byte otpauth URI
    # Verify top-left 7x7 finder pattern outer ring is dark and interior 5x5 border is light
    assert all(mat[0][c] == 1 for c in range(7))
    assert all(mat[6][c] == 1 for c in range(7))
    assert mat[1][1] == 0 and mat[3][3] == 1
    data_uri = qr_svg_data_uri(uri)
    assert data_uri.startswith("data:image/svg+xml;base64,")
    svg_text = base64.b64decode(data_uri.split(",", 1)[1]).decode("utf-8")
    assert "<svg" in svg_text and "</svg>" in svg_text

    cfg = _make_settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app, follow_redirects=False)
    old_secret, old_codes = _setup_admin(client)
    login = client.post(
        "/login",
        data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": old_codes[0]},
    )
    assert login.status_code == 303
    admin_page = client.get("/admin")
    assert admin_page.status_code == 200
    csrf = _extract_csrf(admin_page.text)

    # Wrong current password denied
    bad_reset = client.post("/admin/mfa/reset", data={"csrf_token": csrf, "current_password": "wrong"})
    assert bad_reset.status_code == 303
    assert "error=bad_password" in bad_reset.headers["location"]

    # Valid reset shows new QR + secret + 10 fresh recovery codes
    ok_reset = client.post("/admin/mfa/reset", data={"csrf_token": csrf, "current_password": "Sup3rStrongPass!"})
    assert ok_reset.status_code == 200
    assert "data:image/svg+xml;base64," in ok_reset.text
    new_secret = re.search(r'class="code-pill mono">([A-Z2-7]+)</div>', ok_reset.text).group(1)
    assert new_secret != old_secret
    new_codes = re.findall(r'class="code-pill mono">([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})</div>', ok_reset.text)
    assert len(new_codes) == 10

    # Verify 6-digit code endpoint accepts new TOTP and rejects wrong code
    v_bad = client.post("/admin/mfa/verify", data={"csrf_token": csrf, "mfa_code": "000000"})
    assert "error=mfa_verify_failed" in v_bad.headers["location"]
    v_ok = client.post("/admin/mfa/verify", data={"csrf_token": csrf, "mfa_code": compute_totp(new_secret)})
    assert "notice=mfa_verified" in v_ok.headers["location"]


def test_setup_ascii_guard_and_mfa_endpoints_rate_limit_and_revoke_sessions(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    cfg.login_max_failures = 3
    app = create_app(cfg)
    client = TestClient(app, follow_redirects=False)

    # BF-05: non-ASCII username rejected cleanly BEFORE DB commit
    bad_setup = client.post("/setup", data={"username": "é" * 30, "password": "Sup3rStrongPass!"})
    assert bad_setup.status_code == 400
    conn = connect_db(cfg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"] == 0
    finally:
        conn.close()

    totp_secret, rec_codes = _setup_admin(client)

    # Create two distinct sessions
    c1 = TestClient(app, follow_redirects=False)
    c2 = TestClient(app, follow_redirects=False)
    assert c1.post("/login", data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": compute_totp(totp_secret)}).status_code == 303
    assert c2.post("/login", data={"username": "admin", "password": "Sup3rStrongPass!", "mfa_code": rec_codes[0]}).status_code == 303
    csrf1 = _extract_csrf(c1.get("/admin").text)

    # BF-03: /admin/mfa/verify throttles after login_max_failures
    for _ in range(3):
        r = c1.post("/admin/mfa/verify", data={"csrf_token": csrf1, "mfa_code": "000000"})
        assert "error=mfa_verify_failed" in r.headers["location"]
    r_lim = c1.post("/admin/mfa/verify", data={"csrf_token": csrf1, "mfa_code": compute_totp(totp_secret)})
    assert "error=mfa_rate_limited" in r_lim.headers["location"]

    # BF-04: valid MFA reset revokes c2's session while keeping c1 active
    r_reset = c1.post("/admin/mfa/reset", data={"csrf_token": csrf1, "current_password": "Sup3rStrongPass!"})
    assert r_reset.status_code == 200
    assert c1.get("/admin").status_code == 200
    assert c2.get("/").status_code == 303

    # BF-04: /admin/mfa/reset throttles after failed password guesses
    for _ in range(3):
        r_bad = c1.post("/admin/mfa/reset", data={"csrf_token": csrf1, "current_password": "wrong"})
        assert "error=bad_password" in r_bad.headers["location"]
    r_reset_lim = c1.post("/admin/mfa/reset", data={"csrf_token": csrf1, "current_password": "Sup3rStrongPass!"})
    assert "error=mfa_rate_limited" in r_reset_lim.headers["location"]
