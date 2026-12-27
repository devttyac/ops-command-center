"""Stdlib auth: scrypt (N=32768), TOTP w/ replay protection, 12-char HMAC/scrypt recovery codes, CSRF & rate limiting."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import secrets
import sqlite3
import struct
import time
import urllib.parse
from typing import Any

from .audit import utc_now_iso

SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SESSION_COOKIE_NAME = "occ_session"

# Precomputed dummy hash to equalize scrypt timing on unknown usernames
_DUMMY_HASH = (
    "scrypt$32768$8$1$"
    "00112233445566778899aabbccddeeff$"
    "0000000000000000000000000000000000000000000000000000000000000000"
)


def hash_password(password: str) -> str:
    """Hash a password with stdlib scrypt (N=32768) and a 16-byte CSPRNG salt."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
        maxmem=64 * 1024 * 1024,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a scrypt password hash."""
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=len(expected),
        maxmem=128 * 1024 * 1024,
    )
    return hmac.compare_digest(dk, expected)


def dummy_verify_password(password: str) -> None:
    """Burn equivalent scrypt CPU when a username is not found (prevents timing enumeration)."""
    verify_password(password, _DUMMY_HASH)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def hash_recovery_code(normalized_code: str, server_key: str) -> str:
    """Keyed HMAC-SHA256 digest for recovery codes (defends against offline DB-leak brute force)."""
    return hmac.new(server_key.encode("utf-8"), normalized_code.encode("utf-8"), hashlib.sha256).hexdigest()


def _derive_stream(key_material: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            key_material,
            nonce + struct.pack(">Q", counter),
            hashlib.sha256,
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_secret(plaintext: str, enc_key: str) -> str:
    """Authenticated stream encryption (HMAC-SHA256 CTR + Encrypt-then-MAC) using stdlib."""
    master = hashlib.sha256(enc_key.encode("utf-8")).digest()
    enc_k = hmac.new(master, b"enc", hashlib.sha256).digest()
    mac_k = hmac.new(master, b"mac", hashlib.sha256).digest()
    nonce = secrets.token_bytes(16)
    pt = plaintext.encode("utf-8")
    stream = _derive_stream(enc_k, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, stream))
    tag = hmac.new(mac_k, nonce + ct, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + ct + tag).decode("ascii")


def decrypt_secret(encoded: str, enc_key: str) -> str:
    """Verify MAC and decrypt an authenticated ciphertext."""
    raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    if len(raw) < 48:
        raise ValueError("Invalid encrypted secret payload")
    nonce, ct, tag = raw[:16], raw[16:-32], raw[-32:]
    master = hashlib.sha256(enc_key.encode("utf-8")).digest()
    enc_k = hmac.new(master, b"enc", hashlib.sha256).digest()
    mac_k = hmac.new(master, b"mac", hashlib.sha256).digest()
    expected_tag = hmac.new(mac_k, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Ciphertext integrity check failed")
    stream = _derive_stream(enc_k, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, stream)).decode("utf-8")


def generate_totp_secret() -> str:
    """Return a 160-bit base32 TOTP secret (unpadded)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_uri(secret: str, username: str, issuer: str = "Ops Command Center") -> str:
    label = urllib.parse.quote(f"{issuer}:{username}")
    params = urllib.parse.urlencode({"secret": secret, "issuer": issuer, "digits": "6", "period": "30"})
    return f"otpauth://totp/{label}?{params}"


def compute_totp(secret: str, for_time: int | None = None, step: int = 30, digits: int = 6) -> str:
    padded = secret.upper().replace(" ", "")
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code).zfill(digits)


def verify_totp_step(
    secret: str, code: str, for_time: int | None = None, window: int = 1, step: int = 30
) -> int | None:
    """Verify 6-digit TOTP code and return matched monotonic counter step, or None."""
    cleaned = code.strip().replace(" ", "").replace("-", "")
    if not (cleaned.isascii() and cleaned.isdigit() and len(cleaned) == 6):
        return None
    now_t = int(for_time if for_time is not None else time.time())
    cur_step = now_t // step
    for delta in range(-window, window + 1):
        candidate_step = cur_step + delta
        candidate = compute_totp(secret, for_time=candidate_step * step, step=step)
        if hmac.compare_digest(candidate, cleaned):
            return candidate_step
    return None


def verify_totp(secret: str, code: str, for_time: int | None = None, window: int = 1) -> bool:
    return verify_totp_step(secret, code, for_time=for_time, window=window) is not None


def generate_recovery_codes(count: int = 10) -> list[str]:
    """Generate 12-char (~60-bit entropy) single-use recovery codes (XXXX-XXXX-XXXX)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    codes: list[str] = []
    for _ in range(count):
        groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
        codes.append("-".join(groups))
    return codes


def normalize_recovery_code(code: str) -> str:
    return code.strip().upper().replace(" ", "").replace("-", "")


def consume_recovery_code(
    conn: sqlite3.Connection, user_id: int, code: str, server_key: str
) -> bool:
    """Atomically consume a matching unused recovery code."""
    normalized = normalize_recovery_code(code)
    if len(normalized) != 12:
        return False
    code_h = hash_recovery_code(normalized, server_key)
    rows = conn.execute(
        "SELECT id, code_hash FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL",
        (user_id,),
    ).fetchall()
    for row in rows:
        if hmac.compare_digest(str(row["code_hash"]), code_h):
            cur = conn.execute(
                "UPDATE mfa_recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL",
                (utc_now_iso(), int(row["id"])),
            )
            conn.commit()
            return cur.rowcount == 1
    return False


def sign_session_cookie(raw_token: str, secret: str) -> str:
    sig = hmac.new(secret.encode("utf-8"), raw_token.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{raw_token}.{sig}"


def verify_session_cookie(cookie_val: str | None, secret: str) -> str | None:
    if not cookie_val or "." not in cookie_val:
        return None
    raw_token, sig = cookie_val.rsplit(".", 1)
    if not raw_token or not sig:
        return None
    expected = hmac.new(secret.encode("utf-8"), raw_token.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    return raw_token


def create_session(
    conn: sqlite3.Connection,
    user_id: int,
    ip_addr: str,
    ttl_hours: int = 24,
) -> tuple[str, str]:
    """Create a DB-backed session returning (raw_token, csrf_token)."""
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    now = dt.datetime.now(dt.timezone.utc)
    expires = now + dt.timedelta(hours=ttl_hours)
    conn.execute(
        """
        INSERT INTO sessions (user_id, token_hash, csrf_token, expires_at, created_at, last_seen_at, ip_addr)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            hash_token(raw_token),
            csrf_token,
            expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            ip_addr,
        ),
    )
    conn.commit()
    return raw_token, csrf_token


def load_active_session(conn: sqlite3.Connection, raw_token: str) -> dict[str, Any] | None:
    now_iso = utc_now_iso()
    row = conn.execute(
        """
        SELECT s.id, s.user_id, s.csrf_token, s.expires_at, u.username
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.expires_at > ?
        """,
        (hash_token(raw_token), now_iso),
    ).fetchone()
    if not row:
        return None
    conn.execute("UPDATE sessions SET last_seen_at = ? WHERE id = ?", (now_iso, int(row["id"])))
    conn.commit()
    return dict(row)


def destroy_session(conn: sqlite3.Connection, raw_token: str) -> None:
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw_token),))
    conn.commit()


def verify_csrf(session: dict[str, Any], submitted_token: str | None) -> bool:
    if not submitted_token:
        return False
    return hmac.compare_digest(str(session["csrf_token"]), submitted_token)


def is_login_rate_limited(
    conn: sqlite3.Connection,
    ip_addr: str,
    username: str,
    max_failures: int = 5,
    window_minutes: int = 15,
) -> bool:
    """Throttle per (ip_addr, username) pair (prevents remote global admin lockout DoS) plus higher IP cap."""
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=window_minutes)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    pair_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt FROM login_attempts
        WHERE success = 0 AND attempted_at >= ? AND ip_addr = ? AND username = ?
        """,
        (cutoff, ip_addr, username),
    ).fetchone()
    if int(pair_row["cnt"]) >= max_failures:
        return True
    ip_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt FROM login_attempts
        WHERE success = 0 AND attempted_at >= ? AND ip_addr = ?
        """,
        (cutoff, ip_addr),
    ).fetchone()
    return int(ip_row["cnt"]) >= max_failures * 3


def record_login_attempt(conn: sqlite3.Connection, ip_addr: str, username: str, success: bool) -> None:
    if success:
        conn.execute(
            "DELETE FROM login_attempts WHERE success = 0 AND ip_addr = ? AND username = ?",
            (ip_addr, username),
        )
    conn.execute(
        "INSERT INTO login_attempts (ip_addr, username, attempted_at, success) VALUES (?, ?, ?, ?)",
        (ip_addr, username, utc_now_iso(), 1 if success else 0),
    )
    conn.commit()
