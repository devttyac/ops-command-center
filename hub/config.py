"""Runtime configuration loading mounted secret files or env vars (fail-closed in prod)."""

from __future__ import annotations

import math
import os
import re
import secrets
import stat
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")


def _validate_service_url(raw: str, env_var: str) -> str:
    url = raw.strip().rstrip("/")
    if not url:
        return ""
    if "\\" in url or any(
        ch.isspace()
        or ord(ch) < 0x20
        or ord(ch) == 0x7F
        or (0x80 <= ord(ch) <= 0x9F)
        or (0xE0000 <= ord(ch) <= 0xE007F)
        or unicodedata.category(ch) == "Cf"
        for ch in url
    ):
        raise ValueError(f"{env_var} must not contain whitespace, backslash, control, or format characters")
    if "?" in url or "#" in url:
        raise ValueError(f"{env_var} must not contain query or fragment")
    parsed = urllib.parse.urlparse(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{env_var} contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"{env_var} contains an invalid port")
    if (
        not parsed.hostname
        or "%" in parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"{env_var} must be a valid URL without credentials, query, fragment, or IPv6 zone ID")
    host = parsed.hostname.lower()
    if parsed.scheme == "https":
        return url
    if parsed.scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return url
    raise ValueError(f"{env_var} must use https:// or loopback http:// (got scheme {parsed.scheme!r})")


def _validate_timezone(raw: str) -> str:
    tz = raw.strip() or "UTC"
    try:
        ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"Invalid OCC_TZ timezone: {tz!r}") from exc
    return tz


def _validate_schedule_time(raw: str, env_var: str, default: str) -> str:
    val = raw.strip() if raw.strip() else default
    if val.lower() in ("disabled", "off", "none"):
        return "disabled"
    if not _HHMM_RE.fullmatch(val):
        raise ValueError(f"{env_var} must be HH:MM (24-hour) or 'disabled' (got {val!r})")
    return val


def _read_file_nofollow(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Credential path is not a regular file: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read(16384).decode("utf-8").strip()
    finally:
        if fd >= 0:
            os.close(fd)


def _read_credential(cred_name: str, env_var: str, default: str = "") -> str:
    """Read a secret from CREDENTIALS_DIRECTORY first (O_NOFOLLOW), then env var."""
    creds_dir = os.environ.get("CREDENTIALS_DIRECTORY", "").strip()
    if creds_dir:
        cred_path = Path(creds_dir) / cred_name
        if cred_path.is_symlink() or cred_path.exists():
            return _read_file_nofollow(cred_path)
    return os.environ.get(env_var, default).strip()


def _parse_bool(raw: str, default: bool) -> bool:
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    return default


def _parse_int_min(env_var: str, default: int, minimum: int, maximum: int | None = None) -> int:
    raw = os.environ.get(env_var, str(default)).strip()
    val = int(raw)
    if val < minimum:
        raise ValueError(f"{env_var} must be >= {minimum} (got {val})")
    if maximum is not None and val > maximum:
        raise ValueError(f"{env_var} must be <= {maximum} (got {val})")
    return val


def _parse_csv(env_var: str) -> tuple[str, ...]:
    raw = os.environ.get(env_var, "")
    return tuple(c.strip() for c in raw.split(",") if c.strip())


@dataclass
class Settings:
    db_path: Path
    backup_dir: Path
    content_dir: Path
    keyproxy_url: str = "http://127.0.0.1:4197"
    mail_keygate_url: str = ""
    cookie_secure: bool = True
    host_refresh_timeout_s: float = 3.0
    alert_cooldown_minutes: int = 30
    session_ttl_hours: int = 24
    login_max_failures: int = 5
    login_window_minutes: int = 15
    login_attempt_retain_days: int = 7
    snapshot_retain_days: int = 30
    todo_archive_days: int = 30
    archived_todo_retain_days: int = 90
    closed_pending_retain_days: int = 60
    content_retain_days: int = 90
    backup_keep_count: int = 10
    timezone: str = "UTC"
    digest_time: str = "08:00"
    housekeeping_time: str = "03:30"
    feed_poll_minutes: int = 60
    session_secret: str = field(default="", repr=False)
    totp_enc_key: str = field(default="", repr=False)
    setup_bootstrap_token: str = field(default="", repr=False)
    slack_signing_secret: str = field(default="", repr=False)
    slack_default_channel: str = ""
    slack_allowed_team_ids: tuple[str, ...] = ()
    slack_allowed_user_ids: tuple[str, ...] = ()
    telegram_webhook_secret: str = field(default="", repr=False)
    telegram_allowed_chat_ids: tuple[str, ...] = ()
    telegram_allowed_user_ids: tuple[str, ...] = ()
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = field(default="", repr=False)
    email_from: str = ""
    email_to: str = ""
    app_base_url: str = "http://127.0.0.1:8440"
    min_free_disk_mb: int = 512
    dev_ephemeral_secrets: bool = False
    ingest_max_per_minute: int = 60

    def __post_init__(self) -> None:
        if not math.isfinite(self.host_refresh_timeout_s) or self.host_refresh_timeout_s <= 0 or self.host_refresh_timeout_s > 30:
            raise ValueError("host_refresh_timeout_s must be in (0, 30]")
        if self.backup_keep_count < 1:
            raise ValueError("backup_keep_count must be >= 1")
        if self.login_max_failures < 1:
            raise ValueError("login_max_failures must be >= 1")
        if self.login_window_minutes < 1 or self.login_window_minutes > 525600:
            raise ValueError("login_window_minutes must be in [1, 525600]")
        if self.login_attempt_retain_days < 1:
            raise ValueError("login_attempt_retain_days must be >= 1")
        if self.session_ttl_hours < 1:
            raise ValueError("session_ttl_hours must be >= 1")
        if self.snapshot_retain_days < 1:
            raise ValueError("snapshot_retain_days must be >= 1")
        if self.todo_archive_days < 1:
            raise ValueError("todo_archive_days must be >= 1")
        if self.archived_todo_retain_days < 1:
            raise ValueError("archived_todo_retain_days must be >= 1")
        if self.closed_pending_retain_days < 1:
            raise ValueError("closed_pending_retain_days must be >= 1")
        if self.content_retain_days < 1:
            raise ValueError("content_retain_days must be >= 1")
        if self.alert_cooldown_minutes < 1:
            raise ValueError("alert_cooldown_minutes must be >= 1")
        if self.min_free_disk_mb < 16:
            raise ValueError("min_free_disk_mb must be >= 16")
        if self.smtp_port < 1 or self.smtp_port > 65535:
            raise ValueError("smtp_port must be in [1, 65535]")
        if self.feed_poll_minutes < 0 or self.feed_poll_minutes > 10080:
            raise ValueError("feed_poll_minutes must be in [0, 10080]")
        self.timezone = _validate_timezone(self.timezone)
        self.digest_time = _validate_schedule_time(self.digest_time, "OCC_DIGEST_TIME", "08:00")
        self.housekeeping_time = _validate_schedule_time(self.housekeeping_time, "OCC_HOUSEKEEPING_TIME", "03:30")
        self.keyproxy_url = _validate_service_url(self.keyproxy_url, "OCC_KEYPROXY_URL")
        self.mail_keygate_url = _validate_service_url(self.mail_keygate_url, "OCC_MAIL_KEYGATE_URL")
        self.app_base_url = _validate_service_url(self.app_base_url, "OCC_APP_BASE_URL")

    @classmethod
    def from_env(cls) -> "Settings":
        base_data = Path(os.environ.get("OCC_DATA_DIR", "./data")).resolve()
        db_path = Path(os.environ.get("OCC_DB_PATH", str(base_data / "ops_command_center.db")))
        backup_dir = Path(os.environ.get("OCC_BACKUP_DIR", str(base_data / "backups")))
        content_dir = Path(os.environ.get("OCC_CONTENT_DIR", str(base_data / "content")))
        dev_ephemeral = _parse_bool(os.environ.get("OCC_DEV_EPHEMERAL_SECRETS", "false"), False)
        session_secret = _read_credential("session_secret", "OCC_SESSION_SECRET", "")
        totp_enc_key = _read_credential("totp_enc_key", "OCC_TOTP_ENC_KEY", "")
        if not session_secret or not totp_enc_key:
            if not dev_ephemeral:
                raise RuntimeError(
                    "OCC_SESSION_SECRET and OCC_TOTP_ENC_KEY (or mounted secret files) "
                    "are required in production. Set OCC_DEV_EPHEMERAL_SECRETS=true only for local dev."
                )
            session_secret = session_secret or secrets.token_hex(32)
            totp_enc_key = totp_enc_key or secrets.token_hex(32)

        timeout_s = float(os.environ.get("OCC_HOST_REFRESH_TIMEOUT_S", "3.0"))
        return cls(
            db_path=db_path,
            backup_dir=backup_dir,
            content_dir=content_dir,
            keyproxy_url=_validate_service_url(
                os.environ.get("OCC_KEYPROXY_URL", "http://127.0.0.1:4197"),
                "OCC_KEYPROXY_URL",
            ),
            mail_keygate_url=_validate_service_url(
                os.environ.get("OCC_MAIL_KEYGATE_URL", ""),
                "OCC_MAIL_KEYGATE_URL",
            ),
            cookie_secure=_parse_bool(os.environ.get("OCC_COOKIE_SECURE", "true"), True),
            host_refresh_timeout_s=timeout_s,
            alert_cooldown_minutes=_parse_int_min("OCC_ALERT_COOLDOWN_MINUTES", 30, 1),
            session_ttl_hours=_parse_int_min("OCC_SESSION_TTL_HOURS", 24, 1),
            login_max_failures=_parse_int_min("OCC_LOGIN_MAX_FAILURES", 5, 1),
            login_window_minutes=_parse_int_min("OCC_LOGIN_WINDOW_MINUTES", 15, 1),
            login_attempt_retain_days=_parse_int_min("OCC_LOGIN_ATTEMPT_RETAIN_DAYS", 7, 1),
            snapshot_retain_days=_parse_int_min("OCC_SNAPSHOT_RETAIN_DAYS", 30, 1),
            todo_archive_days=_parse_int_min("OCC_TODO_ARCHIVE_DAYS", 30, 1),
            archived_todo_retain_days=_parse_int_min("OCC_ARCHIVED_TODO_RETAIN_DAYS", 90, 1),
            closed_pending_retain_days=_parse_int_min("OCC_CLOSED_PENDING_RETAIN_DAYS", 60, 1),
            content_retain_days=_parse_int_min("OCC_CONTENT_RETAIN_DAYS", 90, 1),
            backup_keep_count=_parse_int_min("OCC_BACKUP_KEEP_COUNT", 10, 1),
            timezone=_validate_timezone(os.environ.get("OCC_TZ", "UTC")),
            digest_time=_validate_schedule_time(os.environ.get("OCC_DIGEST_TIME", "08:00"), "OCC_DIGEST_TIME", "08:00"),
            housekeeping_time=_validate_schedule_time(
                os.environ.get("OCC_HOUSEKEEPING_TIME", "03:30"), "OCC_HOUSEKEEPING_TIME", "03:30"
            ),
            feed_poll_minutes=_parse_int_min("OCC_FEED_POLL_MINUTES", 60, 0, 10080),
            session_secret=session_secret,
            totp_enc_key=totp_enc_key,
            setup_bootstrap_token=_read_credential("setup_bootstrap_token", "OCC_SETUP_BOOTSTRAP_TOKEN", ""),
            slack_signing_secret=_read_credential("slack_signing_secret", "OCC_SLACK_SIGNING_SECRET", ""),
            slack_default_channel=os.environ.get("OCC_SLACK_DEFAULT_CHANNEL", "").strip(),
            slack_allowed_team_ids=_parse_csv("OCC_SLACK_ALLOWED_TEAM_IDS"),
            slack_allowed_user_ids=_parse_csv("OCC_SLACK_ALLOWED_USER_IDS"),
            telegram_webhook_secret=_read_credential(
                "telegram_webhook_secret", "OCC_TELEGRAM_WEBHOOK_SECRET", ""
            ),
            telegram_allowed_chat_ids=_parse_csv("OCC_TELEGRAM_ALLOWED_CHAT_IDS"),
            telegram_allowed_user_ids=_parse_csv("OCC_TELEGRAM_ALLOWED_USER_IDS"),
            smtp_host=os.environ.get("OCC_SMTP_HOST", "").strip(),
            smtp_port=_parse_int_min("OCC_SMTP_PORT", 587, 1, 65535),
            smtp_user=os.environ.get("OCC_SMTP_USER", "").strip(),
            smtp_password=_read_credential("smtp_password", "OCC_SMTP_PASSWORD", ""),
            email_from=os.environ.get("OCC_EMAIL_FROM", "").strip(),
            email_to=os.environ.get("OCC_EMAIL_TO", "").strip(),
            app_base_url=_validate_service_url(
                os.environ.get("OCC_APP_BASE_URL", "http://127.0.0.1:8440"),
                "OCC_APP_BASE_URL",
            ),
            min_free_disk_mb=_parse_int_min("OCC_MIN_FREE_DISK_MB", 512, 16),
            dev_ephemeral_secrets=dev_ephemeral,
            ingest_max_per_minute=_parse_int_min("OCC_INGEST_MAX_PER_MINUTE", 60, 1),
        )
