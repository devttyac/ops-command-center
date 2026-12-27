"""Strict Pydantic v2 schemas with ANSI/control/zero-width sanitization, SSRF URL check & secret rejection."""

from __future__ import annotations

import calendar
import datetime as dt
import ipaddress
import re
import socket
import unicodedata
import urllib.parse
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_INGEST_BYTES = 256 * 1024  # 256 KiB hard cap
MAX_CONTENT_PUSH_BYTES = 256 * 1024  # 256 KiB hard cap

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])"
)
_CTRL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_TAG_CHARS_RE = re.compile(r"[\U000e0000-\U000e007f]")
_SECRET_LEAK_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{16,}|"
    r"(?<![A-Za-z0-9])sk_live_[A-Za-z0-9]{16,}|(?<![A-Za-z0-9])rk_live_[A-Za-z0-9]{16,}|"
    r"(?<![A-Za-z0-9])ghp_[A-Za-z0-9]{20,}|(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}|(?<![A-Za-z0-9])gh[ours]_[A-Za-z0-9]{20,}|"
    r"(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20,}|"
    r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{12,}|"
    r"hooks\.slack\.com/services/[A-Za-z0-9/_-]{16,}|"
    r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{30,}|"
    r"(?<![A-Za-z0-9])occ_host_[A-Za-z0-9_-]{20,}|"
    r"(?<![A-Za-z0-9])cc_host_[A-Za-z0-9_-]{20,}|"
    r"(?<![A-Za-z0-9])(?:bot)?\d{6,15}(?::|%3[Aa])[A-Za-z0-9_-]{20,120}(?![A-Za-z0-9_-])|"
    r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}|"
    r"(?<![A-Za-z0-9])A[KS]IA[0-9A-Z]{16}(?![A-Za-z0-9])|"
    r"BEGIN (?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY"
    r")"
)
HOST_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
DMY_DATE_RE = re.compile(r"^(\d{2})([-/])(\d{2})\2(\d{4})$")
RecurrenceRule = Literal["", "daily", "weekdays", "weekly", "monthly", "yearly", "custom_days"]
ContentKind = Literal["news", "concept", "briefing", "inbox"]
HostCapability = Literal["projects", "agents", "git", "checkpoints", "commitments", "renewals", "content"]
_RECURRENCE_LABELS: dict[str, str] = {
    "daily": "Daily",
    "weekdays": "Weekdays",
    "weekly": "Weekly",
    "monthly": "Monthly",
    "yearly": "Yearly",
}


def format_recurrence_label(rule: str | None, interval: int = 1) -> str:
    """Format a stored recurrence rule and interval as a short badge label."""
    clean = str(rule or "").strip().lower()
    if not clean:
        return ""
    if clean == "custom_days":
        try:
            days = max(1, min(365, int(interval or 1)))
        except (TypeError, ValueError):
            days = 1
        return "Every 1 day" if days == 1 else f"Every {days} days"
    return _RECURRENCE_LABELS.get(clean, "")


def _parse_date_only(raw: str | None) -> dt.date | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if DATE_ONLY_RE.fullmatch(text):
        try:
            return dt.date.fromisoformat(text)
        except ValueError:
            return None
    if len(text) >= 11 and text[10] in ("T", " ") and DATE_ONLY_RE.fullmatch(text[:10]):
        try:
            return dt.date.fromisoformat(text[:10])
        except ValueError:
            return None
    m = DMY_DATE_RE.fullmatch(text)
    if m:
        dd, mm, yyyy = int(m.group(1)), int(m.group(3)), int(m.group(4))
        try:
            return dt.date(yyyy, mm, dd)
        except ValueError:
            return None
    return None


def _advance_recurrence_once(anchor: dt.date, rule: str, interval: int) -> dt.date:
    try:
        if rule == "daily":
            return anchor + dt.timedelta(days=1)
        if rule == "weekdays":
            nxt = anchor + dt.timedelta(days=1)
            while nxt.weekday() >= 5:
                nxt += dt.timedelta(days=1)
            return nxt
        if rule == "weekly":
            return anchor + dt.timedelta(days=7)
        if rule == "monthly":
            year = anchor.year + (1 if anchor.month == 12 else 0)
            month = 1 if anchor.month == 12 else anchor.month + 1
            if year > dt.MAXYEAR:
                return dt.date.max
            day = min(anchor.day, calendar.monthrange(year, month)[1])
            return dt.date(year, month, day)
        if rule == "yearly":
            year = anchor.year + 1
            if year > dt.MAXYEAR:
                return dt.date.max
            day = min(anchor.day, calendar.monthrange(year, anchor.month)[1])
            return dt.date(year, anchor.month, day)
        if rule == "custom_days":
            step = max(1, min(365, int(interval or 1)))
            return anchor + dt.timedelta(days=step)
    except OverflowError:
        return dt.date.max
    raise ValueError(f"Unsupported recurrence rule: {rule!r}")


def compute_next_due_date(
    current_due_at: str | None,
    rule: str,
    interval: int = 1,
    *,
    today: dt.date | None = None,
) -> str:
    """Compute the next canonical YYYY-MM-DD due date with overdue catch-up capped at 120 steps."""
    clean_rule = str(rule or "").strip().lower()
    if clean_rule not in ("daily", "weekdays", "weekly", "monthly", "yearly", "custom_days"):
        raise ValueError(f"Unsupported recurrence rule: {rule!r}")
    today_d = today or dt.date.today()
    anchor = _parse_date_only(current_due_at) or today_d
    nxt = _advance_recurrence_once(anchor, clean_rule, interval)
    steps = 1
    while nxt < today_d and steps < 120:
        nxt = _advance_recurrence_once(nxt, clean_rule, interval)
        steps += 1
    if nxt < today_d:
        nxt = _advance_recurrence_once(today_d, clean_rule, interval)
    return nxt.isoformat()


def _strip_cf_and_controls(value: str, *, keep_newlines: bool = False) -> str:
    """Strip all Unicode Cf formatters, Tag block chars, C0/C1 controls, and line separators."""
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if 0xE0000 <= code <= 0xE007F:
            continue
        if code in (0x0085, 0x2028, 0x2029):
            out.append("\n" if keep_newlines else " ")
            continue
        if keep_newlines and ch in ("\n", "\r"):
            out.append(ch)
            continue
        if code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            continue
        if unicodedata.category(ch) == "Cf":
            continue
        out.append(ch)
    return "".join(out)


def format_display_date(value: str | None) -> str:
    """Format ISO YYYY-MM-DD (or ISO timestamp) or exact DD-MM-YYYY/DD/MM/YYYY as DD-MM-YYYY without raising."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if DATE_ONLY_RE.fullmatch(raw):
        try:
            return dt.date.fromisoformat(raw).strftime("%d-%m-%Y")
        except ValueError:
            return raw
    if len(raw) >= 11 and raw[10] in ("T", " ") and DATE_ONLY_RE.fullmatch(raw[:10]):
        try:
            return dt.date.fromisoformat(raw[:10]).strftime("%d-%m-%Y")
        except ValueError:
            return raw
    m = DMY_DATE_RE.fullmatch(raw)
    if m:
        dd, mm, yyyy = int(m.group(1)), int(m.group(3)), int(m.group(4))
        try:
            return dt.date(yyyy, mm, dd).strftime("%d-%m-%Y")
        except ValueError:
            return raw
    return raw


def sanitize_text(value: str, max_len: int = 300) -> str:
    """Strip ANSI escapes, all Unicode Cf/control/bidi/tag chars, collapse whitespace, and reject secret-like tokens."""
    cleaned = value.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = _ANSI_ESCAPE_RE.sub("", cleaned)
    cleaned = _TAG_CHARS_RE.sub("", cleaned)
    cleaned = _CTRL_AND_BIDI_RE.sub("", cleaned)
    cleaned = _strip_cf_and_controls(cleaned, keep_newlines=False)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if _SECRET_LEAK_RE.search(cleaned):
        raise ValueError("Payload contains secret-like material and was rejected")
    return cleaned[:max_len]


def sanitize_multiline(value: str, max_len: int = 1000) -> str:
    cleaned = value.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _ANSI_ESCAPE_RE.sub("", cleaned)
    cleaned = _TAG_CHARS_RE.sub("", cleaned)
    cleaned = _CTRL_AND_BIDI_RE.sub("", cleaned)
    cleaned = _strip_cf_and_controls(cleaned, keep_newlines=True).strip()
    if _SECRET_LEAK_RE.search(cleaned):
        raise ValueError("Payload contains secret-like material and was rejected")
    return cleaned[:max_len]


def resolve_and_validate_safe_https_url(url: str, *, allow_tailscale_cgnat: bool = False) -> tuple[str, str]:
    """Validate an HTTPS URL once and return (url, pinned_ip) to eliminate DNS-rebinding TOCTOU."""
    raw = url.strip()
    if not raw:
        return "", ""
    if "\\" in raw or any(
        ch.isspace()
        or ord(ch) < 0x20
        or ord(ch) == 0x7F
        or (0x80 <= ord(ch) <= 0x9F)
        or (0xE0000 <= ord(ch) <= 0xE007F)
        or unicodedata.category(ch) == "Cf"
        for ch in raw
    ):
        raise ValueError("URL must not contain whitespace, backslash, control, or format characters")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("URL must use https:// with a valid hostname")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL must not contain embedded credentials")
    if "%" in parsed.hostname:
        raise ValueError("IPv6 zone IDs are forbidden in URLs")
    host = parsed.hostname.lower().rstrip(".")
    if "%" in host:
        raise ValueError("IPv6 zone IDs are forbidden in URLs")
    if host in ("localhost", "ip6-localhost") or host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("Loopback or local URLs are forbidden")

    tailscale_net = ipaddress.ip_network("100.64.0.0/10")

    def _check_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
            raise ValueError(f"Disallowed IP target: {ip_obj}")
        if allow_tailscale_cgnat and isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in tailscale_net:
            return str(ip_obj)
        if not ip_obj.is_global:
            raise ValueError(f"Non-global IP target is forbidden: {ip_obj}")
        return str(ip_obj)

    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL port") from exc
    if raw_port is not None and not (1 <= raw_port <= 65535):
        raise ValueError("Invalid URL port")
    port = 443 if raw_port is None else raw_port

    literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        return raw, _check_ip(literal)

    try:
        if socket.inet_ntoa(socket.inet_aton(host)) != host:
            raise ValueError("Non-canonical IPv4 host rejected")
    except OSError:
        pass

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve host {host!r}") from exc
    if not infos:
        raise ValueError(f"Cannot resolve host {host!r}")
    pinned_ip = ""
    for info in infos:
        checked = _check_ip(ipaddress.ip_address(info[4][0]))
        if not pinned_ip:
            pinned_ip = checked
    return raw, pinned_ip


def validate_public_https_url_syntax(url: str) -> str:
    """Validate public HTTPS URL syntax without DNS resolution (safe for async validators)."""
    raw = url.strip()
    if not raw:
        return ""
    if "\\" in raw or any(
        ch.isspace()
        or ord(ch) < 0x20
        or ord(ch) == 0x7F
        or (0x80 <= ord(ch) <= 0x9F)
        or (0xE0000 <= ord(ch) <= 0xE007F)
        or unicodedata.category(ch) == "Cf"
        for ch in raw
    ):
        raise ValueError("URL must not contain whitespace, backslash, control, or format characters")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("URL must use https:// with a valid hostname")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL must not contain embedded credentials")
    if "%" in parsed.hostname:
        raise ValueError("IPv6 zone IDs are forbidden in URLs")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Invalid URL port")
    host = parsed.hostname.lower().rstrip(".")
    if "%" in host or not host:
        raise ValueError("Invalid URL host")
    if host in ("localhost", "ip6-localhost") or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError("Loopback or local URLs are forbidden")
    try:
        ip_obj = ipaddress.ip_address(host)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if (
            ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or ip_obj.is_reserved
            or not ip_obj.is_global
        ):
            raise ValueError(f"Non-global IP target is forbidden: {ip_obj}")
    except ValueError as exc:
        if "Non-global" in str(exc) or "Invalid" in str(exc):
            raise
        try:
            if socket.inet_ntoa(socket.inet_aton(host)) != host:
                raise ValueError("Non-canonical IPv4 host rejected")
        except OSError:
            pass
    return raw


def validate_safe_https_url(url: str, *, allow_tailscale_cgnat: bool = False) -> str:
    """Validate an HTTPS URL rejecting credentials, loopback, link-local, metadata, multicast, and private IPs."""
    raw, _ = resolve_and_validate_safe_https_url(url, allow_tailscale_cgnat=allow_tailscale_cgnat)
    return raw


def parse_utc_iso(ts: str) -> dt.datetime:
    """Parse an ISO-8601 timestamp into timezone-aware UTC datetime."""
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            raise ValueError("timestamp must include timezone (UTC)")
        return parsed.astimezone(dt.timezone.utc)
    except OverflowError as exc:
        raise ValueError("timestamp out of range") from exc


def normalize_utc_iso(ts: str) -> str:
    return parse_utc_iso(ts).strftime("%Y-%m-%dT%H:%M:%SZ")


class _StrictBase(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ProjectItem(_StrictBase):
    id: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=240)
    stage: str = Field(default="active", max_length=80)
    approval_status: str = Field(default="", max_length=60)
    updated: str = Field(default="", max_length=32)
    objective: str = Field(default="", max_length=3000)
    source_ref: str = Field(default="", max_length=240)
    artifacts: list[str] = Field(default_factory=list, max_length=20)
    next_step: str = Field(default="", max_length=400)

    @field_validator("id", "title", "stage", "approval_status", "updated")
    @classmethod
    def _clean(cls, v: str) -> str:
        return sanitize_text(v, 240)

    @field_validator("objective")
    @classmethod
    def _clean_objective(cls, v: str) -> str:
        return sanitize_text(v, 3000)

    @field_validator("source_ref")
    @classmethod
    def _clean_source_ref(cls, v: str) -> str:
        return sanitize_text(v, 240)

    @field_validator("next_step")
    @classmethod
    def _clean_next_step(cls, v: str) -> str:
        return sanitize_text(v, 400)

    @field_validator("artifacts")
    @classmethod
    def _clean_artifacts(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for a in v[:20]:
            cleaned = sanitize_text(str(a), 180)
            if cleaned:
                out.append(cleaned)
        return out


class LocalAgentItem(_StrictBase):
    name: str = Field(min_length=1, max_length=64)
    kind: str = Field(min_length=1, max_length=40)
    state: Literal["working", "idle", "done", "blocked", "unknown"]
    workspace: str = Field(default="", max_length=80)
    pane_id: str = Field(default="", max_length=40)

    @field_validator("name", "kind", "workspace", "pane_id")
    @classmethod
    def _clean(cls, v: str) -> str:
        return sanitize_text(v, 80)

    @field_validator("name")
    @classmethod
    def _safe_name(cls, v: str) -> str:
        if not SAFE_IDENT_RE.fullmatch(v) or ".." in v:
            raise ValueError("agent name must contain only [A-Za-z0-9._-] without '..'")
        return v


class CheckpointItem(_StrictBase):
    handle: str = Field(min_length=1, max_length=120)
    project: str = Field(default="", max_length=100)
    branch: str = Field(default="", max_length=100)
    age_days: int = Field(default=0, ge=0, le=3650)
    first_step: str = Field(default="", max_length=260)

    @field_validator("handle", "project", "branch", "first_step")
    @classmethod
    def _clean(cls, v: str) -> str:
        return sanitize_text(v, 260)

    @field_validator("handle")
    @classmethod
    def _safe_handle(cls, v: str) -> str:
        if not SAFE_IDENT_RE.fullmatch(v) or ".." in v:
            raise ValueError("checkpoint handle must contain only [A-Za-z0-9._-] without '..'")
        return v


class CommitmentItem(_StrictBase):
    id: str = Field(min_length=1, max_length=80)
    direction: Literal["owed-to-me", "owed-by-me"]
    counterparty: str = Field(default="", max_length=120)
    summary: str = Field(min_length=1, max_length=240)
    due: str = Field(default="", max_length=32)
    age_days: int = Field(default=0, ge=0, le=3650)
    status: str = Field(default="open", max_length=40)

    @field_validator("id", "counterparty", "summary", "due", "status")
    @classmethod
    def _clean(cls, v: str) -> str:
        return sanitize_text(v, 240)


class RenewalItem(_StrictBase):
    item: str = Field(min_length=1, max_length=180)
    due: str = Field(min_length=1, max_length=32)
    days_left: int = Field(ge=-3650, le=3650)

    @field_validator("item", "due")
    @classmethod
    def _clean(cls, v: str) -> str:
        return sanitize_text(v, 180)


class GitPulseItem(_StrictBase):
    repo: str = Field(min_length=1, max_length=120)
    branch: str = Field(min_length=1, max_length=120)
    dirty_count: int = Field(default=0, ge=0, le=100000)
    head_sha: str = Field(default="", max_length=64)

    @field_validator("repo", "branch", "head_sha")
    @classmethod
    def _clean(cls, v: str) -> str:
        return sanitize_text(v, 120)


class PendingPinItem(_StrictBase):
    id: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=240)
    detail: str = Field(default="", max_length=260)
    session_ref: str = Field(default="", max_length=120)

    @field_validator("id", "title", "detail", "session_ref")
    @classmethod
    def _clean(cls, v: str) -> str:
        return sanitize_text(v, 260)


class HostSnapshotIn(_StrictBase):
    host_id: str = Field(min_length=2, max_length=48)
    sequence_no: int = Field(ge=1, le=10**12)
    collected_at: str = Field(min_length=10, max_length=40)
    projects: list[ProjectItem] = Field(default_factory=list, max_length=100)
    local_agents: list[LocalAgentItem] = Field(default_factory=list, max_length=100)
    checkpoints: list[CheckpointItem] = Field(default_factory=list, max_length=100)
    commitments: list[CommitmentItem] = Field(default_factory=list, max_length=100)
    renewals: list[RenewalItem] = Field(default_factory=list, max_length=100)
    git_pulse: list[GitPulseItem] = Field(default_factory=list, max_length=100)
    pending_pins: list[PendingPinItem] = Field(default_factory=list, max_length=100)

    @field_validator("host_id")
    @classmethod
    def _check_host_id(cls, v: str) -> str:
        if not HOST_ID_RE.fullmatch(v):
            raise ValueError("host_id must match ^[a-z0-9][a-z0-9_-]{1,47}$")
        return v

    @model_validator(mode="after")
    def _check_and_normalize_ts(self) -> "HostSnapshotIn":
        self.collected_at = normalize_utc_iso(self.collected_at)
        return self


class ContentPushItem(_StrictBase):
    kind: ContentKind
    title: str = Field(min_length=1, max_length=200)
    external_id: str = Field(default="", max_length=120)
    category: str = Field(default="", max_length=48)
    excerpt: str = Field(default="", max_length=600)
    body: str = Field(default="", max_length=4000)
    why_it_matters: str = Field(default="", max_length=600)
    source_name: str = Field(default="", max_length=80)
    source_url: str = Field(default="", max_length=2048)
    published_at: str = Field(default="", max_length=40)

    @field_validator("title", "category", "excerpt", "why_it_matters", "source_name")
    @classmethod
    def _clean_short(cls, v: str) -> str:
        return sanitize_text(v, 600)

    @field_validator("external_id")
    @classmethod
    def _clean_ext_id(cls, v: str) -> str:
        cleaned = sanitize_text(v, 120)
        if cleaned and (not SAFE_IDENT_RE.fullmatch(cleaned) or ".." in cleaned):
            raise ValueError("external_id must contain only [A-Za-z0-9._-] without '..'")
        return cleaned

    @field_validator("body")
    @classmethod
    def _clean_body(cls, v: str) -> str:
        return sanitize_multiline(v, 4000)

    @field_validator("source_url")
    @classmethod
    def _check_source_url(cls, v: str) -> str:
        cleaned = sanitize_text(v, 2048)
        if not cleaned:
            return ""
        return validate_public_https_url_syntax(cleaned)

    @field_validator("published_at")
    @classmethod
    def _check_published_at(cls, v: str) -> str:
        cleaned = sanitize_text(v, 40)
        if not cleaned:
            return ""
        if DATE_ONLY_RE.fullmatch(cleaned):
            dt.date.fromisoformat(cleaned)
            return f"{cleaned}T00:00:00Z"
        return normalize_utc_iso(cleaned)


class ContentPushBatchIn(_StrictBase):
    host_id: str = Field(min_length=2, max_length=48)
    items: list[ContentPushItem] = Field(min_length=1, max_length=50)

    @field_validator("host_id")
    @classmethod
    def _check_host_id(cls, v: str) -> str:
        if not HOST_ID_RE.fullmatch(v):
            raise ValueError("host_id must match ^[a-z0-9][a-z0-9_-]{1,47}$")
        return v


class FeedSourceCreateIn(_StrictBase):
    name: str = Field(min_length=1, max_length=80)
    url: str = Field(min_length=8, max_length=2048)
    kind: ContentKind = "news"
    category: str = Field(default="", max_length=48)

    @field_validator("name", "category")
    @classmethod
    def _clean(cls, v: str) -> str:
        return sanitize_text(v, 80)

    @field_validator("url")
    @classmethod
    def _check_url(cls, v: str) -> str:
        cleaned = sanitize_text(v, 2048)
        return validate_safe_https_url(cleaned, allow_tailscale_cgnat=False)


class TodoCreateIn(_StrictBase):
    title: str = Field(min_length=1, max_length=240)
    notes: str = Field(default="", max_length=1000)
    priority: Literal["low", "normal", "high"] = "normal"
    due_at: str = Field(default="", max_length=32)
    workspace: str = Field(default="", max_length=32)
    source_host: str = Field(default="", max_length=48)
    source_session: str = Field(default="", max_length=120)
    recurrence_rule: RecurrenceRule = ""
    recurrence_interval: int = Field(default=1, ge=1, le=365)

    @model_validator(mode="after")
    def _normalize_recurrence(self) -> "TodoCreateIn":
        if self.recurrence_rule != "custom_days":
            self.recurrence_interval = 1
        return self

    @field_validator("title", "workspace", "source_host", "source_session")
    @classmethod
    def _clean(cls, v: str) -> str:
        return sanitize_text(v, 240)

    @field_validator("due_at")
    @classmethod
    def _check_due(cls, v: str) -> str:
        val = sanitize_text(v, 32)
        if not val:
            return ""
        m = DMY_DATE_RE.fullmatch(val)
        if m:
            dd, mm, yyyy = int(m.group(1)), int(m.group(3)), int(m.group(4))
            return dt.date(yyyy, mm, dd).isoformat()
        if DATE_ONLY_RE.fullmatch(val):
            dt.date.fromisoformat(val)
            return val
        return normalize_utc_iso(val)

    @field_validator("notes")
    @classmethod
    def _clean_notes(cls, v: str) -> str:
        return sanitize_multiline(v, 1000)


class HostEnrollIn(_StrictBase):
    host_id: str = Field(min_length=2, max_length=48)
    display_name: str = Field(min_length=1, max_length=80)
    host_class: Literal["always_on", "intermittent"] = "intermittent"
    capabilities: list[HostCapability] = Field(
        default_factory=lambda: ["agents", "git", "checkpoints"]
    )
    refresh_url: str = Field(default="", max_length=240)
    heartbeat_ttl_minutes: int = Field(default=60, ge=5, le=10080)

    @field_validator("host_id")
    @classmethod
    def _check_host_id(cls, v: str) -> str:
        if not HOST_ID_RE.fullmatch(v):
            raise ValueError("host_id must match ^[a-z0-9][a-z0-9_-]{1,47}$")
        return v

    @field_validator("display_name")
    @classmethod
    def _clean(cls, v: str) -> str:
        return sanitize_text(v, 80)

    @field_validator("refresh_url")
    @classmethod
    def _check_refresh_url(cls, v: str) -> str:
        val = sanitize_text(v, 240)
        if not val:
            return ""
        return validate_safe_https_url(val, allow_tailscale_cgnat=True)
