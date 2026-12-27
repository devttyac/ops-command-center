#!/usr/bin/env python3
"""Local terminal helper (`occ_cli.py`) for pinning session items and pushing content via REST API."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import json
import os
import re
import secrets
import stat
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_pins_safe(pins_file: Path) -> list[dict]:
    if not pins_file.exists():
        return []
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(pins_file), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular pins file: {pins_file}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(256 * 1024).decode("utf-8")
    finally:
        if fd >= 0:
            os.close(fd)
    loaded = json.loads(raw)
    if not isinstance(loaded, list):
        raise ValueError("pins.json must be a JSON array")
    return loaded


_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])"
)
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


def _clean_pin_text(value: str, max_len: int) -> str:
    raw = _ANSI_ESCAPE_RE.sub("", str(value or ""))
    out: list[str] = []
    for ch in raw:
        code = ord(ch)
        if 0xE0000 <= code <= 0xE007F or code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F:
            if ch in ("\t", "\r", "\n"):
                out.append(" ")
            continue
        if code in (0x0085, 0x2028, 0x2029):
            out.append(" ")
            continue
        if unicodedata.category(ch) == "Cf":
            continue
        out.append(ch)
    cleaned = re.sub(r"\s+", " ", "".join(out)).strip()
    if _SECRET_LEAK_RE.search(cleaned):
        raise ValueError("Refusing secret-like input in pin")
    return cleaned[:max_len]


def _add_local_pin(pins_file: Path, title: str, detail: str, session_ref: str) -> dict:
    clean_title = _clean_pin_text(title, 240)
    clean_detail = _clean_pin_text(detail, 260)
    clean_session_ref = _clean_pin_text(session_ref, 120)
    if not clean_title:
        raise ValueError("Pin title cannot be empty")
    if pins_file.is_symlink() or pins_file.parent.is_symlink():
        raise ValueError(f"Refusing symlinked pins path: {pins_file}")
    created_parent = not pins_file.parent.exists()
    pins_file.parent.mkdir(parents=True, exist_ok=True)
    if created_parent:
        os.chmod(pins_file.parent, 0o700)
    lock_path = pins_file.parent / f".{pins_file.name}.lock"
    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    if not stat.S_ISREG(os.fstat(lock_fd).st_mode):
        os.close(lock_fd)
        raise ValueError(f"Refusing non-regular lock file: {lock_path}")
    with os.fdopen(lock_fd, "a+", encoding="utf-8") as lock_fh:
        os.fchmod(lock_fh.fileno(), 0o600)
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            pins = _read_pins_safe(pins_file)
            stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M%S%f")
            item = {
                "id": f"pin-{stamp}-{secrets.token_hex(3)}",
                "title": clean_title,
                "detail": clean_detail,
                "session_ref": clean_session_ref,
            }
            pins.append(item)
            fd, tmp_name = tempfile.mkstemp(prefix=".pins-", dir=str(pins_file.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(pins[-100:], fh, indent=2)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.chmod(tmp_name, 0o600)
                os.replace(tmp_name, pins_file)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
    return item


def _push_content(args: argparse.Namespace) -> int:
    hub_url = (args.hub_url or os.environ.get("OCC_HUB_URL") or "").strip().rstrip("/")
    host_id = (args.host_id or os.environ.get("OCC_HOST_ID") or "").strip()
    api_key = os.environ.get("OCC_HOST_API_KEY", "").strip()
    if not hub_url or not host_id or not api_key:
        raise SystemExit("Set OCC_HUB_URL, OCC_HOST_ID, and OCC_HOST_API_KEY environment variables.")
    if "\\" in hub_url or any(
        ch.isspace()
        or ord(ch) < 0x20
        or ord(ch) == 0x7F
        or (0x80 <= ord(ch) <= 0x9F)
        or (0xE0000 <= ord(ch) <= 0xE007F)
        or unicodedata.category(ch) == "Cf"
        for ch in hub_url
    ):
        raise SystemExit("OCC_HUB_URL must not contain whitespace, backslash, control, or format characters.")
    if "?" in hub_url or "#" in hub_url:
        raise SystemExit("OCC_HUB_URL must not contain query or fragment.")
    parsed = urllib.parse.urlparse(hub_url)
    try:
        hub_port = parsed.port
    except ValueError as exc:
        raise SystemExit("OCC_HUB_URL contains an invalid port.") from exc
    if hub_port is not None and not (1 <= hub_port <= 65535):
        raise SystemExit("OCC_HUB_URL contains an invalid port.")
    if not parsed.hostname or "%" in parsed.hostname:
        raise SystemExit("OCC_HUB_URL must include a valid hostname without IPv6 zone IDs.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SystemExit("OCC_HUB_URL must not contain embedded credentials.")
    is_loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme != "https" and not (args.allow_insecure_loopback and is_loopback and parsed.scheme == "http"):
        raise SystemExit("OCC_HUB_URL must use https:// (or pass --allow-insecure-loopback for localhost).")
    body_text = args.body
    if args.body_file:
        p = Path(args.body_file)
        if p.is_symlink() or not p.is_file():
            raise SystemExit("Invalid --body-file")
        body_text = p.read_text(encoding="utf-8")[:4000]
    payload = {
        "host_id": host_id,
        "items": [
            {
                "kind": args.kind,
                "title": args.title,
                "category": args.category,
                "excerpt": args.excerpt,
                "body": body_text,
                "why_it_matters": args.why,
                "source_name": args.source_name,
                "source_url": args.source_url,
            }
        ],
    }
    req = urllib.request.Request(
        f"{hub_url}/api/v1/content",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    try:
        with opener.open(req, timeout=10) as resp:
            print(resp.read(4096).decode("utf-8", errors="replace"))
            return 0
    except urllib.error.HTTPError as exc:
        print(exc.read(4096).decode("utf-8", errors="replace"))
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ops Command Center local CLI helper.")
    parser.add_argument(
        "--pins-file",
        default=os.environ.get("OCC_PINS_FILE", str(Path.home() / ".config/ops-cc/pins.json")),
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pin = sub.add_parser("pin-session", help="Pin a pending session item locally for next host push")
    p_pin.add_argument("title", help="Short actionable summary")
    p_pin.add_argument("--detail", default="", help="Optional context")
    p_pin.add_argument("--session-ref", default="", help="Optional resume note or session handle")

    sub.add_parser("list-pins", help="List locally pinned session items")

    p_push = sub.add_parser("push-content", help="Push a news, concept, briefing, or inbox item via /api/v1/content")
    p_push.add_argument("--kind", choices=("news", "concept", "briefing", "inbox"), required=True)
    p_push.add_argument("--title", required=True)
    p_push.add_argument("--category", default="")
    p_push.add_argument("--excerpt", default="")
    p_push.add_argument("--body", default="")
    p_push.add_argument("--body-file", default="")
    p_push.add_argument("--why", default="")
    p_push.add_argument("--source-name", default="")
    p_push.add_argument("--source-url", default="")
    p_push.add_argument("--hub-url", default="")
    p_push.add_argument("--host-id", default="")
    p_push.add_argument("--allow-insecure-loopback", action="store_true")

    args = parser.parse_args(argv)
    pins_path = Path(args.pins_file).expanduser()
    if args.cmd == "pin-session":
        item = _add_local_pin(pins_path, args.title, args.detail, args.session_ref)
        print(json.dumps(item, indent=2))
        return 0
    if args.cmd == "list-pins":
        print(json.dumps(_read_pins_safe(pins_path), indent=2))
        return 0
    if args.cmd == "push-content":
        return _push_content(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
