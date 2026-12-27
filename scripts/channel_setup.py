#!/usr/bin/env python3
"""Automated interactive setup wizard for Ops Command Center notification channels.

Zero third-party dependencies. Never accepts tokens or URLs via CLI arguments;
reads hidden from TTY via getpass (or stdin when --stdin is passed for automation).
"""

from __future__ import annotations

import argparse
import getpass
import grp
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Callable

_TG_TOKEN_RE = re.compile(r"^\d{6,15}:[A-Za-z0-9_-]{20,120}$")
_TG_CHAT_ID_RE = re.compile(r"^-?\d{1,20}$")
_SLACK_TOKEN_RE = re.compile(r"^xoxb-[A-Za-z0-9-]{20,256}$")
_SLACK_CHANNEL_RE = re.compile(r"^[CG][A-Z0-9]{8,15}$")
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")


def redact_text(text: str, secret: str) -> str:
    if not secret:
        return text
    out = text.replace(secret, "[REDACTED]")
    quoted = urllib.parse.quote(secret, safe="")
    quoted_lower_hex = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), quoted)
    out = out.replace(quoted, "[REDACTED]").replace(quoted_lower_hex, "[REDACTED]")
    return out


def validate_telegram_token(token: str) -> str:
    val = token.strip()
    if not val or any(not (0x21 <= ord(c) <= 0x7E) for c in val):
        raise ValueError("Telegram bot token must be printable ASCII with no spaces.")
    if any(c in val for c in "/?#@%\\"):
        raise ValueError("Telegram bot token contains disallowed delimiter characters.")
    if not _TG_TOKEN_RE.fullmatch(val):
        raise ValueError("Telegram bot token format invalid (expected <digits>:<token>).")
    return val


def validate_telegram_chat_id(chat_id: str) -> str:
    val = chat_id.strip()
    if not _TG_CHAT_ID_RE.fullmatch(val):
        raise ValueError("Telegram chat ID must be a numeric ID (e.g. 123456789 or -1001234567890).")
    return val


def validate_slack_token(token: str) -> str:
    val = token.strip()
    if not val or any(not (0x21 <= ord(c) <= 0x7E) for c in val):
        raise ValueError("Slack bot token must be printable ASCII with no spaces.")
    if not _SLACK_TOKEN_RE.fullmatch(val):
        raise ValueError("Slack Bot User OAuth Token must start with xoxb-.")
    return val


def validate_slack_channel(channel_id: str) -> str:
    val = channel_id.strip().upper()
    if not _SLACK_CHANNEL_RE.fullmatch(val):
        raise ValueError("Slack channel ID must start with C or G followed by 8-15 uppercase alphanumeric characters.")
    return val


def resolve_public_https(raw_url: str) -> tuple[str, str]:
    url = raw_url.strip()
    if "\\" in url or not url or any(ord(c) < 0x21 or ord(c) > 0x7E for c in url):
        raise ValueError("Webhook URL must be printable ASCII HTTPS without spaces or backslashes.")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Webhook URL must use https:// with a valid hostname.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Webhook URL must not contain embedded credentials.")
    if "%" in parsed.hostname:
        raise ValueError("Webhook URL must not contain IPv6 zone IDs.")
    host = parsed.hostname.lower().rstrip(".")
    if "%" in host:
        raise ValueError("Webhook URL must not contain IPv6 zone IDs.")
    if host in ("localhost", "ip6-localhost") or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError("Webhook URL must not target local/internal hosts.")

    def _check_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if (
            ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_private
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or ip_obj.is_reserved
            or not ip_obj.is_global
        ):
            raise ValueError("Webhook URL resolves to a disallowed non-public IP address.")
        return str(ip_obj)

    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL port.") from exc
    if raw_port is not None and not (1 <= raw_port <= 65535):
        raise ValueError("Invalid URL port.")
    port = 443 if raw_port is None else raw_port

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        return url, _check_ip(literal)

    try:
        if socket.inet_ntoa(socket.inet_aton(host)) != host:
            raise ValueError("Non-canonical IPv4 host rejected.")
    except OSError:
        pass

    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("Cannot resolve webhook hostname.")
    pinned_ip = ""
    for info in infos:
        checked = _check_ip(ipaddress.ip_address(info[4][0]))
        if not pinned_ip:
            pinned_ip = checked
    return url, pinned_ip


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, orig_host: str, pinned_ip: str, port: int = 443, timeout: float = 10.0) -> None:
        super().__init__(orig_host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._orig_host = orig_host
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._orig_host)


def https_request_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    safe_url, pinned_ip = resolve_public_https(url)
    parsed = urllib.parse.urlparse(safe_url)
    host = parsed.hostname or ""
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    req_headers = {"Host": f"{host}:{port}" if port != 443 else host, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    body: bytes | None = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json; charset=utf-8"
    conn = _PinnedHTTPSConnection(host, pinned_ip, port=port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise ValueError("Refused unexpected HTTP redirect.")
        raw = resp.read(256 * 1024)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            data = {}
        return resp.status, data if isinstance(data, dict) else {}
    finally:
        conn.close()


def _atomic_write_file(path: Path, content: str, *, mode: int = 0o600, group: str = "") -> None:
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError(f"Refusing symlink path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        if group and os.geteuid() == 0:
            gid = grp.getgrnam(group).gr_gid
            os.chown(tmp_name, 0, gid)
            os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def upsert_env_vars(env_path: Path, updates: dict[str, str]) -> None:
    """Atomically upsert KEY=VALUE entries in .env (0600, O_NOFOLLOW, no duplicate keys)."""
    for k, v in updates.items():
        if not _ENV_KEY_RE.fullmatch(k):
            raise ValueError(f"Invalid env key: {k}")
        if "\n" in v or "\r" in v:
            raise ValueError(f"Env value for {k} must not contain newlines")
    existing_lines: list[str] = []
    if env_path.exists():
        if env_path.is_symlink():
            raise ValueError(f"Refusing symlinked env file: {env_path}")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(env_path), flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("Env path is not a regular file")
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                existing_lines = fh.read(256 * 1024).decode("utf-8").splitlines()
        finally:
            if fd >= 0:
                os.close(fd)

    keys = tuple(f"{k}=" for k in updates)
    kept = [ln for ln in existing_lines if not ln.lstrip().startswith(keys)]
    for k, v in updates.items():
        kept.append(f"{k}={v}")
    _atomic_write_file(env_path, "\n".join(kept) + "\n", mode=0o600)


def write_key_secret(key_dir: Path, filename: str, value: str, *, group: str = "") -> Path:
    mode = 0o640 if (group and os.geteuid() == 0) else 0o600
    dest = key_dir / filename
    _atomic_write_file(dest, value.strip() + "\n", mode=mode, group=group)
    return dest


def extract_telegram_chat_ids(updates_payload: dict[str, Any]) -> list[tuple[str, str]]:
    """Return deduplicated (chat_id, label) pairs from Telegram getUpdates JSON."""
    seen: set[str] = set()
    found: list[tuple[str, str]] = []
    for upd in updates_payload.get("result", []) if isinstance(updates_payload.get("result"), list) else []:
        if not isinstance(upd, dict):
            continue
        for val in upd.values():
            if not isinstance(val, dict):
                continue
            chat = val.get("chat")
            if not isinstance(chat, dict) or "id" not in chat:
                continue
            cid = str(chat["id"])
            if not _TG_CHAT_ID_RE.fullmatch(cid) or cid in seen:
                continue
            seen.add(cid)
            label = str(chat.get("title") or chat.get("username") or chat.get("first_name") or chat.get("type") or "chat")
            found.append((cid, label[:48]))
    return found


def extract_slack_channels(list_payload: dict[str, Any]) -> list[tuple[str, str, bool]]:
    """Return (id, name, is_member) sorted with joined channels first."""
    out: list[tuple[str, str, bool]] = []
    for ch in list_payload.get("channels", []) if isinstance(list_payload.get("channels"), list) else []:
        if not isinstance(ch, dict):
            continue
        cid = str(ch.get("id") or "")
        name = str(ch.get("name") or cid)[:60]
        is_member = bool(ch.get("is_member"))
        if _SLACK_CHANNEL_RE.fullmatch(cid):
            out.append((cid, name, is_member))
    out.sort(key=lambda item: (not item[2], item[1].lower()))
    return out


def setup_telegram(
    *,
    env_path: Path,
    key_dir: Path,
    group: str = "",
    stdin_mode: bool = False,
    http_fn: Callable[..., tuple[int, dict[str, Any]]] = https_request_json,
    input_fn: Callable[[str], str] = input,
    secret_fn: Callable[[str], str] = getpass.getpass,
    print_fn: Callable[[str], None] = print,
) -> dict[str, Any]:
    print_fn("\n=== Telegram Automated Setup (1-Way Daily Digests) ===")
    if not stdin_mode:
        print_fn("1. Open Telegram and message the verified @BotFather -> /newbot")
        print_fn("2. Copy the HTTP API token it gives you.")
    raw_token = sys.stdin.readline() if stdin_mode else secret_fn("Paste Telegram bot token (input hidden): ")
    token = validate_telegram_token(raw_token)

    try:
        st, me = http_fn("GET", f"https://api.telegram.org/bot{token}/getMe")
    except Exception as exc:
        raise ValueError(f"Telegram getMe failed: {redact_text(type(exc).__name__, token)}") from exc
    if st != 200 or not me.get("ok") or not isinstance(me.get("result"), dict):
        raise ValueError("Telegram rejected the bot token (getMe returned error).")
    bot_user = str(me["result"].get("username") or "your_bot")
    print_fn(f"Verified bot: @{bot_user} (https://t.me/{bot_user})")

    chat_id = ""
    if not stdin_mode:
        print_fn(f"3. Open https://t.me/{bot_user} in Telegram and send /start or 'hi' (or add it to a group).")
        input_fn("Press Enter once you have sent a message to detect your Chat ID...")
    for _attempt in range(2):
        try:
            u_st, updates = http_fn("GET", f"https://api.telegram.org/bot{token}/getUpdates")
        except Exception as exc:
            raise ValueError(f"Telegram getUpdates failed: {redact_text(type(exc).__name__, token)}") from exc
        if u_st == 200 and updates.get("ok"):
            candidates = extract_telegram_chat_ids(updates)
            if candidates:
                if len(candidates) == 1 or stdin_mode:
                    chat_id = candidates[0][0]
                    print_fn(f"Auto-detected Chat ID: {chat_id} ({candidates[0][1]})")
                else:
                    print_fn("Detected chats:")
                    for idx, (cid, lbl) in enumerate(candidates, 1):
                        print_fn(f"  [{idx}] {cid} ({lbl})")
                    pick = input_fn("Select number [1]: ").strip() or "1"
                    pos = int(pick) - 1 if pick.isdigit() else 0
                    chat_id = candidates[pos][0] if 0 <= pos < len(candidates) else candidates[0][0]
                break
        if stdin_mode:
            break
        retry = input_fn("No messages detected yet. Press 'r' to retry or enter Chat ID manually: ").strip()
        if retry.lower() != "r":
            if retry:
                chat_id = validate_telegram_chat_id(retry)
            break

    if not chat_id:
        if stdin_mode:
            raise ValueError("Could not auto-detect Telegram Chat ID from getUpdates.")
        chat_id = validate_telegram_chat_id(input_fn("Enter numeric Telegram Chat ID: "))

    write_key_secret(key_dir, "telegram__bot.key", token, group=group)
    upsert_env_vars(env_path, {"OCC_TELEGRAM_ALLOWED_CHAT_IDS": chat_id})
    print_fn(f"Saved Telegram token to {key_dir / 'telegram__bot.key'} and Chat ID to {env_path}.")

    test_sent = False
    if not stdin_mode:
        ans = input_fn("Send a test message to Telegram now? [Y/n]: ").strip().lower()
        if ans in ("", "y", "yes"):
            t_st, t_res = http_fn(
                "POST",
                f"https://api.telegram.org/bot{token}/sendMessage",
                payload={"chat_id": chat_id, "text": "Ops Command Center: Telegram test ping succeeded!"},
            )
            test_sent = t_st == 200 and bool(t_res.get("ok"))
            print_fn("Test message sent!" if test_sent else "Test message failed — verify you started the bot.")
    return {"channel": "telegram", "bot": bot_user, "chat_id": chat_id, "test_sent": test_sent}


def setup_slack(
    *,
    env_path: Path,
    key_dir: Path,
    group: str = "",
    stdin_mode: bool = False,
    http_fn: Callable[..., tuple[int, dict[str, Any]]] = https_request_json,
    input_fn: Callable[[str], str] = input,
    secret_fn: Callable[[str], str] = getpass.getpass,
    print_fn: Callable[[str], None] = print,
) -> dict[str, Any]:
    print_fn("\n=== Slack Automated Setup (1-Way Daily Digests) ===")
    if not stdin_mode:
        print_fn("1. Go to https://api.slack.com/apps -> Create New App -> From an app manifest.")
        print_fn("2. Paste deploy/slack-app-manifest.yaml (scopes: chat:write, channels:read, groups:read).")
        print_fn("3. Install the app to your workspace, invite it to your channel, and copy the Bot User OAuth Token (xoxb-...).")
    raw_token = sys.stdin.readline() if stdin_mode else secret_fn("Paste Slack Bot User OAuth Token (input hidden): ")
    token = validate_slack_token(raw_token)
    auth_hdr = {"Authorization": f"Bearer {token}"}

    try:
        st, auth = http_fn("POST", "https://slack.com/api/auth.test", headers=auth_hdr)
    except Exception as exc:
        raise ValueError(f"Slack auth.test failed: {redact_text(type(exc).__name__, token)}") from exc
    if st != 200 or not auth.get("ok"):
        raise ValueError("Slack rejected the bot token (auth.test returned error).")
    team_name = str(auth.get("team") or "workspace")
    bot_name = str(auth.get("user") or "bot")
    print_fn(f"Verified Slack workspace: {team_name} (bot: @{bot_name})")

    channel_id = ""
    try:
        l_st, listed = http_fn(
            "GET",
            "https://slack.com/api/conversations.list?types=public_channel,private_channel&exclude_archived=true&limit=200",
            headers=auth_hdr,
        )
        if l_st == 200 and listed.get("ok"):
            channels = extract_slack_channels(listed)
            if channels:
                if stdin_mode:
                    channel_id = channels[0][0]
                    print_fn(f"Auto-selected Slack channel: #{channels[0][1]} ({channel_id})")
                else:
                    print_fn("Available channels (joined marked with *):")
                    for idx, (cid, cname, member) in enumerate(channels[:20], 1):
                        mark = "*" if member else " "
                        print_fn(f"  [{idx}]{mark} #{cname} ({cid})")
                    pick = input_fn("Select number or paste a Channel ID [1]: ").strip() or "1"
                    if pick.isdigit() and 1 <= int(pick) <= len(channels[:20]):
                        channel_id = channels[int(pick) - 1][0]
                    else:
                        channel_id = validate_slack_channel(pick)
        elif listed.get("error") == "missing_scope":
            print_fn("Note: Bot lacks channels:read/groups:read scope; enter the Channel ID manually.")
    except Exception:
        print_fn("Note: Could not list Slack channels automatically; enter the Channel ID manually.")

    if not channel_id:
        if stdin_mode:
            raise ValueError("Could not auto-detect Slack Channel ID.")
        channel_id = validate_slack_channel(input_fn("Enter Slack Channel ID (e.g. C0123456789): "))

    write_key_secret(key_dir, "slack__bot.key", token, group=group)
    upsert_env_vars(env_path, {"OCC_SLACK_DEFAULT_CHANNEL": channel_id})
    print_fn(f"Saved Slack token to {key_dir / 'slack__bot.key'} and channel {channel_id} to {env_path}.")

    test_sent = False
    if not stdin_mode:
        ans = input_fn("Send a test message to Slack now? [Y/n]: ").strip().lower()
        if ans in ("", "y", "yes"):
            p_st, p_res = http_fn(
                "POST",
                "https://slack.com/api/chat.postMessage",
                headers=auth_hdr,
                payload={"channel": channel_id, "text": "Ops Command Center: Slack test ping succeeded!"},
            )
            test_sent = p_st == 200 and bool(p_res.get("ok"))
            print_fn("Test message sent!" if test_sent else "Test message failed — verify the bot is invited to that channel.")
    return {"channel": "slack", "team": team_name, "channel_id": channel_id, "test_sent": test_sent}


def setup_alerts(
    *,
    key_dir: Path,
    group: str = "",
    stdin_mode: bool = False,
    http_fn: Callable[..., tuple[int, dict[str, Any]]] = https_request_json,
    input_fn: Callable[[str], str] = input,
    secret_fn: Callable[[str], str] = getpass.getpass,
    print_fn: Callable[[str], None] = print,
) -> dict[str, Any]:
    print_fn("\n=== Alerts Webhook Setup ===")
    raw_url = sys.stdin.readline() if stdin_mode else secret_fn("Paste HTTPS alerts webhook URL (input hidden): ")
    safe_url, _ = resolve_public_https(raw_url)
    write_key_secret(key_dir, "alerts__webhook.url", safe_url, group=group)
    print_fn(f"Saved alerts webhook URL to {key_dir / 'alerts__webhook.url'}.")

    test_sent = False
    if not stdin_mode:
        ans = input_fn("Send a test alert ping now? [Y/n]: ").strip().lower()
        if ans in ("", "y", "yes"):
            a_st, _ = http_fn(
                "POST",
                safe_url,
                payload={"text": "[Ops Command Center] alerts test ping succeeded!"},
            )
            test_sent = 200 <= a_st < 300
            print_fn("Test alert sent!" if test_sent else f"Test alert returned HTTP {a_st}.")
    return {"channel": "alerts", "test_sent": test_sent}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Automated channel setup wizard for Ops Command Center.")
    parser.add_argument("target", choices=("telegram", "slack", "alerts", "all", "menu"))
    parser.add_argument("--env-file", default=".env")
    parser.add_argument("--key-dir", default="data/keyproxy")
    parser.add_argument("--group", default="")
    parser.add_argument("--stdin", action="store_true", help="Read secret from stdin instead of TTY getpass.")
    args = parser.parse_args(argv)

    env_path = Path(args.env_file)
    key_dir = Path(args.key_dir)
    target = args.target

    if target == "menu":
        print("\nConfigure notification channels for automated daily digests:")
        print("  [1] Telegram (guided BotFather + auto Chat ID detection)")
        print("  [2] Slack (app manifest + auto channel lookup)")
        print("  [3] Both Telegram and Slack")
        print("  [4] Skip for now (run ./setup.sh channels anytime)")
        choice = input("Choose [1-4] (default 4): ").strip() or "4"
        if choice == "1":
            target = "telegram"
        elif choice == "2":
            target = "slack"
        elif choice == "3":
            target = "all"
        else:
            print("Skipped channel setup. You can run ./setup.sh channels later.")
            return 0

    try:
        if target in ("telegram", "all"):
            setup_telegram(env_path=env_path, key_dir=key_dir, group=args.group, stdin_mode=args.stdin)
        if target in ("slack", "all"):
            setup_slack(env_path=env_path, key_dir=key_dir, group=args.group, stdin_mode=args.stdin)
        if target == "alerts":
            setup_alerts(key_dir=key_dir, group=args.group, stdin_mode=args.stdin)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
