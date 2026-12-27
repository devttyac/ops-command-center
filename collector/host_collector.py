#!/usr/bin/env python3
"""Hardened stdlib-only host snapshot collector for Ops Command Center."""

from __future__ import annotations

import datetime as dt
import fcntl
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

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


def _clean_text(value: Any, max_len: int | None) -> str:
    """Strip ANSI escapes, Unicode Cf/bidi/Tag-block formatters, and ASCII/C1 control chars."""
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
    return cleaned if max_len is None else cleaned[:max_len]


def _redact_clean_checked(value: Any, max_len: int, default: str = "") -> tuple[str, bool]:
    # Scan raw un-truncated text first, sanitize without truncating, re-scan as defense-in-depth, then truncate.
    raw_str = str(value or "")
    had_secret = bool(_SECRET_LEAK_RE.search(raw_str))
    raw_redacted = _SECRET_LEAK_RE.sub("[REDACTED]", raw_str)
    sanitized = _clean_text(raw_redacted, None)
    if _SECRET_LEAK_RE.search(sanitized):
        had_secret = True
    cleaned = _SECRET_LEAK_RE.sub("[REDACTED]", sanitized)[:max_len].strip()
    return (cleaned if cleaned else default), had_secret


def _redact_clean(value: Any, max_len: int, default: str = "") -> str:
    cleaned, _ = _redact_clean_checked(value, max_len, default)
    return cleaned


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _read_text_nofollow(path: Path, max_bytes: int = 512 * 1024) -> str | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read(max_bytes).decode("utf-8", errors="replace")
    finally:
        if fd >= 0:
            os.close(fd)


def _atomic_write_private(path: Path, content: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _run_json_cmd(args: list[str], timeout: int = 5) -> Any | None:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def collect_local_agents() -> list[dict[str, Any]]:
    """Optionally query an operator-configured local agent list command (absolute non-symlink binary, no shell)."""
    raw_cmd = os.environ.get("OCC_AGENT_LIST_CMD", "").strip()
    if not raw_cmd:
        return []
    try:
        argv = shlex.split(raw_cmd)
    except ValueError:
        return []
    if not argv or not os.path.isabs(argv[0]):
        return []
    exe = Path(argv[0])
    if exe.is_symlink() or not exe.is_file():
        return []
    data = _run_json_cmd([str(exe), *argv[1:]])
    if not isinstance(data, dict):
        return []
    res = data.get("result") if isinstance(data.get("result"), dict) else data
    raw_agents = res.get("agents") if isinstance(res, dict) else None
    if not isinstance(raw_agents, list):
        return []
    allowed_states = {"working", "idle", "done", "blocked", "unknown"}
    out: list[dict[str, Any]] = []
    for ag in raw_agents[:100]:
        if not isinstance(ag, dict):
            continue
        state = str(ag.get("state", "unknown")).lower()
        if state not in allowed_states:
            state = "unknown"
        raw_name = _redact_clean(ag.get("name"), 64)
        name = re.sub(r"[^A-Za-z0-9._-]", "", raw_name)
        if not name or ".." in name or raw_name == "[REDACTED]":
            continue
        out.append(
            {
                "name": name[:64],
                "kind": _redact_clean(ag.get("kind"), 40, default="agent"),
                "state": state,
                "workspace": _redact_clean(ag.get("workspace_id", ag.get("workspace", "")), 80),
                "pane_id": _redact_clean(ag.get("pane_id", ""), 40),
            }
        )
    return out


def collect_git_pulse(repo_paths: list[Path]) -> list[dict[str, Any]]:
    git_bin = shutil.which("git")
    if not git_bin:
        return []
    safe_git = [
        git_bin,
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.pager=cat",
        "-c",
        "diff.external=",
    ]
    git_env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "LC_ALL") if k in os.environ}
    git_env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    out: list[dict[str, Any]] = []
    for repo in repo_paths:
        if repo.is_symlink() or (repo / ".git").is_symlink() or not (repo / ".git").exists():
            continue
        try:
            branch_p = subprocess.run(
                [*safe_git, "-C", str(repo), "rev-parse", "--abbrev-ref", "HEAD"],
                capture_output=True, text=True, timeout=5, check=False, env=git_env,
            )
            sha_p = subprocess.run(
                [*safe_git, "-C", str(repo), "rev-parse", "--short=12", "HEAD"],
                capture_output=True, text=True, timeout=5, check=False, env=git_env,
            )
            status_p = subprocess.run(
                [*safe_git, "-C", str(repo), "--no-optional-locks", "status", "--porcelain"],
                capture_output=True, text=True, timeout=5, check=False, env=git_env,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        dirty = len([ln for ln in status_p.stdout.splitlines() if ln.strip()]) if status_p.returncode == 0 else 0
        out.append(
            {
                "repo": _redact_clean(repo.name, 120, default="repo"),
                "branch": _redact_clean(branch_p.stdout.strip() or "unknown", 120, default="unknown"),
                "dirty_count": dirty,
                "head_sha": _redact_clean(sha_p.stdout.strip(), 64),
            }
        )
    return out


def collect_projects_file(projects_file: Path | None) -> list[dict[str, Any]]:
    """Read optional generic JSON list of project items (O_NOFOLLOW, 512 KiB cap, secret-redacted)."""
    if not projects_file:
        return []
    raw_text = _read_text_nofollow(projects_file, max_bytes=512 * 1024)
    if not raw_text:
        return []
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []
    out: list[dict[str, Any]] = []
    for raw in data[:100]:
        if not isinstance(raw, dict):
            continue
        title = _redact_clean(raw.get("title"), 240)
        pid = _redact_clean(raw.get("id") or re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-"), 120)
        if not title or not pid:
            continue
        artifacts_raw = raw.get("artifacts") if isinstance(raw.get("artifacts"), list) else []
        artifacts = [_redact_clean(a, 180) for a in artifacts_raw[:20] if _redact_clean(a, 180)]
        entry = {
            "id": pid,
            "title": title,
            "stage": _redact_clean(raw.get("stage"), 80, default="active"),
            "approval_status": _redact_clean(raw.get("approval_status"), 60),
            "updated": _redact_clean(raw.get("updated"), 32),
            "objective": _redact_clean(raw.get("objective"), 2990),
            "source_ref": _redact_clean(raw.get("source_ref"), 240),
            "artifacts": artifacts,
            "next_step": _redact_clean(raw.get("next_step"), 400),
        }
        if len(json.dumps(out + [entry])) > 200 * 1024:
            break
        out.append(entry)
    return out


def collect_session_checkpoints(checkpoints_dir: Path | None, limit: int = 10) -> list[dict[str, Any]]:
    """Scan a directory of *.json or */manifest.json checkpoint files safely (no symlinks)."""
    if not checkpoints_dir or checkpoints_dir.is_symlink() or not checkpoints_dir.is_dir():
        return []
    now = dt.datetime.now(dt.timezone.utc)
    found: list[tuple[float, dict[str, Any]]] = []
    try:
        entries = list(checkpoints_dir.iterdir())[:500]
    except OSError:
        return []
    for entry in entries:
        if entry.is_symlink():
            continue
        target = entry if (entry.is_file() and entry.suffix == ".json") else (entry / "manifest.json" if entry.is_dir() else None)
        if target is None:
            continue
        raw = _read_text_nofollow(target, max_bytes=32768)
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        state = str(data.get("session_state") or "paused").lower()
        if state != "paused":
            continue
        raw_handle = _redact_clean(data.get("handle") or entry.stem, 120)
        handle = re.sub(r"[^A-Za-z0-9._-]", "", raw_handle)[:120]
        if not handle or ".." in handle or raw_handle == "[REDACTED]":
            continue
        project = _redact_clean(data.get("project"), 100)
        snap = data.get("snapshot") if isinstance(data.get("snapshot"), dict) else {}
        git_info = snap.get("git") if isinstance(snap.get("git"), dict) else {}
        branch = _redact_clean(data.get("branch") or git_info.get("branch"), 100)
        updated_at = str(data.get("updated_at") or data.get("created_at") or "")
        sort_ts = 0.0
        age_days = 0
        if updated_at:
            try:
                ts = dt.datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=dt.timezone.utc)
                ts_utc = ts.astimezone(dt.timezone.utc)
                sort_ts = ts_utc.timestamp()
                age_days = max(0, int((now - ts_utc).total_seconds() // 86400))
            except ValueError:
                sort_ts = 0.0
                age_days = 0
        first_step = _redact_clean(str(data.get("first_step") or "").strip().strip("`"), 260)
        found.append(
            (
                sort_ts,
                {
                    "handle": handle,
                    "project": project,
                    "branch": branch,
                    "age_days": min(age_days, 3650),
                    "first_step": first_step,
                },
            )
        )
    found.sort(key=lambda pair: pair[0], reverse=True)
    return [item for _, item in found[:limit]]


def next_and_reserve_sequence(state_file: Path) -> int:
    """Flock-locked atomic sequence counter increment (no races, no symlink following)."""
    state_file.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(state_file.parent, 0o700)
    lock_path = state_file.with_suffix(".lock")
    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        prev = 0
        raw = _read_text_nofollow(state_file, max_bytes=4096)
        if raw:
            try:
                parsed = json.loads(raw)
                prev = int(parsed.get("sequence_no", 0)) if isinstance(parsed, dict) else 0
            except (ValueError, TypeError, AttributeError, json.JSONDecodeError):
                prev = 0
        seq = prev + 1
        _atomic_write_private(state_file, json.dumps({"sequence_no": seq}))
        return seq
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def build_payload(
    *,
    host_id: str,
    sequence_no: int,
    repos: list[Path],
    projects_file: Path | None = None,
    checkpoints_dir: Path | None = None,
    pins_file: Path | None = None,
) -> dict[str, Any]:
    pins: list[dict[str, Any]] = []
    if pins_file:
        raw_text = _read_text_nofollow(pins_file, max_bytes=256 * 1024)
        if raw_text:
            try:
                raw_pins = json.loads(raw_text)
                if isinstance(raw_pins, list):
                    for entry in raw_pins[:100]:
                        if not isinstance(entry, dict):
                            continue
                        pid, r1 = _redact_clean_checked(entry.get("id", ""), 120)
                        title, r2 = _redact_clean_checked(entry.get("title", ""), 240)
                        detail, r3 = _redact_clean_checked(entry.get("detail", ""), 260)
                        sref, r4 = _redact_clean_checked(entry.get("session_ref", ""), 120)
                        if not pid or not title or r1 or r2 or r3 or r4:
                            continue
                        pins.append(
                            {
                                "id": pid,
                                "title": title,
                                "detail": detail,
                                "session_ref": sref,
                            }
                        )
            except json.JSONDecodeError:
                pins = []

    return {
        "host_id": host_id,
        "sequence_no": sequence_no,
        "collected_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "projects": collect_projects_file(projects_file),
        "local_agents": collect_local_agents(),
        "checkpoints": collect_session_checkpoints(checkpoints_dir),
        "commitments": [],
        "renewals": [],
        "git_pulse": collect_git_pulse(repos),
        "pending_pins": pins,
    }


def push_snapshot(
    hub_url: str,
    api_key: str,
    payload: dict[str, Any],
    *,
    keygate_url: str = "",
    timeout: int = 10,
    allow_insecure_loopback: bool = False,
) -> tuple[int, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    body = json.dumps(payload).encode("utf-8")
    kg = keygate_url.strip()
    if kg:
        if "\\" in kg or any(
            ch.isspace()
            or ord(ch) < 0x20
            or ord(ch) == 0x7F
            or (0x80 <= ord(ch) <= 0x9F)
            or (0xE0000 <= ord(ch) <= 0xE007F)
            or unicodedata.category(ch) == "Cf"
            for ch in kg
        ):
            raise ValueError("OCC_KEYGATE_URL must not contain whitespace, backslash, control, or format characters")
        if "?" in kg or "#" in kg:
            raise ValueError("OCC_KEYGATE_URL must not contain query or fragment")
        parsed_kg = urllib.parse.urlparse(kg)
        try:
            kg_port = parsed_kg.port
        except ValueError as exc:
            raise ValueError("OCC_KEYGATE_URL contains an invalid port") from exc
        if kg_port is not None and not (1 <= kg_port <= 65535):
            raise ValueError("OCC_KEYGATE_URL contains an invalid port")
        if "%" in (parsed_kg.hostname or ""):
            raise ValueError("OCC_KEYGATE_URL must not contain IPv6 zone IDs")
        if parsed_kg.scheme != "http" or (parsed_kg.hostname or "") not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("OCC_KEYGATE_URL must use http:// targeting loopback only")
        if parsed_kg.username is not None or parsed_kg.password is not None or "@" in parsed_kg.netloc:
            raise ValueError("OCC_KEYGATE_URL must not contain embedded credentials")
        if not parsed_kg.path or parsed_kg.path == "/":
            raise ValueError("OCC_KEYGATE_URL must include a route path")
        req = urllib.request.Request(
            kg,
            data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
    else:
        raw_hub = hub_url.strip()
        if "\\" in raw_hub or any(
            ch.isspace()
            or ord(ch) < 0x20
            or ord(ch) == 0x7F
            or (0x80 <= ord(ch) <= 0x9F)
            or (0xE0000 <= ord(ch) <= 0xE007F)
            or unicodedata.category(ch) == "Cf"
            for ch in raw_hub
        ):
            raise ValueError("OCC_HUB_URL must not contain whitespace, backslash, control, or format characters")
        if "?" in raw_hub or "#" in raw_hub:
            raise ValueError("OCC_HUB_URL must not contain query or fragment")
        parsed = urllib.parse.urlparse(raw_hub)
        try:
            hub_port = parsed.port
        except ValueError as exc:
            raise ValueError("OCC_HUB_URL contains an invalid port") from exc
        if hub_port is not None and not (1 <= hub_port <= 65535):
            raise ValueError("OCC_HUB_URL contains an invalid port")
        if not parsed.hostname or "%" in parsed.hostname:
            raise ValueError("OCC_HUB_URL must include a valid hostname without IPv6 zone IDs")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ValueError("OCC_HUB_URL must not contain embedded credentials")
        is_loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
        if parsed.scheme != "https" and not (allow_insecure_loopback and is_loopback and parsed.scheme == "http"):
            raise ValueError("OCC_HUB_URL must use https:// to protect host Bearer API key")
        req = urllib.request.Request(
            f"{raw_hub.rstrip('/')}/api/v1/ingest",
            data=body,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(16384).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            if 300 <= exc.code < 400:
                return 502, "Hub redirect refused"
            return exc.code, exc.read(16384).decode("utf-8", errors="replace")
        finally:
            exc.close()


def _load_config_json(config_path: Path) -> dict[str, object]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(config_path), flags)
    except FileNotFoundError:
        return {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Config path is not a regular file: {config_path}")
        if (st.st_mode & 0o077) != 0:
            raise PermissionError(f"Config file must be chmod 0600: {config_path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            loaded = json.loads(fh.read(65536).decode("utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError("config.json must be a JSON object")
            return loaded
    finally:
        if fd >= 0:
            os.close(fd)


def main() -> int:
    cfg_dir = Path.home() / ".config/ops-cc"
    default_cfg_path = Path(os.environ.get("OCC_CONFIG_FILE", str(cfg_dir / "config.json")))
    file_cfg = _load_config_json(default_cfg_path)
    keygate_url = (os.environ.get("OCC_KEYGATE_URL") or str(file_cfg.get("keygate_url") or "")).strip()
    hub_url = (os.environ.get("OCC_HUB_URL") or str(file_cfg.get("hub_url") or "")).strip()
    host_id = (os.environ.get("OCC_HOST_ID") or str(file_cfg.get("host_id") or "")).strip()
    api_key = (os.environ.get("OCC_HOST_API_KEY") or str(file_cfg.get("api_key") or "")).strip()
    if keygate_url:
        if not host_id:
            print("Set OCC_HOST_ID (or host_id in ~/.config/ops-cc/config.json)", file=sys.stderr)
            return 2
    elif not hub_url or not host_id or not api_key:
        print("Set OCC_KEYGATE_URL + OCC_HOST_ID (recommended) or OCC_HUB_URL + OCC_HOST_ID + OCC_HOST_API_KEY", file=sys.stderr)
        return 2
    state_file = Path(os.environ.get("OCC_STATE_FILE") or str(file_cfg.get("state_file") or (cfg_dir / "state.json")))
    pins_file = Path(os.environ.get("OCC_PINS_FILE") or str(file_cfg.get("pins_file") or (cfg_dir / "pins.json")))
    raw_repos_cfg = file_cfg.get("git_repos", [])
    raw_repos = (
        [r.strip() for r in os.environ["OCC_GIT_REPOS"].split(",") if r.strip()]
        if "OCC_GIT_REPOS" in os.environ
        else [str(r).strip() for r in (raw_repos_cfg if isinstance(raw_repos_cfg, list) else []) if r is not None and str(r).strip()]
    )
    repos = [Path(r).expanduser() for r in raw_repos]
    proj_env = (os.environ.get("OCC_PROJECTS_FILE") or str(file_cfg.get("projects_file") or "")).strip()
    projects_file = Path(proj_env).expanduser() if proj_env else None
    cp_env = (os.environ.get("OCC_CHECKPOINTS_DIR") or str(file_cfg.get("checkpoints_dir") or "")).strip()
    checkpoints_dir = Path(cp_env).expanduser() if cp_env else None

    seq = next_and_reserve_sequence(state_file)
    payload = build_payload(
        host_id=host_id,
        sequence_no=seq,
        repos=repos,
        projects_file=projects_file,
        checkpoints_dir=checkpoints_dir,
        pins_file=pins_file,
    )
    if keygate_url:
        status, text = push_snapshot("", "", payload, keygate_url=keygate_url)
    else:
        status, text = push_snapshot(hub_url, api_key, payload)
    if 200 <= status < 300:
        print(f"OK ({status}): seq={seq}")
        return 0
    print(f"ERROR ({status}): {text}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
