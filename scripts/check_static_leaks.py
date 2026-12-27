#!/usr/bin/env python3
"""Zero-dependency static leak scanner for generic PII paths, infra identifiers, and secret formats.

Optional local private denylist rules (never committed to Git) can be supplied via
`--extra-rules <path.json>` or `OCC_LEAK_EXTRA_RULES`, where the JSON file is an array of
`{"name": str, "pattern": str, "ignorecase": bool}` objects.

Exits 0 when clean, 1 when any finding is detected. Never echoes matched line content.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Generic patterns only; character classes prevent this scanner from triggering on itself.
_RAW_RULES: list[tuple[str, str, int]] = [
    ("host_path_macos", r"/[U]sers/", 0),
    ("host_path_linux", r"/[h]ome/", 0),
    ("rfc6598_tailscale_ip", r"\b100\.(?!64\.0\.(?:0/10|1\b|10\b))(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.\d{1,3}\.\d{1,3}\b", 0),
    ("vps_vmi_hostname", r"\b[v]mi\d{5,}\b", re.IGNORECASE),
    ("legacy_brand_prefix", r"[a]gentos", re.IGNORECASE),
    ("legacy_world_tag", r"\b[w]orld\s*[12]\b", re.IGNORECASE),
    ("legacy_seedling_moc", r"[s]eedling\s+moc", re.IGNORECASE),
    ("legacy_scheduler_ref", r"(?<![A-Za-z0-9])[a]sof(?![A-Za-z0-9])", re.IGNORECASE),
    ("legacy_notes_app_ref", r"[o]bsidian", re.IGNORECASE),
    ("secret_openai_like", r"(?<![A-Za-z0-9])[s]k-[A-Za-z0-9_-]{16,}", 0),
    ("secret_stripe_live", r"(?<![A-Za-z0-9])[sr]k_live_[A-Za-z0-9]{16,}", 0),
    ("secret_github_token", r"(?<![A-Za-z0-9])[g]h[pours]_[A-Za-z0-9]{20,}", 0),
    ("secret_github_pat", r"(?<![A-Za-z0-9])[g]ithub_pat_[A-Za-z0-9_]{20,}", 0),
    ("secret_gitlab_pat", r"(?<![A-Za-z0-9])[g]lpat-[A-Za-z0-9_-]{20,}", 0),
    ("secret_slack_token", r"(?<![A-Za-z0-9])[x]ox[baprs]-[A-Za-z0-9-]{12,}", 0),
    ("secret_slack_webhook", r"[h]ooks\.slack\.com/services/[A-Za-z0-9/_-]{16,}", 0),
    ("secret_google_api", r"(?<![A-Za-z0-9])[A]Iza[0-9A-Za-z_-]{30,}", 0),
    ("secret_occ_host_key", r"(?<![A-Za-z0-9])[o]cc_host_(?!keygate(?![A-Za-z0-9]))[A-Za-z0-9_-]{20,}", 0),
    ("secret_cc_host_key", r"(?<![A-Za-z0-9])[c]c_host_[A-Za-z0-9_-]{20,}", 0),
    ("secret_telegram_bot_token", r"(?<![A-Za-z0-9])(?:bot)?\d{6,15}(?::|%3[Aa])[A-Za-z0-9_-]{20,120}(?![A-Za-z0-9_-])", 0),
    ("secret_jwt", r"(?<![A-Za-z0-9])[e]yJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}", 0),
    ("secret_aws_access_key", r"(?<![A-Za-z0-9])[A][KS]IA[0-9A-Z]{16}(?![A-Za-z0-9])", 0),
    ("secret_private_key", r"[B]EGIN (?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY", 0),
]

COMPILED = [(name, re.compile(pat, flags)) for name, pat, flags in _RAW_RULES]

SKIP_PARTS = {".git", ".venv", "__pycache__", ".pytest_cache", "node_modules", "backups", "data"}
SKIP_FILES = {".env", "docker-compose.override.yml", ".workspace"}
BINARY_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".db", ".sqlite", ".pyc"}


def _load_extra_rules(path_str: str) -> list[tuple[str, re.Pattern[str]]]:
    p = pathlib.Path(path_str)
    if p.is_symlink() or not p.is_file():
        raise SystemExit(f"ERROR: extra rules file not found or is a symlink: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise SystemExit("ERROR: extra rules file must be a JSON array")
    rules: list[tuple[str, re.Pattern[str]]] = []
    for idx, entry in enumerate(data):
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not isinstance(entry.get("pattern"), str):
            raise SystemExit(f"ERROR: extra rules entry {idx} must have string 'name' and 'pattern'")
        flags = re.IGNORECASE if entry.get("ignorecase") else 0
        rules.append((entry["name"], re.compile(entry["pattern"], flags)))
    return rules


def _iter_files() -> list[pathlib.Path]:
    git_dir = ROOT / ".git"
    if git_dir.exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(ROOT), "ls-files", "-z"],
                capture_output=True,
                check=True,
            )
            paths = []
            for raw in proc.stdout.split(b"\0"):
                if raw:
                    p = ROOT / raw.decode("utf-8", errors="ignore")
                    if not p.is_symlink() and p.is_file():
                        paths.append(p)
            if paths:
                return sorted(paths)
        except (OSError, subprocess.CalledProcessError):
            pass
    out: list[pathlib.Path] = []
    for p in sorted(ROOT.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        rel_parts = set(p.relative_to(ROOT).parts)
        if rel_parts & SKIP_PARTS or p.name in SKIP_FILES:
            continue
        out.append(p)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static leak scanner (never echoes matched lines).")
    parser.add_argument(
        "--extra-rules",
        default=os.environ.get("OCC_LEAK_EXTRA_RULES", "").strip(),
        help="Optional path to untracked JSON array of extra regex rules.",
    )
    args = parser.parse_args(argv)

    rules = list(COMPILED)
    if args.extra_rules:
        rules.extend(_load_extra_rules(args.extra_rules))

    findings: list[str] = []
    files = _iter_files()
    for path in files:
        if path.is_symlink():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if path.name == ".workspace":
            findings.append(f"{rel}:1: [forbidden_file]")
            continue
        if path.suffix.lower() in BINARY_EXTS:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule_name, rx in rules:
                if rx.search(line):
                    findings.append(f"{rel}:{lineno}: [{rule_name}]")
    if findings:
        print(f"FAIL: {len(findings)} static leak finding(s):")
        for item in findings[:100]:
            print(f"  {item}")
        return 1
    print(f"PASS: 0 static leak findings across {len(files)} file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
