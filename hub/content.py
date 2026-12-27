"""Strictly read-only Content folder scanner + SQLite content_items merger (no symlinks, PRIVATE/ skipped)."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import socket
import sqlite3
import stat
import unicodedata
import urllib.parse
import ipaddress
from pathlib import Path
from typing import Any

from .audit import utc_now_iso
from .models import _SECRET_LEAK_RE, ContentPushItem, sanitize_text

_MAX_READ_BYTES = 24 * 1024
_DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})")
_MD_LINK_RE = re.compile(r"\[([^\[\]]+)\]\(([^()\s]+)\)")
_NUMBERED_HEADLINE_RE = re.compile(
    r"^\*\*(\d+)\.\s+(.+?)\*\*(?:\s*[·•|-]\s*\*?([^*]+?)\*?)?\s*$"
)
_SCANNED_FOLDERS = (
    ("news", "headline", 60),
    ("concepts", "concept", 60),
    ("briefings", "briefing", 20),
    ("inbox", "inbox", 20),
)


def _safe_read_head(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return ""
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(_MAX_READ_BYTES)
    finally:
        if fd >= 0:
            os.close(fd)
    return raw.decode("utf-8", errors="replace")


def _strip_frontmatter(content: str) -> str:
    body = content.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if body.startswith("---\n"):
        end_dash = body.find("\n---\n", 4)
        end_dot = body.find("\n...\n", 4)
        candidates = [p for p in (end_dash, end_dot) if p != -1]
        if candidates:
            return body[min(candidates) + 5 :]
    return body


def _strip_markdown_inline(text: str) -> str:
    bounded = text[:4096]
    cleaned = _MD_LINK_RE.sub(r"\1", bounded)
    cleaned = cleaned.replace("**", "").replace("__", "").replace("`", "")
    cleaned = re.sub(r"(?<!\d)\*(?!\d)", "", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _truncate_clean(text: str, max_len: int) -> str:
    """Truncate on a word boundary and append ellipsis instead of cutting mid-word."""
    if len(text) <= max_len:
        return text
    cut = text[: max(1, max_len - 1)].rsplit(" ", 1)[0].rstrip(" ,;:-")
    if not cut:
        cut = text[: max(1, max_len - 1)]
    return cut + "…"


def _safe_external_https_url(raw: str) -> tuple[str, str]:
    """Allow strictly clean public https:// URLs and return (url, hostname)."""
    url = raw.strip()
    if not url or len(url) > 2048 or "\\" in url:
        return "", ""
    for ch in url:
        code = ord(ch)
        if ch.isspace() or code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F or 0xE0000 <= code <= 0xE007F:
            return "", ""
        if unicodedata.category(ch) == "Cf":
            return "", ""
    if _SECRET_LEAK_RE.search(url):
        return "", ""
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return "", ""
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return "", ""
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return "", ""
    if "%" in parsed.hostname:
        return "", ""
    try:
        port = parsed.port
    except ValueError:
        return "", ""
    if port is not None and not (1 <= port <= 65535):
        return "", ""
    host = parsed.hostname.lower().rstrip(".")
    if "%" in host:
        return "", ""
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return "", ""
    if not host or "." not in host:
        return "", ""
    if host in ("localhost", "ip6-localhost") or host.endswith((".localhost", ".local", ".internal")):
        return "", ""
    try:
        ip_obj = ipaddress.ip_address(host)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if not ip_obj.is_global:
            return "", ""
    except ValueError:
        try:
            if socket.inet_ntoa(socket.inet_aton(host)) != host:
                return "", ""
        except OSError:
            pass
    return url, host


def _extract_verified_sources(content: str, limit: int = 3) -> list[dict[str, str]]:
    """Extract safe https:// links from a `## Verified Sources` or `## Sources` section."""
    body = _strip_frontmatter(content)
    sources: list[dict[str, str]] = []
    in_sources = False
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if line.startswith("## "):
            if in_sources:
                break
            heading = line[3:].strip().lower()
            if heading.startswith(("verified sources", "sources")):
                in_sources = True
            continue
        if not in_sources or not line or len(line) > 4096:
            continue
        lm = _MD_LINK_RE.search(line)
        if not lm:
            continue
        url, host = _safe_external_https_url(lm.group(2))
        if not url:
            continue
        try:
            label = sanitize_text(_strip_markdown_inline(lm.group(1)), 60)
        except ValueError:
            continue
        if label:
            sources.append({"label": label, "url": url, "host": host})
        if len(sources) >= limit:
            break
    return sources


def _extract_title_and_excerpt(filename: str, content: str, *, kind: str = "") -> tuple[str, str]:
    body = _strip_frontmatter(content)
    title = Path(filename).stem
    excerpt_lines: list[str] = []
    in_summary = False
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(">"):
            continue
        if line.startswith("# ") and title == Path(filename).stem:
            title = _strip_markdown_inline(line[2:].strip())
            continue
        if line.startswith("## "):
            heading = line[3:].strip().lower()
            if kind == "concept" and heading.startswith(("what it is", "summary", "overview")):
                in_summary = True
                excerpt_lines.clear()
            elif in_summary and excerpt_lines:
                break
            continue
        if line.startswith("#"):
            continue
        if kind == "concept" and re.match(r"^\*\*category:\*\*", line, flags=re.IGNORECASE):
            continue
        plain = _strip_markdown_inline(line.lstrip("-* "))
        if not plain:
            continue
        excerpt_lines.append(plain)
        if kind == "concept" and in_summary:
            break
        if len(excerpt_lines) >= 2:
            break
    safe_title = sanitize_text(title, 180)
    safe_excerpt = _truncate_clean(sanitize_text(" ".join(excerpt_lines), 420), 300)
    return safe_title, safe_excerpt


def _extract_full_sections(content: str) -> tuple[str, list[dict[str, Any]]]:
    """Parse a Markdown note into a clean meta string and bounded structured sections (no raw HTML/MD)."""
    body = _strip_frontmatter(content)
    meta = ""
    sections: list[dict[str, Any]] = []
    current_heading = ""
    current_blocks: list[dict[str, Any]] = []
    current_bullets: list[str] = []
    skip_section = False

    def _flush_bullets() -> None:
        if current_bullets:
            current_blocks.append({"type": "ul", "items": list(current_bullets[:20])})
            current_bullets.clear()

    def _flush_section() -> None:
        _flush_bullets()
        if current_heading or current_blocks:
            if len(sections) < 10:
                sections.append({"heading": current_heading, "blocks": list(current_blocks)})
            current_blocks.clear()

    seen_title = False
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            _flush_bullets()
            continue
        if line.startswith(">"):
            continue
        if line.startswith("# ") and not seen_title:
            seen_title = True
            continue
        if line.startswith("## "):
            _flush_section()
            heading_raw = _strip_markdown_inline(line[3:].strip())
            if heading_raw.lower().startswith(("verified sources", "sources")):
                skip_section = True
                current_heading = ""
                continue
            skip_section = False
            try:
                current_heading = sanitize_text(heading_raw, 120)
            except ValueError:
                current_heading = ""
            continue
        if skip_section:
            continue
        if line.startswith("### "):
            _flush_bullets()
            sub_raw = _strip_markdown_inline(line[4:].strip())
            try:
                sub = sanitize_text(sub_raw, 120)
            except ValueError:
                continue
            if sub:
                current_blocks.append({"type": "p", "text": sub})
            continue
        if re.match(r"^\*\*category:\*\*", line, flags=re.IGNORECASE) and not meta:
            try:
                meta = sanitize_text(_strip_markdown_inline(line), 220)
            except ValueError:
                meta = ""
            continue
        if re.match(r"^[-*]\s+", line):
            bullet_raw = _strip_markdown_inline(re.sub(r"^[-*]\s+", "", line))
            if not bullet_raw:
                continue
            try:
                current_bullets.append(sanitize_text(bullet_raw, 600))
            except ValueError:
                continue
            continue
        _flush_bullets()
        para_raw = _strip_markdown_inline(line)
        if not para_raw:
            continue
        try:
            current_blocks.append({"type": "p", "text": sanitize_text(para_raw, 1200)})
        except ValueError:
            continue

    _flush_section()
    return meta, sections


def _parse_briefing_headlines(
    folder_name: str, safe_name: str, content: str, item_date: str
) -> list[dict[str, Any]]:
    """Parse numbered briefing items (`**1. Title** · *Category*`) into clean individual cards."""
    body = _strip_frontmatter(content)
    items: list[dict[str, Any]] = []
    current: dict[str, str] | None = None

    def _flush() -> None:
        if not current:
            return
        try:
            raw_excerpt = sanitize_text(_strip_markdown_inline(current.get("excerpt", "")), 1000)
            raw_why = sanitize_text(_strip_markdown_inline(current.get("why", "")), 1000)
            items.append(
                {
                    "origin": "file",
                    "kind": "headline",
                    "title": sanitize_text(_strip_markdown_inline(current["title"]), 180),
                    "category": sanitize_text(_strip_markdown_inline(current.get("category", "")), 40),
                    "excerpt": _truncate_clean(raw_excerpt, 300),
                    "full_excerpt": raw_excerpt,
                    "why_it_matters": _truncate_clean(raw_why, 280),
                    "full_why_it_matters": raw_why,
                    "source_name": sanitize_text(_strip_markdown_inline(current.get("source_name", "")), 80),
                    "source_url": current.get("source_url", ""),
                    "source_host": current.get("source_host", ""),
                    "date": item_date,
                    "source": f"{folder_name}/{safe_name}",
                    "trust_level": "untrusted_external_data",
                }
            )
        except ValueError:
            pass

    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(">") or line.startswith("#"):
            continue
        m = _NUMBERED_HEADLINE_RE.match(line)
        if m:
            _flush()
            current = {
                "title": m.group(2).strip(),
                "category": (m.group(3) or "").strip(),
                "excerpt": "",
                "why": "",
                "source_name": "",
                "source_url": "",
                "source_host": "",
            }
            continue
        if current is None:
            continue
        if re.match(r"^\*?why it matters:\*?\s*", line, flags=re.IGNORECASE):
            current["why"] = re.sub(r"^\*?why it matters:\*?\s*", "", line, flags=re.IGNORECASE).strip()
            continue
        lm = _MD_LINK_RE.fullmatch(line) if len(line) <= 4096 else None
        if lm:
            url, host = _safe_external_https_url(lm.group(2))
            current["source_name"] = lm.group(1).strip()
            current["source_url"] = url
            current["source_host"] = host
        elif not current["excerpt"]:
            current["excerpt"] = line

    _flush()
    return items[:10]


def scan_content_dir(content_dir: Path) -> dict[str, Any]:
    """Scan local Markdown content folders safely (never reads PRIVATE/ or follows symlinks)."""
    result: dict[str, Any] = {
        "available": False,
        "content_dir": str(content_dir),
        "headlines": [],
        "concepts": [],
        "briefings": [],
        "inbox": [],
        "trust_level": "untrusted_external_data",
    }
    if not content_dir.exists() or content_dir.is_symlink() or not content_dir.is_dir():
        return result

    result["available"] = True
    root_real = os.path.realpath(content_dir)
    key_map = {
        "headline": "headlines",
        "concept": "concepts",
        "briefing": "briefings",
        "inbox": "inbox",
    }

    for folder_name, item_kind, limit in _SCANNED_FOLDERS:
        folder = content_dir / folder_name
        if not folder.exists() or folder.is_symlink() or not folder.is_dir():
            continue
        if os.path.realpath(folder) == os.path.join(root_real, "PRIVATE"):
            continue
        files: list[Path] = []
        try:
            for entry in folder.iterdir():
                if entry.is_symlink() or not entry.is_file() or entry.suffix.lower() != ".md":
                    continue
                if entry.name.upper() == "README.MD":
                    continue
                files.append(entry)
        except OSError:
            continue

        files.sort(key=lambda p: p.name, reverse=True)
        for path in files[:limit]:
            try:
                if os.path.commonpath([root_real, os.path.realpath(path)]) != root_real:
                    continue
            except ValueError:
                continue
            head = _safe_read_head(path)
            if not head:
                continue
            try:
                safe_name = sanitize_text(path.name, 160)
            except ValueError:
                continue
            m = _DATE_RE.search(path.name)
            item_date = m.group(1) if m else ""

            if item_kind == "headline":
                parsed = _parse_briefing_headlines(folder_name, safe_name, head, item_date)
                if parsed:
                    result["headlines"].extend(parsed)
                    if len(result["headlines"]) >= limit:
                        result["headlines"] = result["headlines"][:limit]
                        break
                    continue

            try:
                title, excerpt = _extract_title_and_excerpt(path.name, head, kind=item_kind)
            except ValueError:
                continue
            item: dict[str, Any] = {
                "origin": "file",
                "kind": item_kind,
                "title": title,
                "excerpt": excerpt,
                "date": item_date,
                "source": f"{folder_name}/{safe_name}",
                "trust_level": "untrusted_external_data",
            }
            if item_kind in ("concept", "briefing", "inbox"):
                meta_str, sections = _extract_full_sections(head)
                item["meta"] = meta_str
                item["sections"] = sections
                item["sources"] = _extract_verified_sources(head)
            result[key_map[item_kind]].append(item)
            if len(result[key_map[item_kind]]) >= limit:
                result[key_map[item_kind]] = result[key_map[item_kind]][:limit]
                break

    return result


def upsert_content_items(
    conn: sqlite3.Connection,
    items: list[ContentPushItem],
    *,
    origin: str = "api",
    source_host: str = "",
) -> int:
    """Atomically upsert sanitized ContentPushItem records into SQLite content_items."""
    if not items:
        return 0
    now = utc_now_iso()
    written = 0
    conn.execute("BEGIN IMMEDIATE")
    try:
        for item in items:
            safe_url, host = _safe_external_https_url(item.source_url) if item.source_url else ("", "")
            if item.external_id:
                ext_key = f"{origin}:{item.kind}:{source_host or 'feed'}:{item.external_id}"
            else:
                digest = hashlib.sha256(
                    f"{origin}|{item.kind}|{item.title}|{safe_url}".encode("utf-8")
                ).hexdigest()[:24]
                ext_key = f"{origin}:{item.kind}:{digest}"
            pub = item.published_at or now
            excerpt = item.excerpt or _truncate_clean(item.body.replace("\n", " "), 300)
            conn.execute(
                """
                INSERT INTO content_items (
                    external_key, kind, title, category, excerpt, body, why_it_matters,
                    source_name, source_url, source_host, origin, published_at, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(external_key) DO UPDATE SET
                    title = excluded.title,
                    category = excluded.category,
                    excerpt = excluded.excerpt,
                    body = excluded.body,
                    why_it_matters = excluded.why_it_matters,
                    source_name = excluded.source_name,
                    source_url = excluded.source_url,
                    source_host = excluded.source_host,
                    published_at = excluded.published_at,
                    updated_at = excluded.updated_at
                """,
                (
                    ext_key,
                    item.kind,
                    item.title,
                    item.category,
                    excerpt,
                    item.body,
                    item.why_it_matters,
                    item.source_name or host,
                    safe_url,
                    host,
                    origin,
                    pub,
                    now,
                    now,
                ),
            )
            written += 1
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return written


def _row_to_content_dict(row: sqlite3.Row) -> dict[str, Any]:
    kind = str(row["kind"])
    pub = str(row["published_at"] or "")
    item_date = pub[:10] if len(pub) >= 10 else ""
    safe_url, host = _safe_external_https_url(str(row["source_url"] or ""))
    source_name = str(row["source_name"] or host)
    excerpt_raw = str(row["excerpt"] or "")
    body_raw = str(row["body"] or "")
    why_raw = str(row["why_it_matters"] or "")
    origin = str(row["origin"] or "api")
    if kind == "news":
        return {
            "origin": origin,
            "kind": "headline",
            "title": str(row["title"]),
            "category": str(row["category"] or ""),
            "excerpt": _truncate_clean(excerpt_raw, 300),
            "full_excerpt": body_raw or excerpt_raw,
            "why_it_matters": _truncate_clean(why_raw, 280),
            "full_why_it_matters": why_raw,
            "source_name": source_name,
            "source_url": safe_url,
            "source_host": host or str(row["source_host"] or ""),
            "date": item_date,
            "source": f"{origin}/{row['id']}",
            "trust_level": "untrusted_external_data",
        }
    sections: list[dict[str, Any]] = []
    if body_raw:
        for para in [p.strip() for p in body_raw.split("\n\n") if p.strip()][:10]:
            sections.append({"heading": "", "blocks": [{"type": "p", "text": para[:1200]}]})
    elif excerpt_raw:
        sections.append({"heading": "", "blocks": [{"type": "p", "text": excerpt_raw[:1200]}]})
    if why_raw:
        sections.append({"heading": "Why it matters", "blocks": [{"type": "p", "text": why_raw[:600]}]})
    sources = [{"label": source_name or host, "url": safe_url, "host": host}] if safe_url else []
    meta_parts = [p for p in (str(row["category"] or ""), source_name) if p]
    return {
        "origin": origin,
        "kind": kind,
        "title": str(row["title"]),
        "excerpt": _truncate_clean(excerpt_raw, 300),
        "date": item_date,
        "meta": " · ".join(meta_parts),
        "sections": sections,
        "sources": sources,
        "source": f"{origin}/{row['id']}",
        "trust_level": "untrusted_external_data",
    }


def _dedupe_and_sort(items: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for item in sorted(items, key=lambda x: str(x.get("date") or ""), reverse=True):
        key = (str(item.get("title") or "").strip().lower(), str(item.get("date") or ""))
        if not key[0] or key in seen:
            continue
        seen.add(key)
        out.append(item)
        if len(out) >= limit:
            break
    return out


def load_all_content(conn: sqlite3.Connection | None, content_dir: Path) -> dict[str, Any]:
    """Merge read-only Markdown folder items with SQLite content_items (RSS/REST push), newest first."""
    disk = scan_content_dir(content_dir)
    if conn is None:
        return disk

    rows = conn.execute(
        """
        SELECT * FROM content_items
        ORDER BY published_at DESC, id DESC
        LIMIT 200
        """
    ).fetchall()
    if not rows:
        return disk

    bucket_map = {
        "news": "headlines",
        "concept": "concepts",
        "briefing": "briefings",
        "inbox": "inbox",
    }
    for row in rows:
        target_key = bucket_map.get(str(row["kind"]))
        if target_key:
            disk[target_key].append(_row_to_content_dict(row))

    disk["available"] = True
    disk["headlines"] = _dedupe_and_sort(disk["headlines"], 60)
    disk["concepts"] = _dedupe_and_sort(disk["concepts"], 60)
    disk["briefings"] = _dedupe_and_sort(disk["briefings"], 20)
    disk["inbox"] = _dedupe_and_sort(disk["inbox"], 20)
    return disk
