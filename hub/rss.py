"""SSRF-safe, XXE-safe stdlib RSS 2.0 & Atom 1.0 feed reader with pinned HTTPS IP verification."""

from __future__ import annotations

import datetime as dt
import email.utils
import hashlib
import html
import http.client
import re
import socket
import sqlite3
import ssl
import urllib.parse
import xml.etree.ElementTree as ET
import xml.parsers.expat
from typing import Any, Callable

from .audit import utc_now_iso
from .content import _safe_external_https_url, upsert_content_items
from .models import ContentPushItem, resolve_and_validate_safe_https_url, sanitize_multiline, sanitize_text

MAX_FEED_BYTES = 1024 * 1024  # 1 MiB cap
MAX_ITEMS_PER_FEED = 25
FEED_TIMEOUT_S = 10.0

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_ATOM_NS = "{http://www.w3.org/2005/Atom}"


def _reject_xml_dtd_and_entities(xml_bytes: bytes) -> None:
    """Reject DTD and entity declarations across UTF-8, UTF-16, and UTF-32 XML via expat."""
    parser = xml.parsers.expat.ParserCreate()

    def _forbid(*_args: Any, **_kwargs: Any) -> int:
        raise ValueError("XML DOCTYPE/ENTITY declarations are forbidden")

    parser.StartDoctypeDeclHandler = _forbid
    parser.EntityDeclHandler = _forbid
    parser.UnparsedEntityDeclHandler = _forbid
    parser.NotationDeclHandler = _forbid
    parser.ExternalEntityRefHandler = _forbid
    try:
        parser.Parse(xml_bytes, True)
    except xml.parsers.expat.ExpatError as exc:
        raise ValueError("Invalid XML feed") from exc


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect directly to a pre-validated IP while preserving TLS SNI and cert hostname verification."""

    def __init__(self, orig_host: str, pinned_ip: str, port: int = 443, timeout: float = FEED_TIMEOUT_S) -> None:
        super().__init__(orig_host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._orig_host = orig_host
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._orig_host)


def fetch_feed_bytes(url: str, *, timeout_s: float = FEED_TIMEOUT_S) -> bytes:
    """Fetch a public HTTPS RSS/Atom feed using pinned IP, rejecting redirects & oversized payloads."""
    safe_url, pinned_ip = resolve_and_validate_safe_https_url(url, allow_tailscale_cgnat=False)
    parsed = urllib.parse.urlparse(safe_url)
    orig_host = parsed.hostname or ""
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_hdr = f"[{orig_host}]" if ":" in orig_host else orig_host
    if port != 443:
        host_hdr = f"{host_hdr}:{port}"
    conn = _PinnedHTTPSConnection(orig_host, pinned_ip, port=port, timeout=timeout_s)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Host": host_hdr,
                "User-Agent": "OpsCommandCenter/1.0 (+rss-reader)",
                "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9",
            },
        )
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise ValueError("Feed redirect refused")
        if resp.status < 200 or resp.status >= 300:
            raise ValueError(f"Feed returned HTTP {resp.status}")
        data = resp.read(MAX_FEED_BYTES + 1)
        if len(data) > MAX_FEED_BYTES:
            raise ValueError("Feed exceeds 1 MiB size limit")
        return data
    finally:
        conn.close()


def _strip_html(raw: str) -> str:
    text = html.unescape(str(raw or ""))
    text = _HTML_TAG_RE.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip()


def _normalize_date(raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    try:
        parsed = email.utils.parsedate_to_datetime(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError):
        pass
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        parsed = dt.datetime.fromisoformat(iso)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return ""


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if "}" in tag else tag.lower()


def _child_text(elem: ET.Element, names: tuple[str, ...]) -> str:
    for child in elem:
        if _local_tag(child.tag) in names and child.text:
            return child.text.strip()
    return ""


def parse_feed_xml(
    xml_bytes: bytes,
    *,
    kind: str = "news",
    source_name: str = "",
    category: str = "",
    limit: int = MAX_ITEMS_PER_FEED,
) -> list[ContentPushItem]:
    """Parse RSS 2.0 or Atom 1.0 XML safely, rejecting DOCTYPE/ENTITY declarations before parsing."""
    if not xml_bytes:
        raise ValueError("Empty feed payload")
    if len(xml_bytes) > MAX_FEED_BYTES:
        raise ValueError("Feed exceeds 1 MiB size limit")
    _reject_xml_dtd_and_entities(xml_bytes)

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise ValueError("Invalid XML feed") from exc

    root_name = _local_tag(root.tag)
    items: list[ContentPushItem] = []

    if root_name == "rss" or root_name == "rdf":
        channel = None
        for child in root:
            if _local_tag(child.tag) == "channel":
                channel = child
                break
        if channel is None:
            return []
        default_source = source_name or _child_text(channel, ("title",))
        raw_entries = [c for c in channel if _local_tag(c.tag) == "item"]
        for entry in raw_entries[:limit]:
            raw_title = _strip_html(_child_text(entry, ("title",)))
            raw_link = _child_text(entry, ("link",))
            raw_desc = _strip_html(_child_text(entry, ("description", "encoded")))
            raw_pub = _child_text(entry, ("pubdate", "date", "published", "updated"))
            raw_guid = _child_text(entry, ("guid",)) or raw_link or raw_title
            safe_url, _ = _safe_external_https_url(raw_link) if raw_link else ("", "")
            try:
                title = sanitize_text(raw_title, 200)
                if not title:
                    continue
                excerpt = sanitize_text(raw_desc, 600)
                body = sanitize_multiline(raw_desc, 4000)
                ext_id = hashlib.sha256(raw_guid.encode("utf-8", errors="ignore")).hexdigest()[:24]
                clean_src = sanitize_text(default_source, 80)
                clean_cat = sanitize_text(category, 48)
                items.append(
                    ContentPushItem(
                        kind=kind,  # type: ignore[arg-type]
                        title=title,
                        external_id=ext_id,
                        category=clean_cat,
                        excerpt=excerpt,
                        body=body,
                        source_name=clean_src,
                        source_url=safe_url,
                        published_at=_normalize_date(raw_pub),
                    )
                )
            except ValueError:
                continue
        return items

    if root_name == "feed":
        default_source = source_name or _child_text(root, ("title",))
        raw_entries = [c for c in root if _local_tag(c.tag) == "entry"]
        for entry in raw_entries[:limit]:
            raw_title = _strip_html(_child_text(entry, ("title",)))
            raw_link = ""
            for child in entry:
                if _local_tag(child.tag) == "link":
                    rel = (child.attrib.get("rel") or "alternate").lower()
                    href = (child.attrib.get("href") or "").strip()
                    if href and rel == "alternate":
                        raw_link = href
                        break
                    if href and not raw_link:
                        raw_link = href
            raw_desc = _strip_html(_child_text(entry, ("summary", "content")))
            raw_pub = _child_text(entry, ("published", "updated"))
            raw_id = _child_text(entry, ("id",)) or raw_link or raw_title
            safe_url, _ = _safe_external_https_url(raw_link) if raw_link else ("", "")
            try:
                title = sanitize_text(raw_title, 200)
                if not title:
                    continue
                excerpt = sanitize_text(raw_desc, 600)
                body = sanitize_multiline(raw_desc, 4000)
                ext_id = hashlib.sha256(raw_id.encode("utf-8", errors="ignore")).hexdigest()[:24]
                clean_src = sanitize_text(default_source, 80)
                clean_cat = sanitize_text(category, 48)
                items.append(
                    ContentPushItem(
                        kind=kind,  # type: ignore[arg-type]
                        title=title,
                        external_id=ext_id,
                        category=clean_cat,
                        excerpt=excerpt,
                        body=body,
                        source_name=clean_src,
                        source_url=safe_url,
                        published_at=_normalize_date(raw_pub),
                    )
                )
            except ValueError:
                continue
        return items

    raise ValueError("Unsupported feed format (expected RSS 2.0 or Atom 1.0)")


def poll_feed(
    conn: sqlite3.Connection,
    feed_row: dict[str, Any],
    *,
    fetcher: Callable[[str], bytes] | None = None,
) -> dict[str, Any]:
    """Fetch, parse, and upsert one feed_sources entry, updating status metadata."""
    feed_id = int(feed_row["id"])
    url = str(feed_row["url"])
    fetch_fn = fetcher or fetch_feed_bytes
    now = utc_now_iso()
    try:
        raw_bytes = fetch_fn(url)
        items = parse_feed_xml(
            raw_bytes,
            kind=str(feed_row.get("kind") or "news"),
            source_name=str(feed_row.get("name") or ""),
            category=str(feed_row.get("category") or ""),
        )
        stored = upsert_content_items(conn, items, origin="rss", source_host=f"feed-{feed_id}")
        conn.execute(
            """
            UPDATE feed_sources
            SET last_polled_at = ?, last_status = 'ok', last_error = '', last_item_count = ?, updated_at = ?
            WHERE id = ?
            """,
            (now, stored, now, feed_id),
        )
        conn.commit()
        return {"feed_id": feed_id, "name": feed_row.get("name"), "ok": True, "items": stored}
    except Exception as exc:
        if isinstance(exc, ValueError):
            try:
                err = sanitize_text(str(exc), 180)
            except ValueError:
                err = "Feed validation error"
        else:
            err = type(exc).__name__
        conn.execute(
            """
            UPDATE feed_sources
            SET last_polled_at = ?, last_status = 'error', last_error = ?, updated_at = ?
            WHERE id = ?
            """,
            (now, err, now, feed_id),
        )
        conn.commit()
        return {"feed_id": feed_id, "name": feed_row.get("name"), "ok": False, "error": err}


def poll_all_feeds(
    conn: sqlite3.Connection,
    *,
    fetcher: Callable[[str], bytes] | None = None,
) -> dict[str, Any]:
    """Poll all enabled RSS/Atom feeds sequentially with bounded timeouts."""
    rows = [dict(r) for r in conn.execute("SELECT * FROM feed_sources WHERE enabled = 1 ORDER BY id ASC").fetchall()]
    results = [poll_feed(conn, row, fetcher=fetcher) for row in rows]
    ok_count = sum(1 for r in results if r.get("ok"))
    return {
        "polled": len(results),
        "succeeded": ok_count,
        "failed": len(results) - ok_count,
        "results": results,
    }
