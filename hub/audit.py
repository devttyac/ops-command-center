"""Append-only SHA-256 hash-chained audit trail with streaming verification and JSONL export."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
from typing import Any, Iterator

GENESIS_HASH = "0" * 64


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compute_entry_hash(
    prev_hash: str,
    ts: str,
    actor: str,
    channel: str,
    action: str,
    target: str,
    details_json: str,
) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "ts": ts,
            "actor": actor,
            "channel": channel,
            "action": action,
            "target": target,
            "details_json": details_json,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_audit(
    conn: sqlite3.Connection,
    *,
    actor: str,
    channel: str,
    action: str,
    target: str = "",
    details: dict[str, Any] | None = None,
    ts: str | None = None,
    commit: bool = True,
) -> dict[str, Any]:
    """Append an immutable hash-chained audit entry (supports joining caller's transaction)."""
    event_ts = ts or utc_now_iso()
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if commit:
        conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(row["entry_hash"]) if row else GENESIS_HASH
        entry_hash = _compute_entry_hash(prev_hash, event_ts, actor, channel, action, target, details_json)
        cur = conn.execute(
            """
            INSERT INTO audit_log (ts, actor, channel, action, target, details_json, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (event_ts, actor, channel, action, target, details_json, prev_hash, entry_hash),
        )
        if commit:
            conn.commit()
        return {
            "id": int(cur.lastrowid or 0),
            "ts": event_ts,
            "actor": actor,
            "channel": channel,
            "action": action,
            "target": target,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }
    except Exception:
        if commit:
            conn.rollback()
        raise


def verify_audit_chain(conn: sqlite3.Connection) -> dict[str, Any]:
    """Stream-verify full hash-chain integrity from genesis row to tip."""
    cur = conn.execute(
        """
        SELECT id, ts, actor, channel, action, target, details_json, prev_hash, entry_hash
        FROM audit_log
        ORDER BY id ASC
        """
    )
    expected_prev = GENESIS_HASH
    count = 0
    for row in cur:
        count += 1
        if str(row["prev_hash"]) != expected_prev:
            return {
                "valid": False,
                "total_entries": count,
                "last_hash": expected_prev,
                "first_broken_id": int(row["id"]),
                "reason": "prev_hash mismatch",
            }
        recomputed = _compute_entry_hash(
            str(row["prev_hash"]),
            str(row["ts"]),
            str(row["actor"]),
            str(row["channel"]),
            str(row["action"]),
            str(row["target"]),
            str(row["details_json"]),
        )
        if recomputed != str(row["entry_hash"]):
            return {
                "valid": False,
                "total_entries": count,
                "last_hash": expected_prev,
                "first_broken_id": int(row["id"]),
                "reason": "entry_hash mismatch",
            }
        expected_prev = str(row["entry_hash"])
    return {
        "valid": True,
        "total_entries": count,
        "last_hash": expected_prev,
        "first_broken_id": None,
        "reason": "",
    }


def iter_audit_jsonl(conn: sqlite3.Connection) -> Iterator[str]:
    """Yield deterministic JSON Lines without buffering the entire table in memory."""
    cur = conn.execute(
        """
        SELECT id, ts, actor, channel, action, target, details_json, prev_hash, entry_hash
        FROM audit_log
        ORDER BY id ASC
        """
    )
    for row in cur:
        record = {
            "id": int(row["id"]),
            "ts": row["ts"],
            "actor": row["actor"],
            "channel": row["channel"],
            "action": row["action"],
            "target": row["target"],
            "details": json.loads(row["details_json"]),
            "prev_hash": row["prev_hash"],
            "entry_hash": row["entry_hash"],
        }
        yield json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"


def export_audit_jsonl(conn: sqlite3.Connection) -> str:
    return "".join(iter_audit_jsonl(conn))
