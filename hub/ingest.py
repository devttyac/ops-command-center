"""Host enrollment, Bearer auth, atomic BEGIN IMMEDIATE conflict/sequence guard & session pending."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
from typing import Any

from .audit import append_audit, utc_now_iso
from .auth import hash_token
from .models import HostEnrollIn, HostSnapshotIn, parse_utc_iso


class IngestError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def enroll_host(
    conn: sqlite3.Connection,
    spec: HostEnrollIn,
    *,
    actor: str = "admin",
    channel: str = "web",
) -> tuple[dict[str, Any], str]:
    """Enroll a new dynamic host and return (host_row, plaintext_api_key_once) atomically with audit."""
    raw_key = f"occ_host_{secrets.token_urlsafe(32)}"
    key_hash = hash_token(raw_key)
    now = utc_now_iso()
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            """
            INSERT INTO hosts (
                host_id, display_name, host_class, capabilities_json, api_key_hash,
                refresh_url, heartbeat_ttl_minutes, enabled, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                spec.host_id,
                spec.display_name,
                spec.host_class,
                json.dumps(sorted(set(spec.capabilities))),
                key_hash,
                spec.refresh_url or None,
                spec.heartbeat_ttl_minutes,
                now,
            ),
        )
        append_audit(
            conn,
            actor=actor,
            channel=channel,
            action="host.enroll",
            target=spec.host_id,
            details={"host_class": spec.host_class, "capabilities": list(spec.capabilities)},
            commit=False,
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    row = conn.execute("SELECT * FROM hosts WHERE host_id = ?", (spec.host_id,)).fetchone()
    return dict(row), raw_key


def rotate_host_key(
    conn: sqlite3.Connection, host_id: str, *, actor: str = "admin", channel: str = "web"
) -> str:
    raw_key = f"occ_host_{secrets.token_urlsafe(32)}"
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT host_id FROM hosts WHERE host_id = ?", (host_id,)).fetchone()
        if not row:
            conn.rollback()
            raise IngestError(404, f"Unknown host: {host_id}")
        conn.execute(
            "UPDATE hosts SET api_key_hash = ?, enabled = 1, revoked_at = NULL WHERE host_id = ?",
            (hash_token(raw_key), host_id),
        )
        append_audit(conn, actor=actor, channel=channel, action="host.rotate_key", target=host_id, commit=False)
        conn.commit()
    except IngestError:
        raise
    except Exception:
        conn.rollback()
        raise
    return raw_key


def revoke_host(
    conn: sqlite3.Connection, host_id: str, *, actor: str = "admin", channel: str = "web"
) -> None:
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT host_id FROM hosts WHERE host_id = ?", (host_id,)).fetchone()
        if not row:
            conn.rollback()
            raise IngestError(404, f"Unknown host: {host_id}")
        conn.execute(
            "UPDATE hosts SET enabled = 0, revoked_at = ? WHERE host_id = ?",
            (utc_now_iso(), host_id),
        )
        append_audit(conn, actor=actor, channel=channel, action="host.revoke", target=host_id, commit=False)
        conn.commit()
    except IngestError:
        raise
    except Exception:
        conn.rollback()
        raise


def authenticate_host(conn: sqlite3.Connection, host_id: str, bearer_token: str | None) -> dict[str, Any]:
    """Uniform 401 on any invalid/revoked/unknown host to avoid host enumeration."""
    if not bearer_token:
        raise IngestError(401, "Unauthorized host credentials")
    row = conn.execute("SELECT * FROM hosts WHERE host_id = ?", (host_id,)).fetchone()
    if not row or not int(row["enabled"]) or row["revoked_at"] is not None:
        raise IngestError(401, "Unauthorized host credentials")
    if not hmac.compare_digest(hash_token(bearer_token), str(row["api_key_hash"])):
        raise IngestError(401, "Unauthorized host credentials")
    return dict(row)


def _detect_git_conflicts(
    conn: sqlite3.Connection, current_host: str, git_pulse: list[dict[str, Any]]
) -> dict[str, str]:
    """Detect cross-host repo+branch divergence across ENABLED hosts only, keyed by (repo, branch, pair)."""
    conflicts: dict[str, str] = {}
    if not git_pulse:
        return conflicts

    rows = conn.execute(
        """
        SELECT hs.host_id, hs.payload_json
        FROM host_snapshots hs
        JOIN hosts h ON h.host_id = hs.host_id AND h.enabled = 1 AND h.revoked_at IS NULL
        JOIN (
            SELECT host_id, MAX(sequence_no) AS max_seq
            FROM host_snapshots
            WHERE host_id != ?
            GROUP BY host_id
        ) latest ON hs.host_id = latest.host_id AND hs.sequence_no = latest.max_seq
        """,
        (current_host,),
    ).fetchall()

    other_states: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for row in rows:
        try:
            payload = json.loads(str(row["payload_json"]))
        except json.JSONDecodeError:
            continue
        for gp in payload.get("git_pulse", []):
            key = (str(gp.get("repo", "")), str(gp.get("branch", "")))
            sha = str(gp.get("head_sha", ""))
            if key[0] and sha:
                other_states.setdefault(key, []).append((str(row["host_id"]), sha))

    for gp in git_pulse:
        repo = str(gp.get("repo", ""))
        branch = str(gp.get("branch", ""))
        sha = str(gp.get("head_sha", ""))
        if not repo or not sha:
            continue
        for other_host, other_sha in other_states.get((repo, branch), []):
            if other_sha and other_sha != sha:
                ordered = sorted(((current_host, sha[:8]), (other_host, other_sha[:8])), key=lambda item: item[0])
                pair = f"{ordered[0][0]}:{ordered[1][0]}"
                conflict_key = f"conflict:git:{repo}:{branch}:{pair}"
                conflicts[conflict_key] = (
                    f"{repo} ({branch}): {ordered[0][0]}@{ordered[0][1]} vs {ordered[1][0]}@{ordered[1][1]}"
                )
    return conflicts


def _upsert_pending_item(
    conn: sqlite3.Connection,
    *,
    canonical_key: str,
    category: str,
    source_host: str,
    source_type: str,
    title: str,
    detail: str,
    resume_cmd: str,
    collected_at: str,
    conflict_flag: int = 0,
    conflict_detail: str = "",
    reopen_on_recurrence: bool = False,
) -> None:
    now = utc_now_iso()
    if reopen_on_recurrence:
        conn.execute(
            """
            INSERT INTO pending_items (
                canonical_key, category, source_host, source_type, title, detail, resume_cmd,
                status, collected_at, freshness_state, conflict_flag, conflict_detail, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, 'fresh', ?, ?, ?)
            ON CONFLICT(canonical_key) DO UPDATE SET
                title = excluded.title,
                detail = excluded.detail,
                resume_cmd = excluded.resume_cmd,
                status = CASE
                    WHEN (excluded.source_type = 'conflict' AND pending_items.conflict_detail != excluded.conflict_detail)
                      OR (excluded.source_type != 'conflict' AND (pending_items.title != excluded.title OR pending_items.detail != excluded.detail))
                    THEN 'open'
                    ELSE pending_items.status
                END,
                collected_at = excluded.collected_at,
                freshness_state = 'fresh',
                conflict_flag = excluded.conflict_flag,
                conflict_detail = excluded.conflict_detail,
                updated_at = excluded.updated_at
            """,
            (
                canonical_key,
                category,
                source_host,
                source_type,
                title,
                detail,
                resume_cmd,
                collected_at,
                conflict_flag,
                conflict_detail,
                now,
            ),
        )
    else:
        conn.execute(
            """
            INSERT INTO pending_items (
                canonical_key, category, source_host, source_type, title, detail, resume_cmd,
                status, collected_at, freshness_state, conflict_flag, conflict_detail, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, 'fresh', ?, ?, ?)
            ON CONFLICT(canonical_key) DO UPDATE SET
                status = CASE
                    WHEN pending_items.status = 'done' AND pending_items.detail = 'resolved' THEN 'open'
                    ELSE pending_items.status
                END,
                title = excluded.title,
                detail = excluded.detail,
                resume_cmd = excluded.resume_cmd,
                collected_at = excluded.collected_at,
                freshness_state = 'fresh',
                conflict_flag = excluded.conflict_flag,
                conflict_detail = excluded.conflict_detail,
                updated_at = excluded.updated_at
            """,
            (
                canonical_key,
                category,
                source_host,
                source_type,
                title,
                detail,
                resume_cmd,
                collected_at,
                conflict_flag,
                conflict_detail,
                now,
            ),
        )


def ingest_snapshot(
    conn: sqlite3.Connection,
    host_id: str,
    snapshot: HostSnapshotIn,
    *,
    channel: str = "api",
) -> dict[str, Any]:
    """Atomic BEGIN IMMEDIATE validation, monotonic guard, conflict sync, and pending normalization."""
    payload = snapshot.model_dump()
    canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    content_sha = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    now = utc_now_iso()

    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT * FROM hosts WHERE host_id = ?", (host_id,)).fetchone()
        if not row or not int(row["enabled"]) or row["revoked_at"] is not None:
            conn.rollback()
            raise IngestError(401, "Unauthorized host credentials")

        caps = set(json.loads(str(row["capabilities_json"])))
        last_seq = int(row["last_sequence_no"] or 0)
        if snapshot.sequence_no <= last_seq:
            append_audit(
                conn,
                actor=host_id,
                channel=channel,
                action="snapshot.rejected_stale_sequence",
                target=host_id,
                details={"received_seq": snapshot.sequence_no, "last_seq": last_seq},
                commit=False,
            )
            conn.commit()
            raise IngestError(409, f"Stale sequence_no {snapshot.sequence_no} (must be > {last_seq})")

        incoming_dt = parse_utc_iso(snapshot.collected_at)
        last_collected_raw = row["last_collected_at"]
        if last_collected_raw:
            last_dt = parse_utc_iso(str(last_collected_raw))
            if incoming_dt < last_dt:
                append_audit(
                    conn,
                    actor=host_id,
                    channel=channel,
                    action="snapshot.rejected_stale_timestamp",
                    target=host_id,
                    details={"received_at": snapshot.collected_at, "last_collected_at": last_collected_raw},
                    commit=False,
                )
                conn.commit()
                raise IngestError(
                    409,
                    f"Out-of-order collected_at {snapshot.collected_at} (< {last_collected_raw})",
                )

        if snapshot.projects and "projects" not in caps:
            append_audit(
                conn,
                actor=host_id,
                channel=channel,
                action="snapshot.rejected_unauthorized_projects",
                target=host_id,
                commit=False,
            )
            conn.commit()
            raise IngestError(403, f"Host {host_id!r} lacks 'projects' capability")
        if snapshot.commitments and not ({"commitments", "projects"} & caps):
            append_audit(
                conn,
                actor=host_id,
                channel=channel,
                action="snapshot.rejected_unauthorized_commitments",
                target=host_id,
                commit=False,
            )
            conn.commit()
            raise IngestError(403, f"Host {host_id!r} lacks 'commitments' capability")
        if snapshot.renewals and not ({"renewals", "projects"} & caps):
            append_audit(
                conn,
                actor=host_id,
                channel=channel,
                action="snapshot.rejected_unauthorized_renewals",
                target=host_id,
                commit=False,
            )
            conn.commit()
            raise IngestError(403, f"Host {host_id!r} lacks 'renewals' capability")
        if snapshot.local_agents and "agents" not in caps:
            append_audit(
                conn,
                actor=host_id,
                channel=channel,
                action="snapshot.rejected_unauthorized_agents",
                target=host_id,
                commit=False,
            )
            conn.commit()
            raise IngestError(403, f"Host {host_id!r} lacks 'agents' capability")
        if snapshot.git_pulse and "git" not in caps:
            append_audit(
                conn,
                actor=host_id,
                channel=channel,
                action="snapshot.rejected_unauthorized_git",
                target=host_id,
                commit=False,
            )
            conn.commit()
            raise IngestError(403, f"Host {host_id!r} lacks 'git' capability")
        if snapshot.checkpoints and "checkpoints" not in caps:
            append_audit(
                conn,
                actor=host_id,
                channel=channel,
                action="snapshot.rejected_unauthorized_checkpoints",
                target=host_id,
                commit=False,
            )
            conn.commit()
            raise IngestError(403, f"Host {host_id!r} lacks 'checkpoints' capability")
        if snapshot.pending_pins and "checkpoints" not in caps:
            append_audit(
                conn,
                actor=host_id,
                channel=channel,
                action="snapshot.rejected_unauthorized_pending_pins",
                target=host_id,
                commit=False,
            )
            conn.commit()
            raise IngestError(403, f"Host {host_id!r} lacks 'checkpoints' capability")

        conflicts = _detect_git_conflicts(conn, host_id, payload.get("git_pulse", []))

        try:
            conn.execute(
                """
                INSERT INTO host_snapshots (host_id, sequence_no, collected_at, received_at, content_sha256, payload_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (host_id, snapshot.sequence_no, snapshot.collected_at, now, content_sha, canonical_json),
            )
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise IngestError(409, f"Duplicate sequence_no {snapshot.sequence_no}") from exc

        conn.execute(
            """
            UPDATE hosts
            SET last_seen_at = ?, last_collected_at = ?, last_sequence_no = ?
            WHERE host_id = ?
            """,
            (now, snapshot.collected_at, snapshot.sequence_no, host_id),
        )

        # Layer 1: Live local agents blocked / done waiting for operator
        active_agent_keys: set[str] = set()
        for ag in snapshot.local_agents:
            if ag.state in ("blocked", "done"):
                ckey = f"host:{host_id}:agent:{ag.workspace}:{ag.name}"
                active_agent_keys.add(ckey)
                label = "Blocked waiting on you" if ag.state == "blocked" else "Finished — review output"
                _upsert_pending_item(
                    conn,
                    canonical_key=ckey,
                    category="Session",
                    source_host=host_id,
                    source_type=f"agent_{ag.state}",
                    title=f"{ag.name} ({ag.kind}) — {label}",
                    detail=f"workspace={ag.workspace or 'default'} pane={ag.pane_id or '?'}",
                    resume_cmd="",
                    collected_at=snapshot.collected_at,
                    reopen_on_recurrence=True,
                )
        existing_agents = conn.execute(
            "SELECT id, canonical_key FROM pending_items WHERE source_host = ? AND source_type IN ('agent_blocked','agent_done') AND status IN ('open', 'snoozed')",
            (host_id,),
        ).fetchall()
        for hrow in existing_agents:
            if str(hrow["canonical_key"]) not in active_agent_keys:
                conn.execute(
                    "UPDATE pending_items SET status = 'done', snoozed_until = NULL, detail = 'resolved', updated_at = ? WHERE id = ?",
                    (now, int(hrow["id"])),
                )

        # Layer 2: Paused session checkpoints
        active_checkpoint_keys: set[str] = set()
        for cp in snapshot.checkpoints:
            ckey = f"host:{host_id}:checkpoint:{cp.handle}"
            active_checkpoint_keys.add(ckey)
            _upsert_pending_item(
                conn,
                canonical_key=ckey,
                category="Session",
                source_host=host_id,
                source_type="session_checkpoint",
                title=f"Resume: {cp.handle} ({cp.project or 'session'}, {cp.age_days}d)",
                detail=cp.first_step or f"branch={cp.branch}",
                resume_cmd="",
                collected_at=snapshot.collected_at,
            )
        for prow in conn.execute(
            "SELECT id, canonical_key FROM pending_items WHERE source_host = ? AND source_type = 'session_checkpoint' AND status IN ('open', 'snoozed')",
            (host_id,),
        ).fetchall():
            if str(prow["canonical_key"]) not in active_checkpoint_keys:
                conn.execute(
                    "UPDATE pending_items SET status = 'done', snoozed_until = NULL, detail = 'resolved', updated_at = ? WHERE id = ?",
                    (now, int(prow["id"])),
                )

        # Layer 3: Manual session pins (untrusted plain-text session_ref)
        active_pin_keys: set[str] = set()
        for pin in snapshot.pending_pins:
            ckey = f"host:{host_id}:pin:{pin.id}"
            active_pin_keys.add(ckey)
            _upsert_pending_item(
                conn,
                canonical_key=ckey,
                category="Session",
                source_host=host_id,
                source_type="session_pin",
                title=pin.title,
                detail=pin.detail or pin.session_ref,
                resume_cmd="",
                collected_at=snapshot.collected_at,
            )
        for prow in conn.execute(
            "SELECT id, canonical_key FROM pending_items WHERE source_host = ? AND source_type = 'session_pin' AND status IN ('open', 'snoozed')",
            (host_id,),
        ).fetchall():
            if str(prow["canonical_key"]) not in active_pin_keys:
                conn.execute(
                    "UPDATE pending_items SET status = 'done', snoozed_until = NULL, detail = 'resolved', updated_at = ? WHERE id = ?",
                    (now, int(prow["id"])),
                )

        # Git cross-host conflicts
        for ckey, c_detail in conflicts.items():
            _upsert_pending_item(
                conn,
                canonical_key=ckey,
                category="Cross-Host",
                source_host=host_id,
                source_type="conflict",
                title=f"Git divergence: {c_detail.split(':', 1)[0]}",
                detail=c_detail,
                resume_cmd="git status && git fetch origin",
                collected_at=snapshot.collected_at,
                conflict_flag=1,
                conflict_detail=c_detail,
                reopen_on_recurrence=True,
            )
        existing_conflicts = conn.execute(
            "SELECT id, canonical_key FROM pending_items WHERE source_type = 'conflict' AND status IN ('open', 'snoozed')",
        ).fetchall()
        for crow in existing_conflicts:
            ckey = str(crow["canonical_key"])
            parts = ckey.split(":")
            if len(parts) >= 5 and host_id in parts[-2:] and ckey not in conflicts:
                conn.execute(
                    "UPDATE pending_items SET status = 'done', snoozed_until = NULL, conflict_flag = 0, conflict_detail = '', updated_at = ? WHERE id = ?",
                    (now, int(crow["id"])),
                )

        # Authoritative project gates, commitments, and renewals
        if "projects" in caps:
            active_gate_keys: set[str] = set()
            for item in snapshot.projects:
                if "pending" in item.approval_status.lower():
                    ckey = f"project:attention:{host_id}:{item.id}:{item.stage}"
                    active_gate_keys.add(ckey)
                    _upsert_pending_item(
                        conn,
                        canonical_key=ckey,
                        category="Projects",
                        source_host=host_id,
                        source_type="project_gate",
                        title=f"Review pending: {item.title}",
                        detail=f"stage={item.stage} updated={item.updated}",
                        resume_cmd="",
                        collected_at=snapshot.collected_at,
                    )
            for prow in conn.execute(
                "SELECT id, canonical_key FROM pending_items WHERE source_host = ? AND source_type = 'project_gate' AND status IN ('open', 'snoozed')",
                (host_id,),
            ).fetchall():
                if str(prow["canonical_key"]) not in active_gate_keys:
                    conn.execute(
                        "UPDATE pending_items SET status = 'done', snoozed_until = NULL, detail = 'resolved', updated_at = ? WHERE id = ?",
                        (now, int(prow["id"])),
                    )

        if {"commitments", "projects"} & caps:
            active_commitment_keys: set[str] = set()
            for cmt in snapshot.commitments:
                if cmt.status.lower() in ("open", "waiting", "nudged") and (
                    cmt.direction == "owed-by-me" or cmt.age_days >= 7
                ):
                    ckey = f"project:commitment:{host_id}:{cmt.id}"
                    active_commitment_keys.add(ckey)
                    _upsert_pending_item(
                        conn,
                        canonical_key=ckey,
                        category="Projects",
                        source_host=host_id,
                        source_type="commitment",
                        title=f"[{cmt.direction}] {cmt.summary}",
                        detail=f"{cmt.counterparty} | due={cmt.due or '-'} | {cmt.age_days}d",
                        resume_cmd="",
                        collected_at=snapshot.collected_at,
                    )
            for prow in conn.execute(
                "SELECT id, canonical_key FROM pending_items WHERE source_host = ? AND source_type = 'commitment' AND status IN ('open', 'snoozed')",
                (host_id,),
            ).fetchall():
                if str(prow["canonical_key"]) not in active_commitment_keys:
                    conn.execute(
                        "UPDATE pending_items SET status = 'done', snoozed_until = NULL, detail = 'resolved', updated_at = ? WHERE id = ?",
                        (now, int(prow["id"])),
                    )

        if {"renewals", "projects"} & caps:
            active_renewal_keys: set[str] = set()
            for ren in snapshot.renewals:
                if ren.days_left <= 30:
                    ckey = f"project:renewal:{host_id}:{ren.item}"
                    active_renewal_keys.add(ckey)
                    _upsert_pending_item(
                        conn,
                        canonical_key=ckey,
                        category="Projects",
                        source_host=host_id,
                        source_type="renewal",
                        title=f"Renewal due in {ren.days_left}d: {ren.item}",
                        detail=f"due={ren.due}",
                        resume_cmd="",
                        collected_at=snapshot.collected_at,
                    )
            for prow in conn.execute(
                "SELECT id, canonical_key FROM pending_items WHERE source_host = ? AND source_type = 'renewal' AND status IN ('open', 'snoozed')",
                (host_id,),
            ).fetchall():
                if str(prow["canonical_key"]) not in active_renewal_keys:
                    conn.execute(
                        "UPDATE pending_items SET status = 'done', snoozed_until = NULL, detail = 'resolved', updated_at = ? WHERE id = ?",
                        (now, int(prow["id"])),
                    )

        append_audit(
            conn,
            actor=host_id,
            channel=channel,
            action="snapshot.ingested",
            target=host_id,
            details={
                "sequence_no": snapshot.sequence_no,
                "sha256": content_sha,
                "conflicts": len(conflicts),
            },
            commit=False,
        )
        conn.commit()
    except IngestError:
        raise
    except Exception:
        conn.rollback()
        raise

    return {
        "accepted": True,
        "host_id": host_id,
        "sequence_no": snapshot.sequence_no,
        "content_sha256": content_sha,
        "conflicts": list(conflicts.values()),
    }
