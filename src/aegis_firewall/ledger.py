"""SQLite WAL Audit Ledger, Biba session taint tracker, and HITL approval queue."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Iterator
import uuid

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS session_epochs (
    session_id TEXT PRIMARY KEY,
    state_version INTEGER NOT NULL DEFAULT 1,
    tainted_input INTEGER NOT NULL DEFAULT 0,
    taint_source TEXT,
    writes_in_epoch INTEGER NOT NULL DEFAULT 0,
    max_writes_per_epoch INTEGER NOT NULL DEFAULT 5,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS aegis_audit_events (
    seq_no INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL UNIQUE,
    source_product TEXT NOT NULL DEFAULT 'action-firewall',
    session_id TEXT NOT NULL,
    state_version INTEGER NOT NULL,
    agent_role TEXT NOT NULL,
    action_domain TEXT NOT NULL,
    action_tier INTEGER NOT NULL,
    resource_target TEXT NOT NULL,
    tainted_input INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    dlp_findings_json TEXT NOT NULL DEFAULT '[]',
    z3_verdict TEXT NOT NULL,
    z3_reason_codes_json TEXT NOT NULL DEFAULT '[]',
    solver_latency_ms REAL NOT NULL DEFAULT 0.0,
    sanitized_payload_json TEXT NOT NULL DEFAULT '{}',
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_session_time
    ON aegis_audit_events (session_id, created_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_audit_verdict_time
    ON aegis_audit_events (z3_verdict, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS approval_queue (
    approval_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE REFERENCES aegis_audit_events(event_id),
    session_id TEXT NOT NULL,
    state_version INTEGER NOT NULL,
    action_domain TEXT NOT NULL,
    resource_target TEXT NOT NULL,
    intent_hash TEXT NOT NULL,
    frozen_intent_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    reviewer_id TEXT,
    review_note TEXT,
    expires_at_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    decided_at_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_approval_status_exp
    ON approval_queue (status, expires_at_ms ASC);
"""


def _now_ms() -> int:
    return int(time.time() * 1000)


def _compute_event_hash(
    *,
    event_id: str,
    prev_hash: str,
    source_product: str,
    session_id: str,
    state_version: int,
    agent_role: str,
    action_domain: str,
    action_tier: int,
    resource_target: str,
    tainted_input: int,
    risk_score: int,
    dlp_findings_json: str,
    z3_verdict: str,
    z3_reason_codes_json: str,
    solver_latency_ms: float,
    sanitized_payload_json: str,
    created_at_ms: int,
) -> str:
    canonical = json.dumps(
        {
            "event_id": event_id,
            "prev_hash": prev_hash,
            "source_product": source_product,
            "session_id": session_id,
            "state_version": int(state_version),
            "agent_role": agent_role,
            "action_domain": action_domain,
            "action_tier": int(action_tier),
            "resource_target": resource_target,
            "tainted_input": int(tainted_input),
            "risk_score": int(risk_score),
            "dlp_findings_json": dlp_findings_json,
            "z3_verdict": z3_verdict,
            "z3_reason_codes_json": z3_reason_codes_json,
            "solver_latency_ms": float(solver_latency_ms),
            "sanitized_payload_json": sanitized_payload_json,
            "created_at_ms": int(created_at_ms),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SessionEpochState:
    """Current epoch version, Biba taint status, and write budget counters."""

    session_id: str
    state_version: int
    tainted_input: bool
    taint_source: str | None
    writes_in_epoch: int
    max_writes_per_epoch: int


class FirewallLedger:
    """Thread-safe SQLite WAL ledger closing every connection deterministically for Windows."""

    def __init__(self, db_path: str | Path, *, default_max_writes: int = 5) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._default_max_writes = int(default_max_writes)
        self._lock = threading.RLock()
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def get_or_create_session(
        self,
        session_id: str,
        *,
        max_writes_per_epoch: int | None = None,
    ) -> SessionEpochState:
        """Fetch active epoch state or atomically create a clean untainted session."""
        limit = (
            int(max_writes_per_epoch)
            if max_writes_per_epoch is not None
            else self._default_max_writes
        )
        now = _now_ms()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM session_epochs WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                conn.execute(
                    """
                    INSERT INTO session_epochs (
                        session_id, state_version, tainted_input, taint_source,
                        writes_in_epoch, max_writes_per_epoch, created_at_ms, updated_at_ms
                    ) VALUES (?, 1, 0, NULL, 0, ?, ?, ?)
                    """,
                    (session_id, limit, now, now),
                )
                return SessionEpochState(
                    session_id=session_id,
                    state_version=1,
                    tainted_input=False,
                    taint_source=None,
                    writes_in_epoch=0,
                    max_writes_per_epoch=limit,
                )
            return SessionEpochState(
                session_id=str(row["session_id"]),
                state_version=int(row["state_version"]),
                tainted_input=bool(row["tainted_input"]),
                taint_source=str(row["taint_source"]) if row["taint_source"] is not None else None,
                writes_in_epoch=int(row["writes_in_epoch"]),
                max_writes_per_epoch=int(row["max_writes_per_epoch"]),
            )

    def mark_session_tainted(self, session_id: str, source: str) -> SessionEpochState:
        """Mark session tainted under Biba integrity and bump epoch state_version."""
        now = _now_ms()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM session_epochs WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                conn.execute(
                    """
                    INSERT INTO session_epochs (
                        session_id, state_version, tainted_input, taint_source,
                        writes_in_epoch, max_writes_per_epoch, created_at_ms, updated_at_ms
                    ) VALUES (?, 2, 1, ?, 0, ?, ?, ?)
                    """,
                    (session_id, source, self._default_max_writes, now, now),
                )
            else:
                conn.execute(
                    """
                    UPDATE session_epochs
                    SET tainted_input = 1,
                        taint_source = ?,
                        state_version = state_version + 1,
                        updated_at_ms = ?
                    WHERE session_id = ?
                    """,
                    (source, now, session_id),
                )
            updated = conn.execute(
                "SELECT * FROM session_epochs WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            assert updated is not None
            return SessionEpochState(
                session_id=str(updated["session_id"]),
                state_version=int(updated["state_version"]),
                tainted_input=bool(updated["tainted_input"]),
                taint_source=str(updated["taint_source"]) if updated["taint_source"] is not None else None,
                writes_in_epoch=int(updated["writes_in_epoch"]),
                max_writes_per_epoch=int(updated["max_writes_per_epoch"]),
            )

    def increment_epoch_write(self, session_id: str) -> SessionEpochState:
        """Increment `writes_in_epoch` and advance `state_version` after a committed write."""
        now = _now_ms()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE session_epochs
                SET writes_in_epoch = writes_in_epoch + 1,
                    state_version = state_version + 1,
                    updated_at_ms = ?
                WHERE session_id = ?
                """,
                (now, session_id),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Unknown session_id: {session_id!r}")
            row = conn.execute(
                "SELECT * FROM session_epochs WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            assert row is not None
            return SessionEpochState(
                session_id=str(row["session_id"]),
                state_version=int(row["state_version"]),
                tainted_input=bool(row["tainted_input"]),
                taint_source=str(row["taint_source"]) if row["taint_source"] is not None else None,
                writes_in_epoch=int(row["writes_in_epoch"]),
                max_writes_per_epoch=int(row["max_writes_per_epoch"]),
            )

    def append_audit_event(
        self,
        *,
        session_id: str,
        state_version: int,
        agent_role: str,
        action_domain: str,
        action_tier: int,
        resource_target: str,
        tainted_input: bool,
        risk_score: int,
        dlp_findings: list[dict[str, Any]],
        z3_verdict: str,
        z3_reason_codes: list[str],
        solver_latency_ms: float,
        sanitized_payload: dict[str, Any],
        source_product: str = "action-firewall",
    ) -> str:
        """Append a SHA-256 hash-chained audit record and return its `event_id`."""
        event_id = f"evt-{uuid.uuid4().hex}"
        created_at_ms = _now_ms()
        dlp_json = json.dumps(dlp_findings, sort_keys=True, separators=(",", ":"))
        reasons_json = json.dumps(z3_reason_codes, sort_keys=True, separators=(",", ":"))
        payload_json = json.dumps(sanitized_payload, sort_keys=True, separators=(",", ":"))
        tainted_int = 1 if tainted_input else 0

        with self._lock, self._connect() as conn:
            last = conn.execute(
                "SELECT event_hash FROM aegis_audit_events ORDER BY seq_no DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["event_hash"]) if last is not None else "GENESIS"
            event_hash = _compute_event_hash(
                event_id=event_id,
                prev_hash=prev_hash,
                source_product=source_product,
                session_id=session_id,
                state_version=state_version,
                agent_role=agent_role,
                action_domain=action_domain,
                action_tier=action_tier,
                resource_target=resource_target,
                tainted_input=tainted_int,
                risk_score=risk_score,
                dlp_findings_json=dlp_json,
                z3_verdict=z3_verdict,
                z3_reason_codes_json=reasons_json,
                solver_latency_ms=float(solver_latency_ms),
                sanitized_payload_json=payload_json,
                created_at_ms=created_at_ms,
            )
            conn.execute(
                """
                INSERT INTO aegis_audit_events (
                    event_id, prev_hash, event_hash, source_product, session_id,
                    state_version, agent_role, action_domain, action_tier, resource_target,
                    tainted_input, risk_score, dlp_findings_json, z3_verdict,
                    z3_reason_codes_json, solver_latency_ms, sanitized_payload_json, created_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    prev_hash,
                    event_hash,
                    source_product,
                    session_id,
                    int(state_version),
                    agent_role,
                    action_domain,
                    int(action_tier),
                    resource_target,
                    tainted_int,
                    int(risk_score),
                    dlp_json,
                    z3_verdict,
                    reasons_json,
                    float(solver_latency_ms),
                    payload_json,
                    created_at_ms,
                ),
            )
        return event_id

    def verify_audit_chain(self) -> tuple[bool, str]:
        """Verify prev_hash linkage and canonical SHA-256 digests across every ledger row."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM aegis_audit_events ORDER BY seq_no ASC"
            ).fetchall()

        if not rows:
            return True, "EMPTY"

        expected_prev = "GENESIS"
        for row in rows:
            if str(row["prev_hash"]) != expected_prev:
                return False, f"Broken prev_hash link at seq_no={row['seq_no']}"
            recomputed = _compute_event_hash(
                event_id=str(row["event_id"]),
                prev_hash=str(row["prev_hash"]),
                source_product=str(row["source_product"]),
                session_id=str(row["session_id"]),
                state_version=int(row["state_version"]),
                agent_role=str(row["agent_role"]),
                action_domain=str(row["action_domain"]),
                action_tier=int(row["action_tier"]),
                resource_target=str(row["resource_target"]),
                tainted_input=int(row["tainted_input"]),
                risk_score=int(row["risk_score"]),
                dlp_findings_json=str(row["dlp_findings_json"]),
                z3_verdict=str(row["z3_verdict"]),
                z3_reason_codes_json=str(row["z3_reason_codes_json"]),
                solver_latency_ms=float(row["solver_latency_ms"]),
                sanitized_payload_json=str(row["sanitized_payload_json"]),
                created_at_ms=int(row["created_at_ms"]),
            )
            if not hmac.compare_digest(recomputed, str(row["event_hash"])):
                return False, f"SHA-256 digest mismatch at seq_no={row['seq_no']}"
            expected_prev = str(row["event_hash"])

        return True, f"VERIFIED ({len(rows)} events)"

    def enqueue_approval(
        self,
        *,
        event_id: str,
        session_id: str,
        state_version: int,
        action_domain: str,
        resource_target: str,
        intent_hash: str,
        frozen_intent_json: str,
        ttl_seconds: int = 900,
    ) -> str:
        """Persist a frozen HITL approval item linked to a PENDING_APPROVAL audit event."""
        approval_id = f"apr-{uuid.uuid4().hex}"
        now = _now_ms()
        expires_at_ms = now + (int(ttl_seconds) * 1000)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approval_queue (
                    approval_id, event_id, session_id, state_version, action_domain,
                    resource_target, intent_hash, frozen_intent_json, status,
                    expires_at_ms, created_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
                """,
                (
                    approval_id,
                    event_id,
                    session_id,
                    int(state_version),
                    action_domain,
                    resource_target,
                    intent_hash,
                    frozen_intent_json,
                    expires_at_ms,
                    now,
                ),
            )
        return approval_id

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        """Fetch an approval queue entry as a plain dictionary."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approval_queue WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_pending_approvals(self, session_id: str | None = None) -> list[dict[str, Any]]:
        """Return currently pending HITL approvals (optionally filtered by session_id)."""
        with self._lock, self._connect() as conn:
            if session_id is not None:
                rows = conn.execute(
                    """
                    SELECT approval_id, event_id, session_id, state_version, action_domain,
                           resource_target, intent_hash, status, expires_at_ms, created_at_ms
                    FROM approval_queue
                    WHERE status = 'PENDING' AND session_id = ?
                    ORDER BY created_at_ms ASC
                    """,
                    (session_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT approval_id, event_id, session_id, state_version, action_domain,
                           resource_target, intent_hash, status, expires_at_ms, created_at_ms
                    FROM approval_queue
                    WHERE status = 'PENDING'
                    ORDER BY created_at_ms ASC
                    """
                ).fetchall()
            return [dict(r) for r in rows]

    def decide_approval(
        self,
        approval_id: str,
        decision: str,
        reviewer_id: str,
        note: str = "",
        *,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Record HUMAN approval or rejection on a PENDING item, persisting EXPIRED fail-closed."""
        cleaned = decision.strip().upper()
        if cleaned not in {"APPROVED", "REJECTED"}:
            raise ValueError(f"Unsupported approval decision: {decision!r}")
        now = _now_ms() if now_ms is None else int(now_ms)
        expired = False
        result_row: dict[str, Any] | None = None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approval_queue WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown approval_id: {approval_id!r}")
            if str(row["status"]) != "PENDING":
                raise ValueError(f"Approval {approval_id} already finalized as {row['status']}")
            if now >= int(row["expires_at_ms"]):
                conn.execute(
                    "UPDATE approval_queue SET status = 'EXPIRED', decided_at_ms = ? WHERE approval_id = ?",
                    (now, approval_id),
                )
                expired = True
            else:
                conn.execute(
                    """
                    UPDATE approval_queue
                    SET status = ?, reviewer_id = ?, review_note = ?, decided_at_ms = ?
                    WHERE approval_id = ?
                    """,
                    (cleaned, reviewer_id, note, now, approval_id),
                )
                updated = conn.execute(
                    "SELECT * FROM approval_queue WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()
                assert updated is not None
                result_row = dict(updated)
        if expired:
            raise TimeoutError(f"Approval {approval_id} has expired")
        assert result_row is not None
        return result_row

    def mark_approval_expired(self, approval_id: str, *, now_ms: int | None = None) -> None:
        """Persist EXPIRED status on an unexecuted approval record."""
        now = _now_ms() if now_ms is None else int(now_ms)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE approval_queue
                SET status = 'EXPIRED', decided_at_ms = ?
                WHERE approval_id = ? AND status IN ('PENDING', 'APPROVED')
                """,
                (now, approval_id),
            )

    def claim_approval_for_execution(
        self,
        approval_id: str,
        reviewer_id: str,
        *,
        note: str = "",
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Atomically verify non-expiration and claim PENDING/APPROVED -> EXECUTED once only."""
        now = _now_ms() if now_ms is None else int(now_ms)
        expired = False
        claimed_row: dict[str, Any] | None = None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM approval_queue WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown approval_id: {approval_id!r}")
            status = str(row["status"])
            if status not in {"PENDING", "APPROVED"}:
                raise ValueError(f"Approval {approval_id} already finalized as {status}")
            if now > int(row["expires_at_ms"]):
                conn.execute(
                    "UPDATE approval_queue SET status = 'EXPIRED', decided_at_ms = ? WHERE approval_id = ?",
                    (now, approval_id),
                )
                expired = True
            else:
                cur = conn.execute(
                    """
                    UPDATE approval_queue
                    SET status = 'EXECUTED',
                        reviewer_id = ?,
                        review_note = ?,
                        decided_at_ms = ?
                    WHERE approval_id = ? AND status IN ('PENDING', 'APPROVED')
                    """,
                    (reviewer_id, note, now, approval_id),
                )
                if cur.rowcount != 1:
                    raise ValueError(f"Approval {approval_id} could not be atomically claimed")
                updated = conn.execute(
                    "SELECT * FROM approval_queue WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()
                assert updated is not None
                claimed_row = dict(updated)
        if expired:
            raise TimeoutError(f"Approval {approval_id} has expired")
        assert claimed_row is not None
        return claimed_row

    def mark_approval_executed(self, approval_id: str) -> None:
        """Transition an APPROVED queue item to EXECUTED atomically."""
        now = _now_ms()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE approval_queue
                SET status = 'EXECUTED', decided_at_ms = COALESCE(decided_at_ms, ?)
                WHERE approval_id = ? AND status = 'APPROVED'
                """,
                (now, approval_id),
            )
            if cur.rowcount == 0:
                raise ValueError(f"Approval {approval_id} is not in APPROVED state")

    def get_overview_stats(self) -> dict[str, Any]:
        """Compute aggregate audit metrics, pending approval count, and live SHA-256 verification."""
        now = _now_ms()
        with self._lock, self._connect() as conn:
            total_events = int(
                conn.execute("SELECT COUNT(*) FROM aegis_audit_events").fetchone()[0]
            )
            verdict_counts = {
                "COMMIT": 0,
                "DENY": 0,
                "QUARANTINE": 0,
                "PENDING_APPROVAL": 0,
            }
            for row in conn.execute(
                "SELECT z3_verdict, COUNT(*) AS cnt FROM aegis_audit_events GROUP BY z3_verdict"
            ).fetchall():
                verdict_counts[str(row["z3_verdict"])] = int(row["cnt"])
            avg_row = conn.execute(
                "SELECT COALESCE(AVG(solver_latency_ms), 0.0) FROM aegis_audit_events"
            ).fetchone()
            avg_latency = round(float(avg_row[0]), 3)
            pending_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM approval_queue WHERE status = 'PENDING' AND expires_at_ms > ?",
                    (now,),
                ).fetchone()[0]
            )
        chain_ok, chain_detail = self.verify_audit_chain()
        return {
            "total_events": total_events,
            "verdict_counts": verdict_counts,
            "avg_solver_latency_ms": avg_latency,
            "pending_approvals": pending_count,
            "chain_verified": chain_ok,
            "chain_detail": chain_detail,
        }

    def list_audit_events(
        self,
        *,
        verdict: str | None = None,
        domain: str | None = None,
        session_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Query recent audit ledger events with optional verdict, domain, and session filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if verdict is not None and verdict.strip():
            clauses.append("z3_verdict = ?")
            params.append(verdict.strip().upper())
        if domain is not None and domain.strip():
            clauses.append("action_domain = ?")
            params.append(domain.strip().upper())
        if session_id is not None and session_id.strip():
            clauses.append("session_id = ?")
            params.append(session_id.strip())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(int(limit), 500))
        safe_offset = max(0, int(offset))
        sql = (
            "SELECT * FROM aegis_audit_events "
            f"{where_sql} "
            "ORDER BY created_at_ms DESC, seq_no DESC LIMIT ? OFFSET ?"
        )
        params.extend([safe_limit, safe_offset])

        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            results.append(
                {
                    "seq_no": int(r["seq_no"]),
                    "event_id": str(r["event_id"]),
                    "prev_hash": str(r["prev_hash"]),
                    "event_hash": str(r["event_hash"]),
                    "source_product": str(r["source_product"]),
                    "session_id": str(r["session_id"]),
                    "state_version": int(r["state_version"]),
                    "agent_role": str(r["agent_role"]),
                    "action_domain": str(r["action_domain"]),
                    "action_tier": int(r["action_tier"]),
                    "resource_target": str(r["resource_target"]),
                    "tainted_input": bool(r["tainted_input"]),
                    "risk_score": int(r["risk_score"]),
                    "dlp_findings": json.loads(str(r["dlp_findings_json"] or "[]")),
                    "z3_verdict": str(r["z3_verdict"]),
                    "z3_reason_codes": json.loads(str(r["z3_reason_codes_json"] or "[]")),
                    "solver_latency_ms": float(r["solver_latency_ms"]),
                    "sanitized_payload": json.loads(str(r["sanitized_payload_json"] or "{}")),
                    "created_at_ms": int(r["created_at_ms"]),
                }
            )
        return results

    def list_sessions(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """List active session epoch metadata ordered by latest update descending."""
        safe_limit = max(1, min(int(limit), 500))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM session_epochs ORDER BY updated_at_ms DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
        return [
            {
                "session_id": str(r["session_id"]),
                "state_version": int(r["state_version"]),
                "tainted_input": bool(r["tainted_input"]),
                "taint_source": str(r["taint_source"]) if r["taint_source"] is not None else None,
                "writes_in_epoch": int(r["writes_in_epoch"]),
                "max_writes_per_epoch": int(r["max_writes_per_epoch"]),
                "created_at_ms": int(r["created_at_ms"]),
                "updated_at_ms": int(r["updated_at_ms"]),
            }
            for r in rows
        ]

    def list_approvals(
        self,
        *,
        status: str | None = "PENDING",
        session_id: str | None = None,
        now_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """List approval queue records with server-computed TTL countdown and frozen intent details."""
        cur_ms = _now_ms() if now_ms is None else int(now_ms)
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None and status.strip() and status.strip().upper() != "ALL":
            clauses.append("q.status = ?")
            params.append(status.strip().upper())
        if session_id is not None and session_id.strip():
            clauses.append("q.session_id = ?")
            params.append(session_id.strip())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            "SELECT q.*, e.z3_reason_codes_json, e.risk_score, e.tainted_input "
            "FROM approval_queue q "
            "LEFT JOIN aegis_audit_events e ON q.event_id = e.event_id "
            f"{where_sql} "
            "ORDER BY q.created_at_ms DESC"
        )
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()

        items: list[dict[str, Any]] = []
        for r in rows:
            exp_ms = int(r["expires_at_ms"])
            expires_in_seconds = max(0, (exp_ms - cur_ms) // 1000)
            items.append(
                {
                    "approval_id": str(r["approval_id"]),
                    "event_id": str(r["event_id"]),
                    "session_id": str(r["session_id"]),
                    "state_version": int(r["state_version"]),
                    "action_domain": str(r["action_domain"]),
                    "resource_target": str(r["resource_target"]),
                    "intent_hash": str(r["intent_hash"]),
                    "frozen_intent": json.loads(str(r["frozen_intent_json"] or "{}")),
                    "status": str(r["status"]),
                    "reviewer_id": str(r["reviewer_id"]) if r["reviewer_id"] is not None else None,
                    "review_note": str(r["review_note"]) if r["review_note"] is not None else None,
                    "expires_at_ms": exp_ms,
                    "expires_in_seconds": expires_in_seconds,
                    "created_at_ms": int(r["created_at_ms"]),
                    "decided_at_ms": int(r["decided_at_ms"]) if r["decided_at_ms"] is not None else None,
                    "z3_reason_codes": json.loads(str(r["z3_reason_codes_json"] or "[]")),
                    "risk_score": int(r["risk_score"]) if r["risk_score"] is not None else 0,
                    "tainted_input": bool(r["tainted_input"] or 0),
                }
            )
        return items
