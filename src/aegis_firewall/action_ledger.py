"""Durable v0.2 dispatch ledger (`IN_FLIGHT -> OUTCOME_UNKNOWN -> COMMITTED | FAILED`) and `generic_v1` telemetry."""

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
from typing import Any, Iterator, Literal
import uuid

ActionState = Literal["IN_FLIGHT", "OUTCOME_UNKNOWN", "COMMITTED", "FAILED"]
ResolvedState = Literal["COMMITTED", "FAILED"]
DigestMode = Literal["turn_scoped", "reconnect_resilient"]

STATE_IN_FLIGHT: ActionState = "IN_FLIGHT"
STATE_OUTCOME_UNKNOWN: ActionState = "OUTCOME_UNKNOWN"
STATE_COMMITTED: ActionState = "COMMITTED"
STATE_FAILED: ActionState = "FAILED"

VALID_ACTION_STATES: frozenset[str] = frozenset(
    {STATE_IN_FLIGHT, STATE_OUTCOME_UNKNOWN, STATE_COMMITTED, STATE_FAILED}
)
VALID_RESOLVED_STATES: frozenset[str] = frozenset({STATE_COMMITTED, STATE_FAILED})
VALID_DIGEST_MODES: frozenset[str] = frozenset({"turn_scoped", "reconnect_resilient"})

TELEMETRY_ACTION_CLAIMED = "ACTION_CLAIMED"
TELEMETRY_ACTION_REPLAYED = "ACTION_REPLAYED"
TELEMETRY_ACTION_IN_PROGRESS_REJECTED = "ACTION_IN_PROGRESS_REJECTED"
TELEMETRY_ACTION_OUTCOME_UNKNOWN = "ACTION_OUTCOME_UNKNOWN"
TELEMETRY_ACTION_COMMITTED = "ACTION_COMMITTED"
TELEMETRY_ACTION_FAILED = "ACTION_FAILED"
TELEMETRY_ACTION_RECONCILED = "ACTION_RECONCILED"
TELEMETRY_LATE_COMPLETION_AFTER_LEASE_EXPIRY = "LATE_COMPLETION_AFTER_LEASE_EXPIRY"


def canonical_jcs_str(obj: Any) -> str:
    """Serialize *obj* to canonical RFC 8785 JCS JSON, failing closed on NaN/Infinity."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_jcs_bytes(obj: Any) -> bytes:
    """Encode *obj* as UTF-8 canonical RFC 8785 JCS JSON bytes."""
    return canonical_jcs_str(obj).encode("utf-8")


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value.strip()


def _normalize_optional_str(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("optional string field must be str or None")
    stripped = value.strip()
    return stripped or None


def _normalize_hex_digest(value: str, field_name: str = "request_digest") -> str:
    norm = _require_non_empty_str(value, field_name).lower()
    if len(norm) != 64:
        raise ValueError(f"{field_name} must be a 64-character SHA-256 hex digest")
    try:
        int(norm, 16)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be valid hexadecimal") from exc
    return norm


@dataclass(frozen=True, slots=True)
class HostEnvelope:
    """Trusted host/gateway-injected context, kept strictly separate from model arguments."""

    tenant_id: str
    session_id: str | None = None
    turn_window: str | None = None
    tool_use_id: str | None = None
    domain_key: str | None = None
    trace_id: str | None = None
    biba_integrity: str = "HIGH"


def canonical_request_digest(
    envelope: HostEnvelope,
    tool_name: str,
    arguments: Any,
    *,
    mode: DigestMode = "turn_scoped",
) -> str:
    """Compute canonical SHA-256 JCS `request_digest` binding host envelope and tool call."""
    if not isinstance(envelope, HostEnvelope):
        raise TypeError("envelope must be a HostEnvelope instance")
    if mode not in VALID_DIGEST_MODES:
        raise ValueError(f"Unsupported digest mode: {mode!r}")

    tenant_id = _require_non_empty_str(envelope.tenant_id, "envelope.tenant_id")
    norm_tool_name = _require_non_empty_str(tool_name, "tool_name")

    if mode == "turn_scoped":
        session_id = _require_non_empty_str(envelope.session_id, "envelope.session_id")
        turn_window = _require_non_empty_str(envelope.turn_window, "envelope.turn_window")
        canonical_payload: dict[str, Any] = {
            "mode": "turn_scoped",
            "tenant_id": tenant_id,
            "session_id": session_id,
            "turn_window": turn_window,
            "tool_name": norm_tool_name,
            "arguments": arguments,
        }
    else:
        tool_use_id = _normalize_optional_str(envelope.tool_use_id)
        domain_key = _normalize_optional_str(envelope.domain_key)
        if tool_use_id is not None:
            canonical_payload = {
                "mode": "reconnect_resilient",
                "tenant_id": tenant_id,
                "tool_use_id": tool_use_id,
                "tool_name": norm_tool_name,
                "arguments": arguments,
            }
        elif domain_key is not None:
            canonical_payload = {
                "mode": "reconnect_resilient",
                "tenant_id": tenant_id,
                "domain_key": domain_key,
                "tool_name": norm_tool_name,
                "arguments": arguments,
            }
        else:
            raise ValueError("reconnect_resilient mode requires tool_use_id or domain_key")

    return hashlib.sha256(canonical_jcs_bytes(canonical_payload)).hexdigest()


class ActionLedgerStore:
    """Thread-safe SQLite WAL dispatch ledger implementing the closed v0.2 state machine."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = FULL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            yield conn
        finally:
            conn.close()

    @contextlib.contextmanager
    def _immediate_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                yield conn
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK;")
                raise
            else:
                conn.execute("COMMIT;")

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS action_dispatch_ledger (
                    request_digest TEXT PRIMARY KEY,
                    mode TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    session_id TEXT,
                    turn_window TEXT,
                    tool_use_id TEXT,
                    domain_key TEXT,
                    tool_name TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (
                        state IN ('IN_FLIGHT', 'OUTCOME_UNKNOWN', 'COMMITTED', 'FAILED')
                    ),
                    lease_expires_at_ms INTEGER NOT NULL,
                    receipt_json TEXT,
                    failure_reason TEXT,
                    approval_id TEXT,
                    trace_id TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_action_dispatch_tenant_state
                    ON action_dispatch_ledger(tenant_id, state);

                CREATE TABLE IF NOT EXISTS action_reconciliation_audit (
                    reconciliation_id TEXT PRIMARY KEY,
                    request_digest TEXT NOT NULL
                        REFERENCES action_dispatch_ledger(request_digest),
                    previous_state TEXT NOT NULL,
                    resolved_state TEXT NOT NULL CHECK (
                        resolved_state IN ('COMMITTED', 'FAILED')
                    ),
                    receipt_json TEXT,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    reconciled_at_ms INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_action_reconciliation_digest
                    ON action_reconciliation_audit(request_digest, reconciled_at_ms);

                CREATE TABLE IF NOT EXISTS aegis_telemetry_v1 (
                    trace_id TEXT NOT NULL,
                    span_id TEXT NOT NULL,
                    parent_span_id TEXT,
                    event_type TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    timestamp_unix REAL NOT NULL,
                    tenant_id TEXT NOT NULL,
                    attempt_id TEXT NOT NULL,
                    biba_integrity TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_aegis_telemetry_v1_trace_ts
                    ON aegis_telemetry_v1(trace_id, timestamp_unix);
                """
            )

    @staticmethod
    def _now_ms(now_ms: int | None) -> int:
        return int(now_ms) if now_ms is not None else int(time.time() * 1000)

    @staticmethod
    def _emit_telemetry(
        conn: sqlite3.Connection,
        *,
        trace_id: str,
        event_type: str,
        verdict: str,
        timestamp_ms: int,
        tenant_id: str,
        attempt_id: str,
        biba_integrity: str,
        payload: dict[str, Any],
    ) -> None:
        span_id = f"sp-{uuid.uuid4().hex[:16]}"
        conn.execute(
            """
            INSERT INTO aegis_telemetry_v1 (
                trace_id, span_id, parent_span_id, event_type, verdict,
                timestamp_unix, tenant_id, attempt_id, biba_integrity, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                trace_id,
                span_id,
                None,
                event_type,
                verdict,
                round(timestamp_ms / 1000.0, 6),
                tenant_id,
                attempt_id,
                biba_integrity,
                canonical_jcs_str(payload),
            ),
        )

    @staticmethod
    def _verify_and_consume_approval(
        conn: sqlite3.Connection,
        *,
        request_digest: str,
        cur_ms: int,
        approval_id: str | None,
        expected_approval_digest: str | None,
    ) -> str | None:
        if expected_approval_digest is not None:
            norm_expected = _normalize_hex_digest(
                expected_approval_digest, "expected_approval_digest"
            )
            if not hmac.compare_digest(norm_expected, request_digest):
                raise PermissionError("APPROVAL_DIGEST_MISMATCH")

        norm_approval_id = _normalize_optional_str(approval_id)
        if norm_approval_id is None:
            return None

        table_row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'approval_queue'"
        ).fetchone()
        if table_row is None:
            raise KeyError("APPROVAL_QUEUE_MISSING")

        apr = conn.execute(
            "SELECT approval_id, status, intent_hash, expires_at_ms FROM approval_queue WHERE approval_id = ?",
            (norm_approval_id,),
        ).fetchone()
        if apr is None:
            raise KeyError("APPROVAL_NOT_FOUND")
        if str(apr["status"]).strip().upper() != "PENDING":
            raise ValueError("APPROVAL_NOT_PENDING")
        if cur_ms > int(apr["expires_at_ms"]):
            conn.execute(
                "UPDATE approval_queue SET status = 'EXPIRED', decided_at_ms = ? "
                "WHERE approval_id = ? AND status = 'PENDING'",
                (cur_ms, norm_approval_id),
            )
            raise TimeoutError("APPROVAL_EXPIRED")

        bound_digest = _normalize_hex_digest(str(apr["intent_hash"]), "approval.intent_hash")
        if not hmac.compare_digest(bound_digest, request_digest):
            raise PermissionError("APPROVAL_DIGEST_MISMATCH")

        updated = conn.execute(
            "UPDATE approval_queue SET status = 'APPROVED', decided_at_ms = ? "
            "WHERE approval_id = ? AND status = 'PENDING'",
            (cur_ms, norm_approval_id),
        )
        if updated.rowcount != 1:
            raise ValueError("APPROVAL_CONCURRENTLY_CONSUMED")
        return norm_approval_id

    def claim_or_replay(
        self,
        envelope: HostEnvelope,
        tool_name: str,
        arguments: Any,
        *,
        mode: DigestMode = "turn_scoped",
        lease_seconds: float = 30.0,
        now_ms: int | None = None,
        approval_id: str | None = None,
        expected_approval_digest: str | None = None,
    ) -> dict[str, Any]:
        """Atomically claim a request digest for dispatch, replay a receipt, or halt/reject.

        When this method returns ``action == "REJECT_IN_PROGRESS"``, callers MUST NOT hold
        database connections open or dispatch duplicate downstream effects. Instead, back
        off with randomized jitter using ``retry_after_ms`` and retry ``claim_or_replay``.
        """
        if float(lease_seconds) <= 0.0:
            raise ValueError("lease_seconds must be > 0")

        request_digest = canonical_request_digest(envelope, tool_name, arguments, mode=mode)
        cur_ms = self._now_ms(now_ms)
        tenant_id = _require_non_empty_str(envelope.tenant_id, "envelope.tenant_id")
        session_id = _normalize_optional_str(envelope.session_id)
        turn_window = _normalize_optional_str(envelope.turn_window)
        tool_use_id = _normalize_optional_str(envelope.tool_use_id)
        domain_key = _normalize_optional_str(envelope.domain_key)
        trace_id = _normalize_optional_str(envelope.trace_id) or f"tr-{request_digest[:16]}"
        biba_integrity = _normalize_optional_str(envelope.biba_integrity) or "HIGH"
        norm_tool_name = _require_non_empty_str(tool_name, "tool_name")

        with self._immediate_tx() as conn:
            row = conn.execute(
                "SELECT * FROM action_dispatch_ledger WHERE request_digest = ?",
                (request_digest,),
            ).fetchone()

            if row is not None:
                state = str(row["state"])
                row_trace_id = str(row["trace_id"])
                row_tenant_id = str(row["tenant_id"])

                if state == STATE_COMMITTED:
                    receipt = json.loads(str(row["receipt_json"] or "{}"))
                    self._emit_telemetry(
                        conn,
                        trace_id=row_trace_id,
                        event_type=TELEMETRY_ACTION_REPLAYED,
                        verdict="REPLAY_RECEIPT",
                        timestamp_ms=cur_ms,
                        tenant_id=row_tenant_id,
                        attempt_id=request_digest,
                        biba_integrity=biba_integrity,
                        payload={
                            "request_digest": request_digest,
                            "tool_name": str(row["tool_name"]),
                            "state": STATE_COMMITTED,
                        },
                    )
                    return {
                        "action": "REPLAY_RECEIPT",
                        "request_digest": request_digest,
                        "state": STATE_COMMITTED,
                        "receipt": receipt,
                    }

                if state == STATE_OUTCOME_UNKNOWN:
                    return {
                        "action": "HALT_RECONCILE_REQUIRED",
                        "request_digest": request_digest,
                        "state": STATE_OUTCOME_UNKNOWN,
                    }

                if state == STATE_FAILED:
                    return {
                        "action": "HALT_RECONCILE_REQUIRED",
                        "request_digest": request_digest,
                        "state": STATE_FAILED,
                        "failure_reason": row["failure_reason"],
                    }

                if state == STATE_IN_FLIGHT:
                    lease_exp = int(row["lease_expires_at_ms"])
                    if cur_ms < lease_exp:
                        retry_after_ms = max(1, lease_exp - cur_ms)
                        self._emit_telemetry(
                            conn,
                            trace_id=row_trace_id,
                            event_type=TELEMETRY_ACTION_IN_PROGRESS_REJECTED,
                            verdict="REJECT_IN_PROGRESS",
                            timestamp_ms=cur_ms,
                            tenant_id=row_tenant_id,
                            attempt_id=request_digest,
                            biba_integrity=biba_integrity,
                            payload={
                                "request_digest": request_digest,
                                "tool_name": str(row["tool_name"]),
                                "retry_after_ms": retry_after_ms,
                            },
                        )
                        return {
                            "action": "REJECT_IN_PROGRESS",
                            "request_digest": request_digest,
                            "state": STATE_IN_FLIGHT,
                            "retry_after_ms": retry_after_ms,
                        }

                    # Expired IN_FLIGHT leases NEVER auto-reset to EXECUTE.
                    updated = conn.execute(
                        "UPDATE action_dispatch_ledger "
                        "SET state = ?, updated_at_ms = ? "
                        "WHERE request_digest = ? AND state = ?",
                        (STATE_OUTCOME_UNKNOWN, cur_ms, request_digest, STATE_IN_FLIGHT),
                    )
                    if updated.rowcount != 1:
                        raise RuntimeError("Failed to promote expired IN_FLIGHT lease")

                    self._emit_telemetry(
                        conn,
                        trace_id=row_trace_id,
                        event_type=TELEMETRY_ACTION_OUTCOME_UNKNOWN,
                        verdict="HALT_RECONCILE_REQUIRED",
                        timestamp_ms=cur_ms,
                        tenant_id=row_tenant_id,
                        attempt_id=request_digest,
                        biba_integrity=biba_integrity,
                        payload={
                            "request_digest": request_digest,
                            "tool_name": str(row["tool_name"]),
                            "reason": "LEASE_EXPIRED",
                            "lease_expires_at_ms": lease_exp,
                        },
                    )
                    return {
                        "action": "HALT_RECONCILE_REQUIRED",
                        "request_digest": request_digest,
                        "state": STATE_OUTCOME_UNKNOWN,
                    }

                raise ValueError(f"Unsupported ledger state: {state!r}")

            consumed_approval_id = self._verify_and_consume_approval(
                conn,
                request_digest=request_digest,
                cur_ms=cur_ms,
                approval_id=approval_id,
                expected_approval_digest=expected_approval_digest,
            )

            lease_expires_at_ms = cur_ms + max(1, int(round(float(lease_seconds) * 1000)))
            conn.execute(
                """
                INSERT INTO action_dispatch_ledger (
                    request_digest, mode, tenant_id, session_id, turn_window,
                    tool_use_id, domain_key, tool_name, state, lease_expires_at_ms,
                    receipt_json, failure_reason, approval_id, trace_id,
                    created_at_ms, updated_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_digest,
                    mode,
                    tenant_id,
                    session_id,
                    turn_window,
                    tool_use_id,
                    domain_key,
                    norm_tool_name,
                    STATE_IN_FLIGHT,
                    lease_expires_at_ms,
                    None,
                    None,
                    consumed_approval_id,
                    trace_id,
                    cur_ms,
                    cur_ms,
                ),
            )
            self._emit_telemetry(
                conn,
                trace_id=trace_id,
                event_type=TELEMETRY_ACTION_CLAIMED,
                verdict="EXECUTE",
                timestamp_ms=cur_ms,
                tenant_id=tenant_id,
                attempt_id=request_digest,
                biba_integrity=biba_integrity,
                payload={
                    "request_digest": request_digest,
                    "mode": mode,
                    "tool_name": norm_tool_name,
                    "lease_expires_at_ms": lease_expires_at_ms,
                    "approval_id": consumed_approval_id,
                },
            )
            return {
                "action": "EXECUTE",
                "request_digest": request_digest,
                "state": STATE_IN_FLIGHT,
                "lease_expires_at_ms": lease_expires_at_ms,
                "approval_id": consumed_approval_id,
            }

    def _transition_from_in_flight(
        self,
        request_digest: str,
        *,
        target_state: ActionState,
        receipt_json: str | None = None,
        failure_reason: str | None = None,
        event_type: str,
        verdict: str,
        telemetry_payload: dict[str, Any],
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        norm_digest = _normalize_hex_digest(request_digest)
        cur_ms = self._now_ms(now_ms)
        with self._immediate_tx() as conn:
            updated = conn.execute(
                """
                UPDATE action_dispatch_ledger
                SET state = ?, receipt_json = ?, failure_reason = ?, updated_at_ms = ?
                WHERE request_digest = ? AND state = 'IN_FLIGHT'
                """,
                (
                    target_state,
                    receipt_json,
                    failure_reason,
                    cur_ms,
                    norm_digest,
                ),
            )
            row = conn.execute(
                "SELECT state, tenant_id, trace_id, tool_name, lease_expires_at_ms "
                "FROM action_dispatch_ledger WHERE request_digest = ?",
                (norm_digest,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown request_digest: {norm_digest}")

            if updated.rowcount == 0:
                current_state = str(row["state"])
                if current_state == STATE_OUTCOME_UNKNOWN:
                    late_receipt = (
                        json.loads(receipt_json) if receipt_json is not None else None
                    )
                    self._emit_telemetry(
                        conn,
                        trace_id=str(row["trace_id"]),
                        event_type=TELEMETRY_LATE_COMPLETION_AFTER_LEASE_EXPIRY,
                        verdict="TRANSITION_BLOCKED_LEASE_EXPIRED",
                        timestamp_ms=cur_ms,
                        tenant_id=str(row["tenant_id"]),
                        attempt_id=norm_digest,
                        biba_integrity="HIGH",
                        payload={
                            "request_digest": norm_digest,
                            "tool_name": str(row["tool_name"]),
                            "attempted_state": target_state,
                            "current_state": STATE_OUTCOME_UNKNOWN,
                            "lease_expires_at_ms": int(row["lease_expires_at_ms"]),
                            "late_receipt": late_receipt,
                            "late_failure_reason": failure_reason,
                        },
                    )
                    return {
                        "request_digest": norm_digest,
                        "state": STATE_OUTCOME_UNKNOWN,
                        "transition_applied": False,
                        "blocked_reason": TELEMETRY_LATE_COMPLETION_AFTER_LEASE_EXPIRY,
                        "attempted_state": target_state,
                        "updated_at_ms": cur_ms,
                    }

                raise ValueError(
                    f"Cannot transition {norm_digest} from {current_state!r} to {target_state!r}"
                )

            if updated.rowcount != 1:
                raise ValueError(f"Concurrent state transition prevented for {norm_digest}")

            self._emit_telemetry(
                conn,
                trace_id=str(row["trace_id"]),
                event_type=event_type,
                verdict=verdict,
                timestamp_ms=cur_ms,
                tenant_id=str(row["tenant_id"]),
                attempt_id=norm_digest,
                biba_integrity="HIGH",
                payload={
                    "request_digest": norm_digest,
                    "tool_name": str(row["tool_name"]),
                    **telemetry_payload,
                },
            )
            return {
                "request_digest": norm_digest,
                "state": target_state,
                "transition_applied": True,
                "updated_at_ms": cur_ms,
            }

    def record_dispatch_unknown(
        self,
        request_digest: str,
        *,
        reason: str = "POST_DISPATCH_OUTCOME_UNKNOWN",
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Promote an `IN_FLIGHT` dispatch to `OUTCOME_UNKNOWN` after timeout or network drop."""
        norm_reason = _require_non_empty_str(reason, "reason")
        return self._transition_from_in_flight(
            request_digest,
            target_state=STATE_OUTCOME_UNKNOWN,
            failure_reason=norm_reason,
            event_type=TELEMETRY_ACTION_OUTCOME_UNKNOWN,
            verdict=STATE_OUTCOME_UNKNOWN,
            telemetry_payload={"reason": norm_reason},
            now_ms=now_ms,
        )

    def record_commit(
        self,
        request_digest: str,
        receipt: Any,
        *,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Finalize an `IN_FLIGHT` dispatch to `COMMITTED` with a canonical receipt."""
        receipt_json = canonical_jcs_str(receipt if receipt is not None else {})
        return self._transition_from_in_flight(
            request_digest,
            target_state=STATE_COMMITTED,
            receipt_json=receipt_json,
            event_type=TELEMETRY_ACTION_COMMITTED,
            verdict=STATE_COMMITTED,
            telemetry_payload={"receipt_sha256": hashlib.sha256(receipt_json.encode("utf-8")).hexdigest()},
            now_ms=now_ms,
        )

    def record_failure(
        self,
        request_digest: str,
        *,
        reason: str,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Finalize a deterministically rejected pre-commit dispatch as `FAILED`."""
        norm_reason = _require_non_empty_str(reason, "reason")
        return self._transition_from_in_flight(
            request_digest,
            target_state=STATE_FAILED,
            failure_reason=norm_reason,
            event_type=TELEMETRY_ACTION_FAILED,
            verdict=STATE_FAILED,
            telemetry_payload={"reason": norm_reason},
            now_ms=now_ms,
        )

    def reconcile_outcome(
        self,
        request_digest: str,
        resolved_state: ResolvedState,
        receipt_json: Any,
        actor: str,
        reason: str,
        *,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Explicitly resolve an `OUTCOME_UNKNOWN` row to `COMMITTED` or `FAILED` with audit."""
        norm_digest = _normalize_hex_digest(request_digest)
        if resolved_state not in VALID_RESOLVED_STATES:
            raise ValueError(f"resolved_state must be COMMITTED or FAILED, got {resolved_state!r}")
        norm_actor = _require_non_empty_str(actor, "actor")
        norm_reason = _require_non_empty_str(reason, "reason")
        cur_ms = self._now_ms(now_ms)

        canonical_receipt_str: str | None = None
        if resolved_state == STATE_COMMITTED:
            if isinstance(receipt_json, str):
                canonical_receipt_str = canonical_jcs_str(json.loads(receipt_json))
            elif receipt_json is None:
                canonical_receipt_str = canonical_jcs_str({})
            else:
                canonical_receipt_str = canonical_jcs_str(receipt_json)
        elif receipt_json is not None:
            canonical_receipt_str = (
                canonical_jcs_str(json.loads(receipt_json))
                if isinstance(receipt_json, str)
                else canonical_jcs_str(receipt_json)
            )

        reconciliation_id = f"rec-{uuid.uuid4().hex[:16]}"
        with self._immediate_tx() as conn:
            row = conn.execute(
                "SELECT state, tenant_id, trace_id, tool_name FROM action_dispatch_ledger WHERE request_digest = ?",
                (norm_digest,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown request_digest: {norm_digest}")
            if str(row["state"]) != STATE_OUTCOME_UNKNOWN:
                raise ValueError(
                    f"reconcile_outcome requires OUTCOME_UNKNOWN, got {row['state']!r}"
                )

            failure_val = norm_reason if resolved_state == STATE_FAILED else None
            updated = conn.execute(
                """
                UPDATE action_dispatch_ledger
                SET state = ?, receipt_json = ?, failure_reason = ?, updated_at_ms = ?
                WHERE request_digest = ? AND state = ?
                """,
                (
                    resolved_state,
                    canonical_receipt_str,
                    failure_val,
                    cur_ms,
                    norm_digest,
                    STATE_OUTCOME_UNKNOWN,
                ),
            )
            if updated.rowcount != 1:
                raise ValueError(f"Concurrent reconciliation prevented for {norm_digest}")

            conn.execute(
                """
                INSERT INTO action_reconciliation_audit (
                    reconciliation_id, request_digest, previous_state, resolved_state,
                    receipt_json, actor, reason, reconciled_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    reconciliation_id,
                    norm_digest,
                    STATE_OUTCOME_UNKNOWN,
                    resolved_state,
                    canonical_receipt_str,
                    norm_actor,
                    norm_reason,
                    cur_ms,
                ),
            )

            self._emit_telemetry(
                conn,
                trace_id=str(row["trace_id"]),
                event_type=TELEMETRY_ACTION_RECONCILED,
                verdict=resolved_state,
                timestamp_ms=cur_ms,
                tenant_id=str(row["tenant_id"]),
                attempt_id=norm_digest,
                biba_integrity="HIGH",
                payload={
                    "reconciliation_id": reconciliation_id,
                    "request_digest": norm_digest,
                    "tool_name": str(row["tool_name"]),
                    "previous_state": STATE_OUTCOME_UNKNOWN,
                    "resolved_state": resolved_state,
                    "actor": norm_actor,
                    "reason": norm_reason,
                },
            )
            return {
                "reconciliation_id": reconciliation_id,
                "request_digest": norm_digest,
                "previous_state": STATE_OUTCOME_UNKNOWN,
                "state": resolved_state,
                "reconciled_at_ms": cur_ms,
            }

    def get_record(self, request_digest: str) -> dict[str, Any] | None:
        """Fetch the current ledger record for *request_digest*, if present."""
        norm_digest = _normalize_hex_digest(request_digest)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM action_dispatch_ledger WHERE request_digest = ?",
                (norm_digest,),
            ).fetchone()
            if row is None:
                return None
            out = dict(row)
            out["receipt"] = json.loads(str(row["receipt_json"])) if row["receipt_json"] else None
            return out

    def list_reconciliations(self, request_digest: str | None = None) -> list[dict[str, Any]]:
        """Return immutable reconciliation audit records in chronological order."""
        with self._lock, self._connect() as conn:
            if request_digest is not None:
                norm_digest = _normalize_hex_digest(request_digest)
                rows = conn.execute(
                    "SELECT * FROM action_reconciliation_audit WHERE request_digest = ? ORDER BY reconciled_at_ms ASC",
                    (norm_digest,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM action_reconciliation_audit ORDER BY reconciled_at_ms ASC"
                ).fetchall()
            return [dict(r) for r in rows]
