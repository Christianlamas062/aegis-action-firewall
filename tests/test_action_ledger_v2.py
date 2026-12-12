"""Fault-injection and boundary tests for v0.2 `ActionLedgerStore` (`IN_FLIGHT -> OUTCOME_UNKNOWN -> COMMITTED | FAILED`)."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any

import pytest

from aegis_firewall import (
    ActionLedgerStore,
    FirewallLedger,
    HostEnvelope,
    canonical_request_digest,
)


def _envelope(
    *,
    tenant_id: str = "tenant-alpha",
    session_id: str | None = "sess-1",
    turn_window: str | None = "turn-001",
    tool_use_id: str | None = "tu-001",
    domain_key: str | None = None,
    trace_id: str | None = "tr-test-001",
) -> HostEnvelope:
    return HostEnvelope(
        tenant_id=tenant_id,
        session_id=session_id,
        turn_window=turn_window,
        tool_use_id=tool_use_id,
        domain_key=domain_key,
        trace_id=trace_id,
    )


def test_post_commit_socket_drop_transitions_to_outcome_unknown_and_halts_retry(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ledger_socket_drop.db"
    store = ActionLedgerStore(db_path)
    env = _envelope()
    args = {"account_id": "acct-99", "amount_cents": 2500, "currency": "USD"}

    claim = store.claim_or_replay(env, "payout_transfer", args, now_ms=1_000_000)
    assert claim["action"] == "EXECUTE"
    assert claim["state"] == "IN_FLIGHT"
    digest = claim["request_digest"]

    # Simulate bytes hitting downstream wire + post-dispatch socket drop
    unk = store.record_dispatch_unknown(
        digest,
        reason="TCP_RESET_AFTER_POST_DISPATCH",
        now_ms=1_000_250,
    )
    assert unk["state"] == "OUTCOME_UNKNOWN"

    # Retry must NEVER re-execute / double-charge
    retry = store.claim_or_replay(env, "payout_transfer", args, now_ms=1_000_500)
    assert retry == {
        "action": "HALT_RECONCILE_REQUIRED",
        "request_digest": digest,
        "state": "OUTCOME_UNKNOWN",
    }


def test_expired_in_flight_lease_crash_recovery_promotes_to_outcome_unknown(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ledger_lease_expiry.db"
    store = ActionLedgerStore(db_path)
    env = _envelope()
    args = {"order_id": "ord-42", "action": "capture"}

    first = store.claim_or_replay(
        env,
        "capture_payment",
        args,
        lease_seconds=1.0,
        now_ms=1_000_000,
    )
    assert first["action"] == "EXECUTE"
    digest = first["request_digest"]

    # Unexpired claim inside lease returns REJECT_IN_PROGRESS with retry_after_ms
    in_flight = store.claim_or_replay(env, "capture_payment", args, now_ms=1_000_400)
    assert in_flight["action"] == "REJECT_IN_PROGRESS"
    assert in_flight["retry_after_ms"] == 600

    # Crash past lease expiration -> promotes IN_FLIGHT -> OUTCOME_UNKNOWN, never EXECUTE
    after_crash = store.claim_or_replay(env, "capture_payment", args, now_ms=1_005_000)
    assert after_crash == {
        "action": "HALT_RECONCILE_REQUIRED",
        "request_digest": digest,
        "state": "OUTCOME_UNKNOWN",
    }

    rec = store.get_record(digest)
    assert rec is not None
    assert rec["state"] == "OUTCOME_UNKNOWN"


def test_stateless_client_reconnect_resilient_hits_same_digest_and_replays_receipt(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ledger_reconnect.db"
    store = ActionLedgerStore(db_path)
    args = {"invoice_id": "inv-700", "amount": 9900}

    env_sess1 = _envelope(session_id="sess-before-drop", turn_window="t-1", tool_use_id="tu-777")
    c1 = store.claim_or_replay(
        env_sess1,
        "charge_invoice",
        args,
        mode="reconnect_resilient",
        now_ms=2_000_000,
    )
    assert c1["action"] == "EXECUTE"
    digest = c1["request_digest"]

    receipt = {"charge_id": "ch_123", "status": "settled"}
    committed = store.record_commit(digest, receipt, now_ms=2_000_100)
    assert committed["state"] == "COMMITTED"

    # Reconnect arrives under a brand-new session_id and turn_window, same tool_use_id
    env_sess2 = _envelope(session_id="sess-after-reconnect", turn_window="t-99", tool_use_id="tu-777")
    replay = store.claim_or_replay(
        env_sess2,
        "charge_invoice",
        args,
        mode="reconnect_resilient",
        now_ms=2_001_000,
    )
    assert replay == {
        "action": "REPLAY_RECEIPT",
        "request_digest": digest,
        "state": "COMMITTED",
        "receipt": receipt,
    }

    # domain_key fallback when tool_use_id is None, and fail-closed when both missing
    env_dk = _envelope(tool_use_id=None, domain_key="stripe:invoice:inv-700")
    dk_digest = canonical_request_digest(env_dk, "charge_invoice", args, mode="reconnect_resilient")
    assert len(dk_digest) == 64

    env_missing = _envelope(tool_use_id=None, domain_key=None)
    with pytest.raises(ValueError, match="tool_use_id or domain_key"):
        canonical_request_digest(env_missing, "charge_invoice", args, mode="reconnect_resilient")


def test_concurrent_race_two_threads_single_execute_and_reject_in_progress(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ledger_race.db"
    store = ActionLedgerStore(db_path)
    env = _envelope(tool_use_id="tu-race-1")
    args = {"target": "orders", "row_id": 55}

    barrier = threading.Barrier(2)
    results: list[dict[str, Any]] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _worker() -> None:
        try:
            barrier.wait(timeout=5.0)
            res = store.claim_or_replay(
                env,
                "sql_update",
                args,
                lease_seconds=30.0,
                now_ms=3_000_000,
            )
            with lock:
                results.append(res)
        except BaseException as exc:  # pragma: no cover - surfaced by assert below
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker), threading.Thread(target=_worker)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)

    assert not errors
    assert len(results) == 2
    assert sorted(r["action"] for r in results) == ["EXECUTE", "REJECT_IN_PROGRESS"]
    rejected = next(r for r in results if r["action"] == "REJECT_IN_PROGRESS")
    assert rejected["retry_after_ms"] == 30_000


def test_toctou_approval_digest_mismatch_fails_closed_before_claim(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ledger_toctou.db"
    v1_ledger = FirewallLedger(db_path)
    v2_store = ActionLedgerStore(db_path)

    env = _envelope(session_id="sess-hitl-1", turn_window="turn-7", tool_use_id="tu-hitl-7")
    approved_args = {"query": "UPDATE orders SET status = 'shipped' WHERE id = 101"}
    tampered_args = {"query": "UPDATE orders SET status = 'refunded' WHERE id = 999"}

    approved_digest = canonical_request_digest(env, "sql_execute_safe", approved_args)
    tampered_digest = canonical_request_digest(env, "sql_execute_safe", tampered_args)
    assert approved_digest != tampered_digest

    event_id = v1_ledger.append_audit_event(
        session_id="sess-hitl-1",
        state_version=1,
        agent_role="WORKER",
        action_domain="SQL",
        action_tier=2,
        resource_target="orders",
        tainted_input=True,
        risk_score=80,
        dlp_findings=[],
        z3_verdict="PENDING_APPROVAL",
        z3_reason_codes=["RULE_BIBA_TAINT_REQUIRES_APPROVAL"],
        solver_latency_ms=1.0,
        sanitized_payload={"query": approved_args["query"]},
    )
    approval_id = v1_ledger.enqueue_approval(
        event_id=event_id,
        session_id="sess-hitl-1",
        state_version=1,
        action_domain="SQL",
        resource_target="orders",
        intent_hash=approved_digest,
        frozen_intent_json=json.dumps(approved_args),
        ttl_seconds=900,
    )

    # Attempt claim with tampered args -> must fail closed before claiming or consuming approval
    with pytest.raises(PermissionError, match="APPROVAL_DIGEST_MISMATCH"):
        v2_store.claim_or_replay(
            env,
            "sql_execute_safe",
            tampered_args,
            approval_id=approval_id,
        )

    assert v2_store.get_record(tampered_digest) is None
    assert v1_ledger.list_pending_approvals(session_id="sess-hitl-1")[0]["status"] == "PENDING"

    # Matching args succeed and atomically consume the single-use approval
    claimed = v2_store.claim_or_replay(
        env,
        "sql_execute_safe",
        approved_args,
        approval_id=approval_id,
    )
    assert claimed["action"] == "EXECUTE"
    assert claimed["approval_id"] == approval_id
    assert v1_ledger.list_pending_approvals(session_id="sess-hitl-1") == []

    with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
        status_row = conn.execute(
            "SELECT status FROM approval_queue WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()
        assert status_row == ("APPROVED",)


def test_outcome_unknown_reconciliation_commits_audit_and_replays_receipt(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ledger_reconcile.db"
    store = ActionLedgerStore(db_path)
    env = _envelope()
    args = {"wire_id": "wire-888"}

    claim = store.claim_or_replay(env, "send_wire", args, now_ms=5_000_000)
    digest = claim["request_digest"]
    store.record_dispatch_unknown(digest, reason="GATEWAY_TIMEOUT", now_ms=5_000_200)

    rec_res = store.reconcile_outcome(
        digest,
        "COMMITTED",
        {"tx_id": "tx-777", "settled": True},
        actor="secops-oncall",
        reason="Confirmed settled on downstream ledger",
        now_ms=5_001_000,
    )
    assert rec_res["previous_state"] == "OUTCOME_UNKNOWN"
    assert rec_res["state"] == "COMMITTED"

    audits = store.list_reconciliations(digest)
    assert len(audits) == 1
    assert audits[0]["actor"] == "secops-oncall"
    assert audits[0]["resolved_state"] == "COMMITTED"
    assert json.loads(audits[0]["receipt_json"]) == {"settled": True, "tx_id": "tx-777"}

    replay = store.claim_or_replay(env, "send_wire", args, now_ms=5_002_000)
    assert replay["action"] == "REPLAY_RECEIPT"
    assert replay["receipt"] == {"settled": True, "tx_id": "tx-777"}

    # Reconciling a deterministic FAILED row keeps HALT_RECONCILE_REQUIRED
    env_fail = _envelope(turn_window="turn-fail", tool_use_id="tu-fail")
    claim_fail = store.claim_or_replay(env_fail, "send_wire", {"wire_id": "wire-889"}, now_ms=5_003_000)
    d_fail = claim_fail["request_digest"]
    store.record_dispatch_unknown(d_fail, reason="TIMEOUT", now_ms=5_003_100)
    store.reconcile_outcome(
        d_fail,
        "FAILED",
        None,
        actor="secops-oncall",
        reason="Downstream confirmed no record created",
        now_ms=5_003_200,
    )
    halted = store.claim_or_replay(env_fail, "send_wire", {"wire_id": "wire-889"}, now_ms=5_003_300)
    assert halted["action"] == "HALT_RECONCILE_REQUIRED"
    assert halted["state"] == "FAILED"


def test_jcs_nan_infinity_rejected_and_model_arguments_cannot_spoof_envelope() -> None:
    env = _envelope(tenant_id="tenant-real", session_id="sess-real", turn_window="turn-real")

    with pytest.raises(ValueError):
        canonical_request_digest(env, "calc", {"x": float("nan")})
    with pytest.raises(ValueError):
        canonical_request_digest(env, "calc", {"x": float("inf")})

    spoofed_args = {
        "mode": "reconnect_resilient",
        "tenant_id": "tenant-spoofed",
        "session_id": "sess-spoofed",
        "turn_window": "turn-spoofed",
        "tool_use_id": "tu-spoofed",
    }
    d_real = canonical_request_digest(env, "tool_a", spoofed_args, mode="turn_scoped")
    env_other = _envelope(tenant_id="tenant-spoofed", session_id="sess-spoofed", turn_window="turn-spoofed")
    d_other = canonical_request_digest(env_other, "tool_a", spoofed_args, mode="turn_scoped")
    assert d_real != d_other


def test_generic_v1_telemetry_emits_all_events_and_reads_via_mode_ro(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ledger_telemetry.db"
    store = ActionLedgerStore(db_path)

    # 1. COMMITTED + REPLAYED + IN_PROGRESS_REJECTED
    env1 = _envelope(turn_window="t-1", tool_use_id="tu-1")
    c1 = store.claim_or_replay(env1, "tool_commit", {"k": 1}, now_ms=6_000_000)
    store.claim_or_replay(env1, "tool_commit", {"k": 1}, now_ms=6_000_050)
    store.record_commit(c1["request_digest"], {"ok": True}, now_ms=6_000_100)
    store.claim_or_replay(env1, "tool_commit", {"k": 1}, now_ms=6_000_200)

    # 2. FAILED
    env2 = _envelope(turn_window="t-2", tool_use_id="tu-2")
    c2 = store.claim_or_replay(env2, "tool_fail", {"k": 2}, now_ms=6_001_000)
    store.record_failure(c2["request_digest"], reason="HTTP_400_INVALID", now_ms=6_001_100)

    # 3. OUTCOME_UNKNOWN + RECONCILED
    env3 = _envelope(turn_window="t-3", tool_use_id="tu-3")
    c3 = store.claim_or_replay(env3, "tool_unk", {"k": 3}, now_ms=6_002_000)
    store.record_dispatch_unknown(c3["request_digest"], reason="SOCKET_DROP", now_ms=6_002_100)
    store.reconcile_outcome(
        c3["request_digest"],
        "COMMITTED",
        {"reconciled": True},
        actor="auditor-1",
        reason="Verified receipt",
        now_ms=6_002_200,
    )

    with contextlib.closing(
        sqlite3.connect(f"file:{db_path.resolve().as_posix()}?mode=ro", uri=True)
    ) as ro_conn:
        ro_conn.row_factory = sqlite3.Row
        ro_conn.execute("PRAGMA query_only = ON;")
        rows = ro_conn.execute(
            "SELECT trace_id, span_id, event_type, verdict, timestamp_unix, tenant_id, attempt_id, biba_integrity, payload_json "
            "FROM aegis_telemetry_v1 ORDER BY rowid ASC"
        ).fetchall()

    emitted_types = {str(r["event_type"]) for r in rows}
    assert emitted_types == {
        "ACTION_CLAIMED",
        "ACTION_REPLAYED",
        "ACTION_IN_PROGRESS_REJECTED",
        "ACTION_OUTCOME_UNKNOWN",
        "ACTION_COMMITTED",
        "ACTION_FAILED",
        "ACTION_RECONCILED",
    }
    for r in rows:
        assert r["tenant_id"] == "tenant-alpha"
        assert r["biba_integrity"] == "HIGH"
        assert isinstance(json.loads(str(r["payload_json"])), dict)


def test_late_worker_completion_after_lease_expiry_blocked_and_reconcilable(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "ledger_late_worker.db"
    store = ActionLedgerStore(db_path)

    # Case A: slow Worker A calls record_commit after lease expired & Worker B promoted to OUTCOME_UNKNOWN
    env_a = _envelope(turn_window="t-late-commit", tool_use_id="tu-late-commit")
    args_a = {"invoice_id": "inv-late-1", "amount_cents": 4500}
    claim_a = store.claim_or_replay(
        env_a,
        "settle_invoice",
        args_a,
        lease_seconds=1.0,
        now_ms=7_000_000,
    )
    assert claim_a["action"] == "EXECUTE"
    digest_a = claim_a["request_digest"]

    worker_b = store.claim_or_replay(
        env_a,
        "settle_invoice",
        args_a,
        lease_seconds=1.0,
        now_ms=7_005_000,
    )
    assert worker_b == {
        "action": "HALT_RECONCILE_REQUIRED",
        "request_digest": digest_a,
        "state": "OUTCOME_UNKNOWN",
    }

    late_commit = store.record_commit(
        digest_a,
        {"tx_id": "late-tx-1", "settled": True},
        now_ms=7_006_000,
    )
    assert late_commit == {
        "request_digest": digest_a,
        "state": "OUTCOME_UNKNOWN",
        "transition_applied": False,
        "blocked_reason": "LATE_COMPLETION_AFTER_LEASE_EXPIRY",
        "attempted_state": "COMMITTED",
        "updated_at_ms": 7_006_000,
    }

    rec_a = store.get_record(digest_a)
    assert rec_a is not None
    assert rec_a["state"] == "OUTCOME_UNKNOWN"
    assert rec_a["receipt"] is None

    # Case B: slow Worker A calls record_failure after lease expired & promoted to OUTCOME_UNKNOWN
    env_b = _envelope(turn_window="t-late-fail", tool_use_id="tu-late-fail")
    args_b = {"invoice_id": "inv-late-2", "amount_cents": 8900}
    claim_b = store.claim_or_replay(
        env_b,
        "settle_invoice",
        args_b,
        lease_seconds=1.0,
        now_ms=7_010_000,
    )
    digest_b = claim_b["request_digest"]

    worker_b2 = store.claim_or_replay(
        env_b,
        "settle_invoice",
        args_b,
        lease_seconds=1.0,
        now_ms=7_015_000,
    )
    assert worker_b2["state"] == "OUTCOME_UNKNOWN"

    late_fail = store.record_failure(
        digest_b,
        reason="DOWNSTREAM_TIMEOUT",
        now_ms=7_016_000,
    )
    assert late_fail == {
        "request_digest": digest_b,
        "state": "OUTCOME_UNKNOWN",
        "transition_applied": False,
        "blocked_reason": "LATE_COMPLETION_AFTER_LEASE_EXPIRY",
        "attempted_state": "FAILED",
        "updated_at_ms": 7_016_000,
    }

    rec_b = store.get_record(digest_b)
    assert rec_b is not None
    assert rec_b["state"] == "OUTCOME_UNKNOWN"

    with contextlib.closing(
        sqlite3.connect(f"file:{db_path.resolve().as_posix()}?mode=ro", uri=True)
    ) as ro_conn:
        ro_conn.row_factory = sqlite3.Row
        late_rows = ro_conn.execute(
            "SELECT attempt_id, verdict, payload_json FROM aegis_telemetry_v1 "
            "WHERE event_type = 'LATE_COMPLETION_AFTER_LEASE_EXPIRY' ORDER BY rowid ASC"
        ).fetchall()

    assert len(late_rows) == 2
    assert late_rows[0]["attempt_id"] == digest_a
    assert late_rows[0]["verdict"] == "TRANSITION_BLOCKED_LEASE_EXPIRED"
    payload_a = json.loads(str(late_rows[0]["payload_json"]))
    assert payload_a["attempted_state"] == "COMMITTED"
    assert payload_a["current_state"] == "OUTCOME_UNKNOWN"
    assert payload_a["late_receipt"] == {"settled": True, "tx_id": "late-tx-1"}

    assert late_rows[1]["attempt_id"] == digest_b
    assert late_rows[1]["verdict"] == "TRANSITION_BLOCKED_LEASE_EXPIRED"
    payload_b = json.loads(str(late_rows[1]["payload_json"]))
    assert payload_b["attempted_state"] == "FAILED"
    assert payload_b["current_state"] == "OUTCOME_UNKNOWN"
    assert payload_b["late_failure_reason"] == "DOWNSTREAM_TIMEOUT"

    # Explicit reconciliation still resolves both records cleanly
    reconciled_a = store.reconcile_outcome(
        digest_a,
        "COMMITTED",
        payload_a["late_receipt"],
        actor="ops-reconciler",
        reason="Confirmed late receipt captured in telemetry",
        now_ms=7_020_000,
    )
    assert reconciled_a["state"] == "COMMITTED"
    replay_a = store.claim_or_replay(env_a, "settle_invoice", args_a, now_ms=7_021_000)
    assert replay_a["action"] == "REPLAY_RECEIPT"
    assert replay_a["receipt"] == {"settled": True, "tx_id": "late-tx-1"}

    reconciled_b = store.reconcile_outcome(
        digest_b,
        "FAILED",
        None,
        actor="ops-reconciler",
        reason="Confirmed downstream did not settle",
        now_ms=7_022_000,
    )
    assert reconciled_b["state"] == "FAILED"
    halted_b = store.claim_or_replay(env_b, "settle_invoice", args_b, now_ms=7_023_000)
    assert halted_b["action"] == "HALT_RECONCILE_REQUIRED"
    assert halted_b["state"] == "FAILED"
