"""Unit tests for SQLite WAL `FirewallLedger` SHA-256 chain integrity and approval queue."""

from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from aegis_firewall.ledger import FirewallLedger


def test_ledger_chain_integrity_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "aegis_firewall.db"
    ledger = FirewallLedger(db_path)

    with sqlite3.connect(str(db_path)) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"

    ledger.get_or_create_session("sess-ledger-1")
    for idx in range(3):
        ledger.append_audit_event(
            session_id="sess-ledger-1",
            state_version=idx + 1,
            agent_role="WORKER",
            action_domain="SQL",
            action_tier=1,
            resource_target="SELECT:orders",
            tainted_input=False,
            risk_score=0,
            dlp_findings=[],
            z3_verdict="COMMIT",
            z3_reason_codes=["ALL_INVARIANTS_PROVED"],
            solver_latency_ms=1.25,
            sanitized_payload={"step": idx},
        )

    ok, detail = ledger.verify_audit_chain()
    assert ok is True
    assert "3 events" in detail

    # Tamper 1 byte directly in SQLite and verify cryptographic mismatch is detected
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE aegis_audit_events SET sanitized_payload_json = '{\"step\":9}' WHERE seq_no = 2"
        )
        conn.commit()

    tampered_ok, tampered_detail = ledger.verify_audit_chain()
    assert tampered_ok is False
    assert "seq_no=2" in tampered_detail


def test_approval_queue_expiration_and_transitions(tmp_path: Path) -> None:
    ledger = FirewallLedger(tmp_path / "aegis_firewall.db")
    ledger.get_or_create_session("sess-apr-1")
    evt_id = ledger.append_audit_event(
        session_id="sess-apr-1",
        state_version=1,
        agent_role="WORKER",
        action_domain="SQL",
        action_tier=2,
        resource_target="UPDATE:orders",
        tainted_input=True,
        risk_score=10,
        dlp_findings=[],
        z3_verdict="PENDING_APPROVAL",
        z3_reason_codes=["RULE_BIBA_TAINT_REQUIRES_APPROVAL"],
        solver_latency_ms=1.1,
        sanitized_payload={"operation": "UPDATE"},
    )
    apr_id = ledger.enqueue_approval(
        event_id=evt_id,
        session_id="sess-apr-1",
        state_version=1,
        action_domain="SQL",
        resource_target="UPDATE:orders",
        intent_hash="b" * 64,
        frozen_intent_json='{"query":"UPDATE orders SET status=\'shipped\' WHERE id=42"}',
        ttl_seconds=900,
    )

    pending = ledger.list_pending_approvals("sess-apr-1")
    assert len(pending) == 1
    assert pending[0]["approval_id"] == apr_id

    approved = ledger.decide_approval(apr_id, "APPROVED", reviewer_id="sec-admin")
    assert approved["status"] == "APPROVED"
    ledger.mark_approval_executed(apr_id)
    assert ledger.list_pending_approvals("sess-apr-1") == []

    # Expired approval fails closed with TimeoutError
    evt_id2 = ledger.append_audit_event(
        session_id="sess-apr-1",
        state_version=1,
        agent_role="WORKER",
        action_domain="SQL",
        action_tier=2,
        resource_target="UPDATE:orders",
        tainted_input=True,
        risk_score=10,
        dlp_findings=[],
        z3_verdict="PENDING_APPROVAL",
        z3_reason_codes=["RULE_BIBA_TAINT_REQUIRES_APPROVAL"],
        solver_latency_ms=1.1,
        sanitized_payload={"operation": "UPDATE"},
    )
    expired_id = ledger.enqueue_approval(
        event_id=evt_id2,
        session_id="sess-apr-1",
        state_version=1,
        action_domain="SQL",
        resource_target="UPDATE:orders",
        intent_hash="c" * 64,
        frozen_intent_json="{}",
        ttl_seconds=0,
    )
    with pytest.raises(TimeoutError):
        ledger.decide_approval(expired_id, "APPROVED", reviewer_id="sec-admin")
    expired_row = ledger.get_approval(expired_id)
    assert expired_row is not None
    assert expired_row["status"] == "EXPIRED"
