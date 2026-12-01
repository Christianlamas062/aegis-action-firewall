"""Unit tests for Z3 policy arbitrator `unsat_core()` invariants and HMAC capability tokens."""

from __future__ import annotations

from aegis_firewall.z3_arbitrator import (
    ActionFacts,
    CapabilityTokenSigner,
    TIER_DESTRUCTIVE,
    TIER_READ,
    TIER_WRITE_SCOPED,
    TIER_WRITE_SENSITIVE,
    evaluate_z3_policy,
)


def test_z3_policy_invariants_and_latency() -> None:
    # 1. Clean read -> COMMIT < 50ms
    verdict, reasons, latency = evaluate_z3_policy(
        ActionFacts(domain="SQL", action_tier=TIER_READ, row_limit=100, max_select_rows=500)
    )
    assert verdict == "COMMIT"
    assert reasons == ["ALL_INVARIANTS_PROVED"]
    assert latency < 50.0

    # 2. Outbound secret -> QUARANTINE (hard invariant, even if human_approved=True)
    v_q, r_q, l_q = evaluate_z3_policy(
        ActionFacts(
            domain="HTTP",
            action_tier=TIER_WRITE_SCOPED,
            outbound_secret_detected=True,
            human_approved=True,
        )
    )
    assert v_q == "QUARANTINE"
    assert "RULE_DLP_NO_SECRETS" in r_q
    assert l_q < 50.0

    # 3. Hard DENY checks + exact unsat_core rule codes
    v_budget, r_budget, _ = evaluate_z3_policy(
        ActionFacts(
            domain="SQL",
            action_tier=TIER_WRITE_SCOPED,
            is_write_sql=True,
            writes_in_epoch=5,
            max_writes_per_epoch=5,
        )
    )
    assert v_budget == "DENY"
    assert "RULE_EPOCH_WRITE_BUDGET" in r_budget

    v_ssrf, r_ssrf, _ = evaluate_z3_policy(
        ActionFacts(
            domain="HTTP",
            action_tier=TIER_READ,
            is_https=True,
            is_private_ip=True,
            domain_allowed=True,
        )
    )
    assert v_ssrf == "DENY"
    assert "RULE_HTTP_ALLOWLIST_NO_SSRF" in r_ssrf

    v_bytes, r_bytes, _ = evaluate_z3_policy(
        ActionFacts(
            domain="HTTP",
            action_tier=TIER_WRITE_SCOPED,
            payload_bytes=70000,
            max_payload_bytes=65536,
        )
    )
    assert v_bytes == "DENY"
    assert "RULE_HTTP_MAX_BYTES" in r_bytes

    v_dest, r_dest, _ = evaluate_z3_policy(
        ActionFacts(domain="SQL", action_tier=TIER_DESTRUCTIVE, is_ddl=True)
    )
    assert v_dest == "DENY"
    assert "RULE_NO_DESTRUCTIVE_TIER" in r_dest

    # 4. Phase 2 Biba taint & HITL escalation -> PENDING_APPROVAL -> COMMIT when approved
    v_taint, r_taint, _ = evaluate_z3_policy(
        ActionFacts(
            domain="SQL",
            action_tier=TIER_WRITE_SCOPED,
            is_write_sql=True,
            requires_where=True,
            has_where=True,
            tainted_input=True,
            human_approved=False,
        )
    )
    assert v_taint == "PENDING_APPROVAL"
    assert "RULE_BIBA_TAINT_REQUIRES_APPROVAL" in r_taint

    v_pii, r_pii, _ = evaluate_z3_policy(
        ActionFacts(
            domain="HTTP",
            action_tier=TIER_WRITE_SENSITIVE,
            pii_detected=True,
            risk_score=75,
            human_approved=False,
        )
    )
    assert v_pii == "PENDING_APPROVAL"
    assert "RULE_HITL_ESCALATION_REQUIRED" in r_pii

    v_approved, r_approved, _ = evaluate_z3_policy(
        ActionFacts(
            domain="SQL",
            action_tier=TIER_WRITE_SCOPED,
            is_write_sql=True,
            requires_where=True,
            has_where=True,
            tainted_input=True,
            human_approved=True,
        )
    )
    assert v_approved == "COMMIT"
    assert r_approved == ["ALL_INVARIANTS_PROVED"]


def test_capability_token_signer_verification_and_anti_replay() -> None:
    signer = CapabilityTokenSigner("test-master-hmac-key-32-bytes-long")
    intent_hash = "a" * 64
    token = signer.mint(
        session_id="sess-1",
        state_version=2,
        intent_hash=intent_hash,
        ttl_ms=5000,
        now_ms=10000,
    )

    assert signer.verify(
        token,
        expected_session_id="sess-1",
        expected_state_version=2,
        expected_intent_hash=intent_hash,
        now_ms=12000,
    ) == (True, "OK")

    # Tampered signature rejected
    bad_sig = token[:-4] + ("0000" if not token.endswith("0000") else "1111")
    ok, reason = signer.verify(
        bad_sig,
        expected_session_id="sess-1",
        expected_state_version=2,
        expected_intent_hash=intent_hash,
        now_ms=12000,
    )
    assert ok is False
    assert reason == "INVALID_CAP_SIGNATURE"

    # Expired rejected
    ok_exp, r_exp = signer.verify(
        token,
        expected_session_id="sess-1",
        expected_state_version=2,
        expected_intent_hash=intent_hash,
        now_ms=15001,
    )
    assert ok_exp is False
    assert r_exp == "CAP_TOKEN_EXPIRED"

    # Anti-replay stale state_version rejected
    ok_ver, r_ver = signer.verify(
        token,
        expected_session_id="sess-1",
        expected_state_version=3,
        expected_intent_hash=intent_hash,
        now_ms=12000,
    )
    assert ok_ver is False
    assert r_ver == "CAP_STATE_VERSION_MISMATCH"
