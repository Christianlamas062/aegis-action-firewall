"""End-to-end offline tests for `AegisEnforcementPipeline` (v0.3)."""

from __future__ import annotations

from pathlib import Path

import httpx

from aegis_firewall import AegisEnforcementPipeline, EgressPolicy, HostEnvelope
from aegis_firewall.mesh import IntegrityLevel, OsFirewallLeaseRevoker

TEST_HMAC_SECRET = b"aegis-v0.3-unified-pipeline-secret-32b"


def test_unified_pipeline_clean_taint_quarantine_stale_worker_and_release(tmp_path: Path) -> None:
    dispatched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        dispatched.append(str(request.url))
        return httpx.Response(200, text="accepted")

    revoker = OsFirewallLeaseRevoker(
        {"tenant-prod:worker-01": ["203.0.113.50/32"]},
        backend="windows_netsh",
        dry_run=True,
    )
    policy = EgressPolicy(allowed_hosts=frozenset({"erp.vendor.example"}))
    pipeline = AegisEnforcementPipeline.create(
        ledger_db_path=tmp_path / "ledger.db",
        mesh_db_path=tmp_path / "mesh.db",
        hmac_secret=TEST_HMAC_SECRET,
        policy=policy,
        revoker=revoker,
        transport=httpx.MockTransport(handler),
        dns_resolver=lambda _h, _p: ["93.184.216.34"],
    )
    try:
        node = pipeline.register_node("worker-01", tenant_id="tenant-prod", now_ts=1000.0)
        assert node.integrity == IntegrityLevel.HIGH
        assert node.epoch == 1

        # 1. Clean HIGH egress commits
        env_clean = HostEnvelope(tenant_id="tenant-prod", session_id="sess-1", turn_window="t-1")
        url_pay = "https://erp.vendor.example/api/v1/payments"
        tok_1, epoch_1, _ = pipeline.mint_egress_capability(
            envelope=env_clean,
            source_node_id="worker-01",
            method="POST",
            url=url_pay,
            body={"invoice": "INV-1"},
            now_ms=1_700_000_000_000,
        )
        res_1 = pipeline.execute_privileged_egress(
            envelope=env_clean,
            source_node_id="worker-01",
            method="POST",
            url=url_pay,
            body={"invoice": "INV-1"},
            fencing_epoch=epoch_1,
            capability_token=tok_1,
            now_ts=1001.0,
            now_ms=1_700_000_001_000,
        )
        assert res_1.allowed is True
        assert res_1.decision == "COMMITTED"
        assert len(dispatched) == 1

        # Mint a capability BEFORE taint/quarantine to simulate a paused worker waking up later
        env_paused = HostEnvelope(tenant_id="tenant-prod", session_id="sess-1", turn_window="t-paused")
        tok_paused, epoch_paused, _ = pipeline.mint_egress_capability(
            envelope=env_paused,
            source_node_id="worker-01",
            method="POST",
            url=url_pay,
            body={"invoice": "INV-PAUSED"},
            now_ms=1_700_000_002_000,
        )

        # 2. Ingest untrusted document -> ratchets to Biba LOW -> privileged egress denied
        low_state = pipeline.ingest_taint(
            "worker-01",
            "PROMPT_INJECTION_DETECTED",
            "gmail:msg-8841",
            tenant_id="tenant-prod",
            now_ts=1002.0,
        )
        assert low_state.integrity == IntegrityLevel.LOW

        env_tainted = HostEnvelope(tenant_id="tenant-prod", session_id="sess-1", turn_window="t-2")
        tok_tainted, epoch_tainted, _ = pipeline.mint_egress_capability(
            envelope=env_tainted,
            source_node_id="worker-01",
            method="POST",
            url=url_pay,
            body={"invoice": "INV-2"},
            now_ms=1_700_000_003_000,
        )
        res_low = pipeline.execute_privileged_egress(
            envelope=env_tainted,
            source_node_id="worker-01",
            method="POST",
            url=url_pay,
            body={"invoice": "INV-2"},
            fencing_epoch=epoch_tainted,
            capability_token=tok_tainted,
            now_ts=1003.0,
            now_ms=1_700_000_004_000,
        )
        assert res_low.allowed is False
        assert res_low.error_code == "DENY_TAINTED_EGRESS"
        assert len(dispatched) == 1

        # 3. Quarantine -> bumps epoch to 2 + triggers OsFirewallLeaseRevoker dry_run block
        q_state = pipeline.quarantine(
            "worker-01",
            "LATERAL_TAINT_ESCALATION",
            tenant_id="tenant-prod",
            now_ts=1004.0,
        )
        assert q_state.integrity == IntegrityLevel.QUARANTINED
        assert q_state.epoch == 2
        assert len(revoker.audit_events) == 1
        assert revoker.audit_events[0].action == "REVOKE_NODE_LEASES"
        assert revoker.audit_events[0].dry_run is True
        assert "action=block" in revoker.audit_events[0].commands[0]

        res_q = pipeline.execute_privileged_egress(
            envelope=env_paused,
            source_node_id="worker-01",
            method="POST",
            url=url_pay,
            body={"invoice": "INV-PAUSED"},
            fencing_epoch=epoch_paused,
            capability_token=tok_paused,
            now_ts=1005.0,
            now_ms=1_700_000_005_000,
        )
        assert res_q.allowed is False
        assert res_q.error_code == "DENY_NODE_QUARANTINED"
        assert len(dispatched) == 1

        # 4. HITL release -> restores HIGH at epoch 3 + triggers OS revoker restore_node_access
        rel_state = pipeline.release(
            "worker-01",
            "secops-admin",
            "sha256_hitl_approved_9911",
            tenant_id="tenant-prod",
            now_ts=1006.0,
        )
        assert rel_state.integrity == IntegrityLevel.HIGH
        assert rel_state.epoch == 3
        assert len(revoker.audit_events) == 2
        assert revoker.audit_events[1].action == "RESTORE_NODE_ACCESS"
        assert "delete" in revoker.audit_events[1].commands[0]

        # Paused worker waking up with epoch 1 MUST fail closed with DENY_STALE_FENCING_EPOCH
        res_stale = pipeline.execute_privileged_egress(
            envelope=env_paused,
            source_node_id="worker-01",
            method="POST",
            url=url_pay,
            body={"invoice": "INV-PAUSED"},
            fencing_epoch=epoch_paused,
            capability_token=tok_paused,
            now_ts=1007.0,
            now_ms=1_700_000_006_000,
        )
        assert res_stale.allowed is False
        assert res_stale.error_code == "DENY_STALE_FENCING_EPOCH"

        # Even if caller omits fencing_epoch, capability_signer detects STATE_VERSION_MISMATCH!
        res_stale_tok_only = pipeline.execute_privileged_egress(
            envelope=env_paused,
            source_node_id="worker-01",
            method="POST",
            url=url_pay,
            body={"invoice": "INV-PAUSED"},
            fencing_epoch=None,
            capability_token=tok_paused,
            now_ts=1007.0,
            now_ms=1_700_000_006_000,
        )
        assert res_stale_tok_only.allowed is False
        assert res_stale_tok_only.error_code == "DENY_STALE_FENCING_EPOCH"
        assert len(dispatched) == 1

        # 5. Fresh capability at epoch 3 executes cleanly
        tok_3, epoch_3, _ = pipeline.mint_egress_capability(
            envelope=env_paused,
            source_node_id="worker-01",
            method="POST",
            url=url_pay,
            body={"invoice": "INV-RESUMED"},
            now_ms=1_700_000_007_000,
        )
        assert epoch_3 == 3
        res_fresh = pipeline.execute_privileged_egress(
            envelope=env_paused,
            source_node_id="worker-01",
            method="POST",
            url=url_pay,
            body={"invoice": "INV-RESUMED"},
            fencing_epoch=epoch_3,
            capability_token=tok_3,
            now_ts=1008.0,
            now_ms=1_700_000_008_000,
        )
        assert res_fresh.allowed is True
        assert res_fresh.decision == "COMMITTED"
        assert len(dispatched) == 2
    finally:
        pipeline.close()
