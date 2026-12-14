"""Exhaustive security, concurrency, and boundary tests for the `mesh` submodule."""

from __future__ import annotations

import ast
import base64
from dataclasses import replace
import json
from pathlib import Path
import threading
import time
from typing import Any

import pytest

from aegis_firewall.mesh import (
    HopDecision,
    IntegrityLevel,
    LeaseRevoker,
    MeshQuarantineCoordinator,
    NodeStateStore,
    ProvenanceEnvelope,
    SqliteNodeStateStore,
    compute_request_digest,
    verify_mcp_hop,
    verify_service_hop,
)

_SECRET = b"aegis-mesh-test-hmac-secret-key-32b!"
_NOW = 1_765_000_000.0


class SpyLeaseRevoker:
    """Spy implementing `LeaseRevoker` protocol to verify immediate revocation hooks."""

    def __init__(self) -> None:
        self.revocations: list[tuple[str, str, int]] = []
        self._lock = threading.Lock()

    def revoke_node_leases(self, tenant_id: str, node_id: str, epoch: int) -> None:
        with self._lock:
            self.revocations.append((tenant_id, node_id, int(epoch)))


def _make_coord(
    tmp_path: Path,
    *,
    db_name: str = "mesh_test.db",
    envelope_ttl_s: float = 30.0,
    max_heartbeat_age_s: float = 60.0,
) -> tuple[SqliteNodeStateStore, SpyLeaseRevoker, MeshQuarantineCoordinator]:
    store = SqliteNodeStateStore(tmp_path / db_name)
    revoker = SpyLeaseRevoker()
    coord = MeshQuarantineCoordinator(
        store,
        revoker,
        _SECRET,
        envelope_ttl_s=envelope_ttl_s,
        max_heartbeat_age_s=max_heartbeat_age_s,
    )
    assert isinstance(store, NodeStateStore)
    assert isinstance(revoker, LeaseRevoker)
    return store, revoker, coord


def test_clean_hop_high_to_high_allows_without_taint_propagation(tmp_path: Path) -> None:
    store, _, coord = _make_coord(tmp_path)
    try:
        args = {"query": "SELECT id FROM orders LIMIT 5"}
        env = coord.issue_hop_envelope(
            "tenant-a", "ws-01", "mcp-sql", "sql_read", args, now_ts=_NOW
        )
        decision = coord.evaluate_incoming_hop(
            "tenant-a", "mcp-sql", "sql_read", args, env, now_ts=_NOW + 1.0
        )
        assert decision == HopDecision(
            allowed=True,
            effective_integrity=IntegrityLevel.HIGH,
            code="ALLOW_CLEAN",
            propagated_taint=False,
            origin_epoch=1,
            target_epoch=1,
        )
        b_state = store.get_node_state("tenant-a", "mcp-sql")
        assert b_state is not None and b_state.integrity == IntegrityLevel.HIGH
    finally:
        store.close()


def test_anti_taint_washing_ratchets_target_monotonically_and_persists_restart(
    tmp_path: Path,
) -> None:
    db_name = "mesh_ratchet.db"
    store1, revoker, coord1 = _make_coord(tmp_path, db_name=db_name)
    try:
        store1.record_heartbeat("tenant-a", "node-a", _NOW)
        store1.record_heartbeat("tenant-a", "node-b", _NOW)
        coord1.mark_node_low_integrity(
            "tenant-a", "node-a", "INGESTED_UNTRUSTED_PDF", now_ts=_NOW + 1.0
        )

        # Read-only hop from tainted A -> clean B ratchets B monotonically to LOW
        ro_args = {"ticket_id": "T-100"}
        env_ro = coord1.issue_hop_envelope(
            "tenant-a", "node-a", "node-b", "read_ticket", ro_args, now_ts=_NOW + 2.0
        )
        assert env_ro.origin_integrity == IntegrityLevel.LOW
        d_ro = coord1.evaluate_incoming_hop(
            "tenant-a",
            "node-b",
            "read_ticket",
            ro_args,
            env_ro,
            block_on_low_integrity=False,
            now_ts=_NOW + 3.0,
        )
        assert d_ro.allowed is True
        assert d_ro.code == "ALLOW_TAINTED"
        assert d_ro.effective_integrity == IntegrityLevel.LOW
        assert d_ro.propagated_taint is True

        # Privileged hop to B (now LOW) fails closed even if initiated by clean Node C
        priv_args = {"amount_cents": 50000}
        store1.record_heartbeat("tenant-a", "node-c", _NOW + 3.0)
        env_priv = coord1.issue_hop_envelope(
            "tenant-a", "node-c", "node-b", "wire_payout", priv_args, now_ts=_NOW + 4.0
        )
        d_priv = coord1.evaluate_incoming_hop(
            "tenant-a",
            "node-b",
            "wire_payout",
            priv_args,
            env_priv,
            block_on_low_integrity=True,
            now_ts=_NOW + 5.0,
        )
        assert d_priv.allowed is False
        assert d_priv.code == "DENY_TAINTED_PRIVILEGED_HOP"
        assert d_priv.effective_integrity == IntegrityLevel.LOW
    finally:
        store1.close()

    # Re-open store simulating process restart -> Node B remains permanently LOW
    store2 = SqliteNodeStateStore(tmp_path / db_name)
    try:
        coord2 = MeshQuarantineCoordinator(store2, revoker, _SECRET)
        b_persisted = store2.get_node_state("tenant-a", "node-b")
        assert b_persisted is not None and b_persisted.integrity == IntegrityLevel.LOW
        # Heartbeat cannot wash integrity back to HIGH
        b_hb = store2.record_heartbeat("tenant-a", "node-b", _NOW + 10.0)
        assert b_hb.integrity == IntegrityLevel.LOW

        # Even after restart, privileged hop on Node B remains blocked
        store2.record_heartbeat("tenant-a", "node-c", _NOW + 10.0)
        env_after = coord2.issue_hop_envelope(
            "tenant-a", "node-c", "node-b", "wire_payout", {"id": 1}, now_ts=_NOW + 11.0
        )
        d_after = coord2.evaluate_incoming_hop(
            "tenant-a",
            "node-b",
            "wire_payout",
            {"id": 1},
            env_after,
            block_on_low_integrity=True,
            now_ts=_NOW + 12.0,
        )
        assert d_after.allowed is False
        assert d_after.code == "DENY_TAINTED_PRIVILEGED_HOP"
    finally:
        store2.close()


def test_instant_quarantine_revokes_leases_and_blocks_in_flight_envelopes(
    tmp_path: Path,
) -> None:
    store, revoker, coord = _make_coord(tmp_path)
    try:
        args = {"path": "/etc/config"}
        in_flight = coord.issue_hop_envelope(
            "tenant-a", "node-a", "node-b", "read_cfg", args, now_ts=_NOW
        )

        q_state = coord.quarantine_node(
            "tenant-a", "node-a", "EXFIL_BEHAVIOR_DETECTED", now_ts=_NOW + 1.0
        )
        assert q_state.integrity == IntegrityLevel.QUARANTINED
        assert q_state.epoch == 2
        assert revoker.revocations == [("tenant-a", "node-a", 2)]

        # Quarantined origin cannot mint new envelopes
        with pytest.raises(PermissionError, match="DENY_ORIGIN_QUARANTINED"):
            coord.issue_hop_envelope(
                "tenant-a", "node-a", "node-b", "read_cfg", args, now_ts=_NOW + 2.0
            )

        # Pre-issued in-flight envelope from prior epoch fails closed
        d = coord.evaluate_incoming_hop(
            "tenant-a", "node-b", "read_cfg", args, in_flight, now_ts=_NOW + 2.0
        )
        assert d.allowed is False
        assert d.code in {"DENY_ORIGIN_QUARANTINED", "DENY_STALE_EPOCH"}
        assert d.effective_integrity == IntegrityLevel.QUARANTINED
    finally:
        store.close()


def test_hitl_release_restores_high_bumps_epoch_and_rejects_prior_epoch_envelopes(
    tmp_path: Path,
) -> None:
    store, _, coord = _make_coord(tmp_path)
    try:
        args = {"action": "ping"}
        env_epoch_1 = coord.issue_hop_envelope(
            "tenant-a", "node-a", "node-b", "ping", args, now_ts=_NOW
        )
        q_state = coord.quarantine_node(
            "tenant-a", "node-a", "SUSPICIOUS_BURST", now_ts=_NOW + 1.0
        )
        assert q_state.epoch == 2

        released = coord.release_quarantine(
            "tenant-a",
            "node-a",
            operator_id="secops-lead",
            approval_digest="a" * 64,
            now_ts=_NOW + 5.0,
        )
        assert released.integrity == IntegrityLevel.HIGH
        assert released.epoch == 3

        audits = store.list_audit_events("tenant-a", "node-a")
        assert [ev["event_type"] for ev in audits] == ["NODE_QUARANTINED", "HITL_RELEASE"]
        assert audits[-1]["actor"] == "secops-lead"
        assert audits[-1]["approval_digest"] == "a" * 64
        assert audits[-1]["epoch"] == 3

        # Pre-quarantine epoch=1 envelope still fails closed after HITL release (DENY_STALE_EPOCH)
        d_stale = coord.evaluate_incoming_hop(
            "tenant-a", "node-b", "ping", args, env_epoch_1, now_ts=_NOW + 6.0
        )
        assert d_stale.allowed is False
        assert d_stale.code == "DENY_STALE_EPOCH"
        assert d_stale.origin_epoch == 3

        # Fresh epoch=3 envelope succeeds
        env_epoch_3 = coord.issue_hop_envelope(
            "tenant-a", "node-a", "node-b", "ping", args, now_ts=_NOW + 7.0
        )
        assert env_epoch_3.origin_epoch == 3
        d_fresh = coord.evaluate_incoming_hop(
            "tenant-a", "node-b", "ping", args, env_epoch_3, now_ts=_NOW + 8.0
        )
        assert d_fresh.allowed is True
        assert d_fresh.code == "ALLOW_CLEAN"
    finally:
        store.close()


def test_protocol_and_crypto_tamper_checks(tmp_path: Path) -> None:
    store, revoker, coord = _make_coord(
        tmp_path, envelope_ttl_s=10.0, max_heartbeat_age_s=20.0
    )
    try:
        # <32-byte secret fails closed at init
        with pytest.raises(ValueError, match="32 bytes"):
            MeshQuarantineCoordinator(store, revoker, b"too-short-secret")

        args = {"amount": 100, "currency": "USD"}
        env = coord.issue_hop_envelope(
            "tenant-a", "node-a", "node-b", "pay", args, now_ts=_NOW
        )

        # Tampered signature
        bad_sig = "0" * 64 if env.signature_hex != "0" * 64 else "1" * 64
        d_sig = coord.evaluate_incoming_hop(
            "tenant-a", "node-b", "pay", args, replace(env, signature_hex=bad_sig), now_ts=_NOW + 1.0
        )
        assert d_sig.allowed is False and d_sig.code == "DENY_INVALID_SIGNATURE"

        # Argument drift / type coercion ("100" vs 100) / extra key
        for bad_args in (
            {"amount": "100", "currency": "USD"},
            {"amount": 100, "currency": "USD", "extra": "bypass"},
        ):
            d_bind = coord.evaluate_incoming_hop(
                "tenant-a", "node-b", "pay", bad_args, env, now_ts=_NOW + 1.0
            )
            assert d_bind.allowed is False and d_bind.code == "DENY_BINDING_MISMATCH"

        # NaN / Infinity fail closed without raising unhandled exceptions
        d_nan = coord.evaluate_incoming_hop(
            "tenant-a", "node-b", "pay", {"amount": float("nan")}, env, now_ts=_NOW + 1.0
        )
        assert d_nan.allowed is False and d_nan.code == "DENY_COORDINATOR_ERROR"

        # Tenant spoof & target node spoof
        d_tenant = coord.evaluate_incoming_hop(
            "tenant-evil", "node-b", "pay", args, env, now_ts=_NOW + 1.0
        )
        assert d_tenant.allowed is False and d_tenant.code == "DENY_TENANT_MISMATCH"

        d_target = coord.evaluate_incoming_hop(
            "tenant-a", "node-evil", "pay", args, env, now_ts=_NOW + 1.0
        )
        assert d_target.allowed is False and d_target.code == "DENY_TARGET_MISMATCH"

        # Expired TTL
        d_ttl = coord.evaluate_incoming_hop(
            "tenant-a", "node-b", "pay", args, env, now_ts=_NOW + 25.0
        )
        assert d_ttl.allowed is False and d_ttl.code == "DENY_ENVELOPE_EXPIRED"

        # Stale heartbeat (fresh envelope minted within TTL of node's stale heartbeat, checked after 20s)
        env_stale_hb = coord.issue_hop_envelope(
            "tenant-a", "node-a", "node-b", "pay", args, now_ts=_NOW + 18.0
        )
        # Note: issue_hop_envelope uses record_heartbeat only when origin is unseen;
        # origin's last_heartbeat_ts remained _NOW, so at _NOW + 21.0 heartbeat age is 21s > 20s
        # while envelope age is 3s <= 10s.
        d_hb = coord.evaluate_incoming_hop(
            "tenant-a", "node-b", "pay", args, env_stale_hb, now_ts=_NOW + 21.0
        )
        assert d_hb.allowed is False and d_hb.code == "DENY_STALE_HEARTBEAT"

        # Canonical key reordering succeeds (with fresh heartbeat + fresh envelope)
        store.record_heartbeat("tenant-a", "node-a", _NOW + 30.0)
        env_reordered = coord.issue_hop_envelope(
            "tenant-a", "node-a", "node-b", "pay", args, now_ts=_NOW + 30.0
        )
        d_ok = coord.evaluate_incoming_hop(
            "tenant-a",
            "node-b",
            "pay",
            {"currency": "USD", "amount": 100},
            env_reordered,
            now_ts=_NOW + 31.0,
        )
        assert d_ok.allowed is True and d_ok.code == "ALLOW_CLEAN"

        # Simulated store exception fails closed cleanly as DENY_COORDINATOR_ERROR
        class BrokenStore:
            def get_node_state(self, tenant_id: str, node_id: str) -> Any:
                raise RuntimeError("sensitive internal db path C:/secrets/db")

            def consume_nonce(self, *a: Any, **kw: Any) -> bool:
                raise RuntimeError("sensitive db error")

            def __getattr__(self, name: str) -> Any:
                raise RuntimeError("sensitive error")

        broken_coord = MeshQuarantineCoordinator(BrokenStore(), revoker, _SECRET)  # type: ignore[arg-type]
        env_b = ProvenanceEnvelope.from_dict(env_reordered.to_dict())
        d_err = broken_coord.evaluate_incoming_hop(
            "tenant-a", "node-b", "pay", args, env_b, now_ts=_NOW + 31.0
        )
        assert d_err.allowed is False
        assert d_err.code == "DENY_COORDINATOR_ERROR"
        assert d_err.effective_integrity == IntegrityLevel.QUARANTINED
    finally:
        store.close()


def test_concurrency_race_8_threads_single_use_nonce(tmp_path: Path) -> None:
    store, _, coord = _make_coord(tmp_path)
    try:
        args = {"op": "dedup_check", "n": 42}
        env = coord.issue_hop_envelope(
            "tenant-a", "node-a", "node-b", "dedup", args, now_ts=_NOW
        )
        barrier = threading.Barrier(8)
        decisions: list[HopDecision] = []
        lock = threading.Lock()

        def _worker() -> None:
            barrier.wait(timeout=5.0)
            dec = coord.evaluate_incoming_hop(
                "tenant-a", "node-b", "dedup", args, env, now_ts=_NOW + 1.0
            )
            with lock:
                decisions.append(dec)

        threads = [threading.Thread(target=_worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        assert len(decisions) == 8
        allowed = [d for d in decisions if d.allowed]
        replayed = [d for d in decisions if not d.allowed and d.code == "DENY_NONCE_REPLAY"]
        assert len(allowed) == 1
        assert len(replayed) == 7
    finally:
        store.close()


def test_mcp_edge_and_service_edge_adapters(tmp_path: Path) -> None:
    store, _, coord = _make_coord(tmp_path)
    try:
        # 1. mcp_edge via _meta.aegis_provenance on clean node -> allowed
        args_read = {"path": "docs/readme.md"}
        env_clean = coord.issue_hop_envelope(
            "tenant-a", "ws-1", "mcp-fs", "read_file", args_read, now_ts=_NOW
        )
        rpc_meta = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": args_read,
                "_meta": {"aegis_provenance": env_clean.to_dict()},
            },
        }
        d1, err1 = verify_mcp_hop(
            coord,
            "tenant-a",
            "mcp-fs",
            rpc_meta,
            privileged_tools=frozenset({"write_file"}),
            now_ts=_NOW + 1.0,
        )
        assert d1.allowed is True and err1 is None

        # 2. mcp_edge via base64url X-Aegis-Provenance header when origin is LOW & tool is privileged -> -32003
        coord.mark_node_low_integrity("tenant-a", "ws-1", "UNTRUSTED_WEB_INGEST", now_ts=_NOW + 2.0)
        args_write = {"path": "prod.env", "content": "x"}
        env_low = coord.issue_hop_envelope(
            "tenant-a", "ws-1", "mcp-fs", "write_file", args_write, now_ts=_NOW + 2.0
        )
        b64_hdr = base64.urlsafe_b64encode(
            json.dumps(env_low.to_dict()).encode("utf-8")
        ).decode("ascii")
        rpc_priv = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "write_file", "arguments": args_write},
        }
        d2, err2 = verify_mcp_hop(
            coord,
            "tenant-a",
            "mcp-fs",
            rpc_priv,
            headers={"x-aegis-provenance": b64_hdr},
            privileged_tools=frozenset({"write_file"}),
            now_ts=_NOW + 3.0,
        )
        assert d2.allowed is False
        assert err2 == {"code": -32003, "message": "DENY_TAINTED_PRIVILEGED_HOP"}

        # 3. mcp_edge malformed provenance fails closed with zero exception text leaked
        d3, err3 = verify_mcp_hop(
            coord,
            "tenant-a",
            "mcp-fs",
            rpc_priv,
            headers={"X-Aegis-Provenance": "{not-valid-json-traceback-secret"},
            now_ts=_NOW + 3.0,
        )
        assert d3.allowed is False
        assert err3 == {"code": -32003, "message": "DENY_MALFORMED_PROVENANCE"}

        # 4. service_edge missing / malformed header fails closed
        d_miss, h_miss = verify_service_hop(
            coord, "tenant-a", "svc-billing", "charge_card", {"id": 1}, headers={}, now_ts=_NOW + 3.0
        )
        assert d_miss.allowed is False and d_miss.code == "DENY_MISSING_PROVENANCE"
        assert h_miss == {
            "X-Aegis-Integrity": "QUARANTINED",
            "X-Aegis-Decision": "DENY_MISSING_PROVENANCE",
        }

        d_bad, h_bad = verify_service_hop(
            coord,
            "tenant-a",
            "svc-billing",
            "charge_card",
            {"id": 1},
            headers={"X-Aegis-Provenance": json.dumps({"extra": "bad"})},
            now_ts=_NOW + 3.0,
        )
        assert d_bad.allowed is False and d_bad.code == "DENY_MALFORMED_PROVENANCE"
        assert h_bad["X-Aegis-Decision"] == "DENY_MALFORMED_PROVENANCE"

        # 5. service_edge tainted M2M hop propagates LOW & sets X-Aegis-Integrity: LOW
        m2m_payload = {"invoice_id": "INV-1"}
        env_m2m = coord.issue_hop_envelope(
            "tenant-a", "ws-1", "svc-worker", "summarize_invoice", m2m_payload, now_ts=_NOW + 4.0
        )
        d_svc, h_svc = verify_service_hop(
            coord,
            "tenant-a",
            "svc-worker",
            "summarize_invoice",
            m2m_payload,
            headers={"X-Aegis-Provenance": json.dumps(env_m2m.to_dict())},
            require_high_integrity=False,
            now_ts=_NOW + 5.0,
        )
        assert d_svc.allowed is True
        assert d_svc.code == "ALLOW_TAINTED"
        assert d_svc.propagated_taint is True
        assert h_svc == {"X-Aegis-Integrity": "LOW", "X-Aegis-Decision": "ALLOW_TAINTED"}
        assert store.get_node_state("tenant-a", "svc-worker").integrity == IntegrityLevel.LOW  # type: ignore[union-attr]
        assert compute_request_digest("summarize_invoice", m2m_payload) == env_m2m.request_digest
    finally:
        store.close()


def test_mesh_extraction_boundary_ast_has_no_parent_firewall_imports() -> None:
    mesh_dir = Path(__file__).resolve().parents[1] / "src" / "aegis_firewall" / "mesh"
    py_files = sorted(mesh_dir.rglob("*.py"))
    assert len(py_files) >= 6

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("aegis_firewall"), (
                        f"Forbidden absolute import {alias.name!r} in {py_file}"
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if node.level == 0:
                    assert not mod.startswith("aegis_firewall"), (
                        f"Forbidden absolute import-from {mod!r} in {py_file}"
                    )
                else:
                    # Relative import must resolve strictly within mesh/
                    rel_parts = py_file.relative_to(mesh_dir).parts[:-1]
                    depth_outside = (node.level - 1) - len(rel_parts)
                    assert depth_outside <= 0, (
                        f"Relative import escapes mesh/ in {py_file}: level={node.level}, module={mod!r}"
                    )
