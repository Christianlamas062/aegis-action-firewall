"""Fail-closed East-West Biba taint ratchet and fleet quarantine coordinator."""

from __future__ import annotations

import hmac
import logging
import secrets
import time
from typing import Any

from .contracts import (
    HopDecision,
    IntegrityLevel,
    LeaseRevoker,
    NodeState,
    NodeStateStore,
    ProvenanceEnvelope,
    compute_request_digest,
    sign_envelope_fields,
    verify_envelope_signature,
)

logger = logging.getLogger(__name__)


class MeshQuarantineCoordinator:
    """Coordinates East-West provenance issuance, monotonic taint propagation, and lease quarantine."""

    def __init__(
        self,
        store: NodeStateStore,
        revoker: LeaseRevoker,
        hmac_secret: bytes,
        *,
        envelope_ttl_s: float = 30.0,
        max_heartbeat_age_s: float = 60.0,
    ) -> None:
        if not isinstance(hmac_secret, (bytes, bytearray)) or len(hmac_secret) < 32:
            raise ValueError("hmac_secret must be at least 32 bytes")
        if float(envelope_ttl_s) <= 0.0:
            raise ValueError("envelope_ttl_s must be > 0")
        if float(max_heartbeat_age_s) <= 0.0:
            raise ValueError("max_heartbeat_age_s must be > 0")

        self.store = store
        self.revoker = revoker
        self._hmac_secret = bytes(hmac_secret)
        self.envelope_ttl_s = float(envelope_ttl_s)
        self.max_heartbeat_age_s = float(max_heartbeat_age_s)

    @staticmethod
    def _now_ts(now_ts: float | None) -> float:
        return float(now_ts) if now_ts is not None else time.time()

    def issue_hop_envelope(
        self,
        tenant_id: str,
        origin_node_id: str,
        target_node_id: str,
        tool_name: str,
        arguments: Any,
        *,
        now_ts: float | None = None,
    ) -> ProvenanceEnvelope:
        """Mint and HMAC-sign a single-use `ProvenanceEnvelope` for an outgoing hop."""
        ts = self._now_ts(now_ts)
        origin_state = self.store.get_node_state(tenant_id, origin_node_id)
        if origin_state is None:
            origin_state = self.store.record_heartbeat(tenant_id, origin_node_id, ts)
        if origin_state.integrity == IntegrityLevel.QUARANTINED:
            raise PermissionError("DENY_ORIGIN_QUARANTINED")

        request_digest = compute_request_digest(tool_name, arguments)
        nonce = secrets.token_hex(16)
        signature_hex = sign_envelope_fields(
            self._hmac_secret,
            tenant_id=tenant_id,
            origin_node_id=origin_node_id,
            target_node_id=target_node_id,
            origin_integrity=origin_state.integrity,
            origin_epoch=origin_state.epoch,
            request_digest=request_digest,
            nonce=nonce,
            issued_at_ts=ts,
        )
        return ProvenanceEnvelope(
            tenant_id=tenant_id,
            origin_node_id=origin_node_id,
            target_node_id=target_node_id,
            origin_integrity=origin_state.integrity,
            origin_epoch=origin_state.epoch,
            request_digest=request_digest,
            nonce=nonce,
            issued_at_ts=ts,
            signature_hex=signature_hex,
        )

    def mark_node_low_integrity(
        self,
        tenant_id: str,
        node_id: str,
        reason: str,
        *,
        now_ts: float | None = None,
    ) -> NodeState:
        """Ratchet a node monotonically to at least `IntegrityLevel.LOW`."""
        ts = self._now_ts(now_ts)
        return self.store.ratchet_integrity(
            tenant_id, node_id, IntegrityLevel.LOW, reason, ts
        )

    def quarantine_node(
        self,
        tenant_id: str,
        node_id: str,
        reason: str,
        *,
        now_ts: float | None = None,
    ) -> NodeState:
        """Quarantine *(tenant_id, node_id)*, bump epoch, and immediately revoke active leases."""
        ts = self._now_ts(now_ts)
        state = self.store.quarantine_node(tenant_id, node_id, reason, ts)
        self.revoker.revoke_node_leases(tenant_id, node_id, state.epoch)
        return state

    def release_quarantine(
        self,
        tenant_id: str,
        node_id: str,
        operator_id: str,
        approval_digest: str,
        *,
        now_ts: float | None = None,
    ) -> NodeState:
        """Release a quarantined node back to `HIGH` via audited HITL approval."""
        ts = self._now_ts(now_ts)
        return self.store.release_quarantine(
            tenant_id, node_id, operator_id, approval_digest, ts
        )

    def evaluate_incoming_hop(
        self,
        expected_tenant_id: str,
        expected_target_node_id: str,
        tool_name: str,
        arguments: Any,
        envelope: ProvenanceEnvelope,
        *,
        block_on_low_integrity: bool = False,
        now_ts: float | None = None,
    ) -> HopDecision:
        """Validate an incoming East-West hop fail-closed in strict cryptographic & state order."""
        try:
            if not isinstance(envelope, ProvenanceEnvelope):
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_MALFORMED_PROVENANCE",
                )

            ts = self._now_ts(now_ts)

            if envelope.tenant_id != expected_tenant_id:
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_TENANT_MISMATCH",
                )

            if envelope.target_node_id != expected_target_node_id:
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_TARGET_MISMATCH",
                )

            if not verify_envelope_signature(self._hmac_secret, envelope):
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_INVALID_SIGNATURE",
                )

            age = ts - float(envelope.issued_at_ts)
            if age < -5.0 or age > self.envelope_ttl_s:
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_ENVELOPE_EXPIRED",
                )

            expected_digest = compute_request_digest(tool_name, arguments)
            if not hmac.compare_digest(expected_digest, envelope.request_digest):
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_BINDING_MISMATCH",
                )

            expires_at_ts = float(envelope.issued_at_ts) + self.envelope_ttl_s
            if not self.store.consume_nonce(
                expected_tenant_id, envelope.nonce, expires_at_ts, ts
            ):
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_NONCE_REPLAY",
                )

            origin = self.store.get_node_state(
                expected_tenant_id, envelope.origin_node_id
            )
            if origin is None:
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_UNKNOWN_ORIGIN",
                )

            if origin.integrity == IntegrityLevel.QUARANTINED:
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_ORIGIN_QUARANTINED",
                    origin_epoch=origin.epoch,
                )

            if origin.epoch != envelope.origin_epoch:
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_STALE_EPOCH",
                    origin_epoch=origin.epoch,
                )

            if (ts - origin.last_heartbeat_ts) > self.max_heartbeat_age_s:
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_STALE_HEARTBEAT",
                    origin_epoch=origin.epoch,
                )

            target = self.store.get_node_state(
                expected_tenant_id, expected_target_node_id
            )
            if target is None:
                target = self.store.record_heartbeat(
                    expected_tenant_id, expected_target_node_id, ts
                )

            if target.integrity == IntegrityLevel.QUARANTINED:
                return HopDecision(
                    allowed=False,
                    effective_integrity=IntegrityLevel.QUARANTINED,
                    code="DENY_TARGET_QUARANTINED",
                    origin_epoch=origin.epoch,
                    target_epoch=target.epoch,
                )

            effective = IntegrityLevel(
                max(
                    int(origin.integrity),
                    int(envelope.origin_integrity),
                    int(target.integrity),
                )
            )
            propagated_taint = False
            if effective > target.integrity:
                target = self.store.ratchet_integrity(
                    expected_tenant_id,
                    expected_target_node_id,
                    effective,
                    f"PROPAGATED_FROM:{envelope.origin_node_id}",
                    ts,
                )
                propagated_taint = True

            if block_on_low_integrity and effective >= IntegrityLevel.LOW:
                return HopDecision(
                    allowed=False,
                    effective_integrity=effective,
                    code="DENY_TAINTED_PRIVILEGED_HOP",
                    propagated_taint=propagated_taint,
                    origin_epoch=origin.epoch,
                    target_epoch=target.epoch,
                )

            allow_code = (
                "ALLOW_CLEAN" if effective == IntegrityLevel.HIGH else "ALLOW_TAINTED"
            )
            return HopDecision(
                allowed=True,
                effective_integrity=effective,
                code=allow_code,
                propagated_taint=propagated_taint,
                origin_epoch=origin.epoch,
                target_epoch=target.epoch,
            )
        except Exception as exc:
            logger.warning("Mesh coordinator failed closed (%s)", type(exc).__name__)
            return HopDecision(
                allowed=False,
                effective_integrity=IntegrityLevel.QUARANTINED,
                code="DENY_COORDINATOR_ERROR",
            )
