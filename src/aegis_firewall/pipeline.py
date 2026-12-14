"""Unified v0.3 enforcement pipeline wiring mesh quarantine, leases, egress proxy, and OS revoker."""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any, Mapping, Sequence

import httpx

from aegis_firewall.action_ledger import (
    ActionLedgerStore,
    DigestMode,
    HostEnvelope,
    canonical_request_digest,
)
from aegis_firewall.egress import (
    DnsResolver,
    EgressEnforcementProxy,
    EgressPolicy,
    EgressResult,
    SecretProvider,
)
from aegis_firewall.mesh import (
    LeaseRevoker,
    MeshQuarantineCoordinator,
    NodeState,
    OsFirewallLeaseRevoker,
    ProvenanceEnvelope,
    SqliteNodeStateStore,
)
from aegis_firewall.mesh.os_revoker import BackendType
from aegis_firewall.z3_arbitrator import CapabilityTokenSigner


class AegisEnforcementPipeline:
    """End-to-end deterministic loop uniting mesh Biba integrity, OS revocation, and egress proxy."""

    def __init__(
        self,
        *,
        coordinator: MeshQuarantineCoordinator,
        ledger: ActionLedgerStore,
        capability_signer: CapabilityTokenSigner,
        egress_proxy: EgressEnforcementProxy,
        revoker: LeaseRevoker | None = None,
    ) -> None:
        self.coordinator = coordinator
        self.ledger = ledger
        self.capability_signer = capability_signer
        self.egress_proxy = egress_proxy
        self.revoker = revoker if revoker is not None else coordinator.revoker

    @classmethod
    def create(
        cls,
        *,
        ledger_db_path: str | Path,
        mesh_db_path: str | Path,
        hmac_secret: bytes,
        policy: EgressPolicy,
        node_endpoints: Mapping[str, Sequence[str]] | None = None,
        backend: BackendType = "windows_netsh",
        dry_run: bool = True,
        revoker: LeaseRevoker | None = None,
        secret_provider: SecretProvider | None = None,
        transport: httpx.BaseTransport | None = None,
        dns_resolver: DnsResolver | None = None,
        envelope_ttl_s: float = 30.0,
        max_heartbeat_age_s: float = 60.0,
    ) -> AegisEnforcementPipeline:
        """Construct a wired `AegisEnforcementPipeline` backed by SQLite WAL stores."""
        active_revoker: LeaseRevoker = (
            revoker
            if revoker is not None
            else OsFirewallLeaseRevoker(
                node_endpoints or {},
                backend=backend,
                dry_run=dry_run,
            )
        )
        store = SqliteNodeStateStore(mesh_db_path)
        coordinator = MeshQuarantineCoordinator(
            store,
            active_revoker,
            hmac_secret,
            envelope_ttl_s=envelope_ttl_s,
            max_heartbeat_age_s=max_heartbeat_age_s,
        )
        ledger = ActionLedgerStore(ledger_db_path)
        signer_key = (
            hmac_secret.hex()
            if isinstance(hmac_secret, (bytes, bytearray))
            else str(hmac_secret)
        )
        signer = CapabilityTokenSigner(signer_key)
        proxy = EgressEnforcementProxy(
            ledger=ledger,
            coordinator=coordinator,
            policy=policy,
            capability_signer=signer,
            secret_provider=secret_provider,
            transport=transport,
            dns_resolver=dns_resolver,
        )
        return cls(
            coordinator=coordinator,
            ledger=ledger,
            capability_signer=signer,
            egress_proxy=proxy,
            revoker=active_revoker,
        )

    def register_node(
        self,
        node_id: str,
        *,
        tenant_id: str = "default",
        now_ts: float | None = None,
    ) -> NodeState:
        """Initialize or refresh node heartbeat in the authoritative mesh store."""
        ts = float(now_ts) if now_ts is not None else time.time()
        return self.coordinator.store.record_heartbeat(tenant_id, node_id, ts)

    def ingest_taint(
        self,
        node_id: str,
        reason: str,
        provenance_ref: str,
        *,
        tenant_id: str = "default",
        now_ts: float | None = None,
    ) -> NodeState:
        """Ratchet `node_id` monotonically to `Biba LOW` upon untrusted ingestion."""
        clean_reason = reason.strip() or "UNTRUSTED_INGEST"
        clean_ref = provenance_ref.strip() or "unknown_ref"
        return self.coordinator.mark_node_low_integrity(
            tenant_id,
            node_id,
            f"{clean_reason}|ref={clean_ref}",
            now_ts=now_ts,
        )

    def quarantine(
        self,
        node_id: str,
        reason: str,
        *,
        tenant_id: str = "default",
        now_ts: float | None = None,
    ) -> NodeState:
        """Quarantine `node_id`, bump epoch, and invoke `LeaseRevoker` fail-closed."""
        return self.coordinator.quarantine_node(
            tenant_id,
            node_id,
            reason.strip() or "QUARANTINE_TRIGGERED",
            now_ts=now_ts,
        )

    def release(
        self,
        node_id: str,
        operator_id: str,
        approval_digest: str,
        *,
        tenant_id: str = "default",
        approval_id: str | None = None,
        now_ts: float | None = None,
    ) -> NodeState:
        """Release a quarantined node via HITL approval, bump epoch, and restore OS access."""
        state = self.coordinator.release_quarantine(
            tenant_id,
            node_id,
            operator_id,
            approval_digest,
            now_ts=now_ts,
        )
        restore_fn = getattr(self.revoker, "restore_node_access", None)
        if callable(restore_fn):
            safe_suffix = "".join(
                ch for ch in approval_digest if ch.isalnum() or ch in {"_", "-"}
            )[:24]
            effective_approval_id = (
                approval_id if approval_id is not None else f"hitl_{safe_suffix or 'release'}"
            )
            restore_fn(tenant_id, node_id, effective_approval_id)
        return state

    def mint_egress_capability(
        self,
        *,
        envelope: HostEnvelope,
        source_node_id: str,
        method: str,
        url: str,
        headers: Mapping[str, str] | None = None,
        body: Any = None,
        tool_name: str = "http_egress",
        mode: DigestMode = "turn_scoped",
        ttl_ms: int = 30000,
        now_ms: int | None = None,
    ) -> tuple[str, int, str]:
        """Mint an epoch-fenced capability token bound to the canonical egress digest."""
        state = self.coordinator.store.get_node_state(envelope.tenant_id, source_node_id)
        if state is None:
            raise KeyError(f"DENY_UNKNOWN_NODE:{source_node_id}")
        if state.integrity.name == "QUARANTINED":
            raise PermissionError("DENY_NODE_QUARANTINED")

        norm_headers = {str(k).strip(): str(v) for k, v in (headers or {}).items()}
        action_arguments = {
            "method": str(method).strip().upper(),
            "url": str(url).strip(),
            "headers": {k.lower(): norm_headers[k] for k in sorted(norm_headers)},
            "body": body,
        }
        request_digest = canonical_request_digest(
            envelope,
            tool_name,
            action_arguments,
            mode=mode,
        )
        token = self.capability_signer.mint(
            session_id=envelope.session_id or source_node_id,
            state_version=state.epoch,
            intent_hash=request_digest,
            ttl_ms=ttl_ms,
            now_ms=now_ms,
        )
        return token, state.epoch, request_digest

    def execute_privileged_egress(
        self,
        *,
        envelope: HostEnvelope,
        source_node_id: str,
        method: str,
        url: str,
        headers: Mapping[str, str] | None = None,
        body: Any = None,
        tool_name: str = "http_egress",
        fencing_epoch: int | None = None,
        capability_token: str | None = None,
        provenance_envelope: ProvenanceEnvelope | None = None,
        target_node_id: str = "egress-gateway",
        mode: DigestMode = "turn_scoped",
        approval_id: str | None = None,
        privileged: bool | None = True,
        now_ts: float | None = None,
        now_ms: int | None = None,
    ) -> EgressResult:
        """Enforce mesh Biba state, fencing epoch, capability lease, SSRF, and WAL ledger."""
        return self.egress_proxy.execute(
            envelope=envelope,
            source_node_id=source_node_id,
            method=method,
            url=url,
            headers=headers,
            body=body,
            tool_name=tool_name,
            fencing_epoch=fencing_epoch,
            capability_token=capability_token,
            provenance_envelope=provenance_envelope,
            target_node_id=target_node_id,
            mode=mode,
            approval_id=approval_id,
            privileged=privileged,
            now_ts=now_ts,
            now_ms=now_ms,
        )

    def close(self) -> None:
        """Close underlying mesh SQLite handles if supported."""
        close_fn = getattr(self.coordinator.store, "close", None)
        if callable(close_fn):
            close_fn()
