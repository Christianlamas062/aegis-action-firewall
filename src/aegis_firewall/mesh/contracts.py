"""Immutable contracts, canonical JCS/HMAC helpers, and Protocols for the decoupled `mesh` submodule."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import hashlib
import hmac
import json
import math
from typing import Any, Protocol, runtime_checkable


class IntegrityLevel(IntEnum):
    """Monotonic East-West node integrity states (`HIGH < LOW < QUARANTINED`)."""

    HIGH = 0
    LOW = 1
    QUARANTINED = 2


@dataclass(frozen=True, slots=True)
class NodeState:
    """Authoritative integrity and epoch snapshot for a mesh node."""

    tenant_id: str
    node_id: str
    integrity: IntegrityLevel
    epoch: int
    last_heartbeat_ts: float
    updated_ts: float
    reason: str = ""


_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {
        "tenant_id",
        "origin_node_id",
        "target_node_id",
        "origin_integrity",
        "origin_epoch",
        "request_digest",
        "nonce",
        "issued_at_ts",
        "signature_hex",
    }
)


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    return value.strip()


def _require_strict_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer")
    return int(value)


def _require_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a number")
    num = float(value)
    if not math.isfinite(num):
        raise ValueError(f"{field_name} must be finite")
    return num


def _require_hex_str(value: Any, field_name: str, *, length: int | None = None) -> str:
    norm = _require_non_empty_str(value, field_name).lower()
    if length is not None and len(norm) != length:
        raise ValueError(f"{field_name} must be {length} hex characters")
    int(norm, 16)
    return norm


@dataclass(frozen=True, slots=True)
class ProvenanceEnvelope:
    """Signed single-use East-West hop provenance envelope."""

    tenant_id: str
    origin_node_id: str
    target_node_id: str
    origin_integrity: IntegrityLevel
    origin_epoch: int
    request_digest: str
    nonce: str
    issued_at_ts: float
    signature_hex: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize envelope into a plain JSON-compatible dictionary."""
        return {
            "tenant_id": self.tenant_id,
            "origin_node_id": self.origin_node_id,
            "target_node_id": self.target_node_id,
            "origin_integrity": int(self.origin_integrity),
            "origin_epoch": int(self.origin_epoch),
            "request_digest": self.request_digest,
            "nonce": self.nonce,
            "issued_at_ts": float(self.issued_at_ts),
            "signature_hex": self.signature_hex,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ProvenanceEnvelope:
        """Strictly parse and validate an envelope dict (`extra='forbid'`)."""
        if not isinstance(data, dict):
            raise ValueError("Provenance envelope must be a JSON object")
        keys = frozenset(data.keys())
        if keys != _ENVELOPE_KEYS:
            raise ValueError("Provenance envelope keys mismatch")

        tenant_id = _require_non_empty_str(data["tenant_id"], "tenant_id")
        origin_node_id = _require_non_empty_str(data["origin_node_id"], "origin_node_id")
        target_node_id = _require_non_empty_str(data["target_node_id"], "target_node_id")

        raw_integrity = data["origin_integrity"]
        if isinstance(raw_integrity, str):
            try:
                origin_integrity = IntegrityLevel[raw_integrity.strip().upper()]
            except KeyError as exc:
                raise ValueError("Invalid origin_integrity name") from exc
        else:
            origin_integrity = IntegrityLevel(
                _require_strict_int(raw_integrity, "origin_integrity")
            )

        origin_epoch = _require_strict_int(data["origin_epoch"], "origin_epoch")
        if origin_epoch < 1:
            raise ValueError("origin_epoch must be >= 1")

        request_digest = _require_hex_str(data["request_digest"], "request_digest", length=64)
        nonce = _require_non_empty_str(data["nonce"], "nonce")
        issued_at_ts = _require_finite_float(data["issued_at_ts"], "issued_at_ts")
        signature_hex = _require_hex_str(data["signature_hex"], "signature_hex", length=64)

        return cls(
            tenant_id=tenant_id,
            origin_node_id=origin_node_id,
            target_node_id=target_node_id,
            origin_integrity=origin_integrity,
            origin_epoch=origin_epoch,
            request_digest=request_digest,
            nonce=nonce,
            issued_at_ts=issued_at_ts,
            signature_hex=signature_hex,
        )


@dataclass(frozen=True, slots=True)
class HopDecision:
    """Deterministic fail-closed decision emitted for an East-West mesh hop."""

    allowed: bool
    effective_integrity: IntegrityLevel
    code: str
    propagated_taint: bool = False
    origin_epoch: int | None = None
    target_epoch: int | None = None


@runtime_checkable
class NodeStateStore(Protocol):
    """Persistence contract for authoritative node integrity, nonces, and audit events."""

    def get_node_state(self, tenant_id: str, node_id: str) -> NodeState | None: ...

    def record_heartbeat(self, tenant_id: str, node_id: str, now_ts: float) -> NodeState: ...

    def ratchet_integrity(
        self,
        tenant_id: str,
        node_id: str,
        min_level: IntegrityLevel,
        reason: str,
        now_ts: float,
    ) -> NodeState: ...

    def quarantine_node(
        self, tenant_id: str, node_id: str, reason: str, now_ts: float
    ) -> NodeState: ...

    def release_quarantine(
        self,
        tenant_id: str,
        node_id: str,
        operator_id: str,
        approval_digest: str,
        now_ts: float,
    ) -> NodeState: ...

    def consume_nonce(
        self, tenant_id: str, nonce: str, expires_at_ts: float, now_ts: float
    ) -> bool: ...

    def list_audit_events(
        self, tenant_id: str, node_id: str | None = None
    ) -> list[dict[str, Any]]: ...


@runtime_checkable
class LeaseRevoker(Protocol):
    """Contract for immediate out-of-band lease/credential revocation on node quarantine."""

    def revoke_node_leases(self, tenant_id: str, node_id: str, epoch: int) -> None: ...


def canonical_json_bytes(obj: Any) -> bytes:
    """Encode *obj* as strict RFC 8785-style canonical JSON UTF-8 bytes without NaN/Infinity."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_request_digest(tool_name: str, arguments: Any) -> str:
    """Compute lowercase SHA-256 hex digest over ``{"tool_name": tool_name, "arguments": arguments}``."""
    norm_tool = _require_non_empty_str(tool_name, "tool_name")
    payload = {"tool_name": norm_tool, "arguments": arguments}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _signed_payload_bytes(
    *,
    tenant_id: str,
    origin_node_id: str,
    target_node_id: str,
    origin_integrity: IntegrityLevel,
    origin_epoch: int,
    request_digest: str,
    nonce: str,
    issued_at_ts: float,
) -> bytes:
    return canonical_json_bytes(
        {
            "tenant_id": tenant_id,
            "origin_node_id": origin_node_id,
            "target_node_id": target_node_id,
            "origin_integrity": int(origin_integrity),
            "origin_epoch": int(origin_epoch),
            "request_digest": request_digest,
            "nonce": nonce,
            "issued_at_ts": float(issued_at_ts),
        }
    )


def sign_envelope_fields(
    hmac_secret: bytes,
    *,
    tenant_id: str,
    origin_node_id: str,
    target_node_id: str,
    origin_integrity: IntegrityLevel,
    origin_epoch: int,
    request_digest: str,
    nonce: str,
    issued_at_ts: float,
) -> str:
    """Compute lowercase hex HMAC-SHA256 signature over canonical provenance fields."""
    if not isinstance(hmac_secret, (bytes, bytearray)) or len(hmac_secret) < 32:
        raise ValueError("hmac_secret must be at least 32 bytes")
    msg = _signed_payload_bytes(
        tenant_id=tenant_id,
        origin_node_id=origin_node_id,
        target_node_id=target_node_id,
        origin_integrity=origin_integrity,
        origin_epoch=origin_epoch,
        request_digest=request_digest,
        nonce=nonce,
        issued_at_ts=issued_at_ts,
    )
    return hmac.new(bytes(hmac_secret), msg, hashlib.sha256).hexdigest()


def verify_envelope_signature(hmac_secret: bytes, envelope: ProvenanceEnvelope) -> bool:
    """Constant-time HMAC-SHA256 verification of *envelope*."""
    if not isinstance(hmac_secret, (bytes, bytearray)) or len(hmac_secret) < 32:
        return False
    expected = sign_envelope_fields(
        hmac_secret,
        tenant_id=envelope.tenant_id,
        origin_node_id=envelope.origin_node_id,
        target_node_id=envelope.target_node_id,
        origin_integrity=envelope.origin_integrity,
        origin_epoch=envelope.origin_epoch,
        request_digest=envelope.request_digest,
        nonce=envelope.nonce,
        issued_at_ts=envelope.issued_at_ts,
    )
    return hmac.compare_digest(expected, envelope.signature_hex)
