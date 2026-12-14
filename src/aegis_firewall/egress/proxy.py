"""Pre-socket egress enforcement proxy with fencing, Biba taint, secret injection, and WAL ledger."""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
import re
from typing import Any, Mapping, Protocol, runtime_checkable

import httpx

from aegis_firewall.action_ledger import (
    STATE_OUTCOME_UNKNOWN,
    ActionLedgerStore,
    DigestMode,
    HostEnvelope,
    canonical_request_digest,
)
from aegis_firewall.mesh import (
    IntegrityLevel,
    MeshQuarantineCoordinator,
    ProvenanceEnvelope,
)
from aegis_firewall.z3_arbitrator import CapabilityTokenSigner

from .policy import (
    DnsResolver,
    EgressPolicy,
    EgressPolicyViolation,
    validate_egress_target,
)

logger = logging.getLogger(__name__)

_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"})
_SECRET_PLACEHOLDER_RE = re.compile(r"aegis-secret://([A-Za-z0-9_.-]{1,128})")
_REDACTED_SECRET_MARKER = "[REDACTED_AEGIS_SECRET]"
_SAFE_RESPONSE_HEADER_NAMES = frozenset(
    {"content-type", "x-request-id", "x-correlation-id", "etag", "retry-after"}
)


@runtime_checkable
class SecretProvider(Protocol):
    """Host-side secret resolver injected strictly pre-dispatch into outbound headers."""

    def resolve(self, handle: str, tenant_id: str) -> str: ...


@dataclass(frozen=True, slots=True)
class EgressResult:
    """Fail-closed decision and scrubbed response metadata returned by `EgressEnforcementProxy`."""

    allowed: bool
    decision: str
    error_code: str
    request_digest: str
    status_code: int | None = None
    response_body_excerpt: str | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    fencing_epoch: int | None = None
    effective_integrity: IntegrityLevel | None = None


def _scrub_secret_values(text: str, resolved_secrets: list[str]) -> str:
    scrubbed = text
    for secret_val in resolved_secrets:
        if secret_val:
            scrubbed = scrubbed.replace(secret_val, _REDACTED_SECRET_MARKER)
    return scrubbed


def _normalize_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    normalized: dict[str, str] = {}
    for raw_key, raw_val in headers.items():
        if not isinstance(raw_key, str) or not isinstance(raw_val, str):
            raise ValueError("Header keys and values must be strings")
        key = raw_key.strip()
        if not key or "\r" in key or "\n" in key or "\r" in raw_val or "\n" in raw_val:
            raise ValueError("Invalid HTTP header characters")
        normalized[key] = raw_val
    return normalized


def _map_cap_token_error(reason: str) -> str:
    mapping = {
        "CAP_STATE_VERSION_MISMATCH": "DENY_STALE_FENCING_EPOCH",
        "CAP_TOKEN_EXPIRED": "DENY_CAPABILITY_EXPIRED",
        "CAP_INTENT_HASH_MISMATCH": "DENY_CAPABILITY_BINDING_MISMATCH",
        "CAP_SESSION_MISMATCH": "DENY_CAPABILITY_SESSION_MISMATCH",
        "INVALID_CAP_SIGNATURE": "DENY_INVALID_CAPABILITY",
        "MALFORMED_CAP_TOKEN": "DENY_INVALID_CAPABILITY",
    }
    return mapping.get(reason, "DENY_INVALID_CAPABILITY")


class EgressEnforcementProxy:
    """Deterministic pre-socket gate combining mesh integrity, fencing, leases, secrets, and ledger."""

    def __init__(
        self,
        *,
        ledger: ActionLedgerStore,
        coordinator: MeshQuarantineCoordinator,
        policy: EgressPolicy,
        capability_signer: CapabilityTokenSigner | None = None,
        secret_provider: SecretProvider | None = None,
        transport: httpx.BaseTransport | None = None,
        dns_resolver: DnsResolver | None = None,
    ) -> None:
        self.ledger = ledger
        self.coordinator = coordinator
        self.policy = policy
        self.capability_signer = capability_signer
        self.secret_provider = secret_provider
        self._transport = transport
        self._dns_resolver = dns_resolver

    def _inject_header_secrets(
        self,
        raw_headers: dict[str, str],
        tenant_id: str,
    ) -> tuple[dict[str, str], list[str]]:
        outbound_headers: dict[str, str] = {}
        resolved_secrets: list[str] = []

        for key, value in raw_headers.items():
            matches = list(_SECRET_PLACEHOLDER_RE.finditer(value))
            if not matches:
                outbound_headers[key] = value
                continue

            if self.secret_provider is None:
                raise PermissionError("DENY_SECRET_RESOLUTION_FAILED")

            rendered = value
            for match in matches:
                handle = match.group(1)
                resolved = self.secret_provider.resolve(handle, tenant_id)
                if not isinstance(resolved, str) or not resolved:
                    raise PermissionError("DENY_SECRET_RESOLUTION_FAILED")
                resolved_secrets.append(resolved)
                rendered = rendered.replace(match.group(0), resolved, 1)
            outbound_headers[key] = rendered

        return outbound_headers, resolved_secrets

    @staticmethod
    def _build_action_arguments(
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: Any,
    ) -> dict[str, Any]:
        return {
            "method": method,
            "url": url,
            "headers": {k.lower(): headers[k] for k in sorted(headers)},
            "body": body,
        }

    def execute(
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
        privileged: bool | None = None,
        now_ts: float | None = None,
        now_ms: int | None = None,
    ) -> EgressResult:
        """Validate all trust/fencing/SSRF gates before claiming `IN_FLIGHT` and opening HTTP I/O."""
        try:
            return self._execute_inner(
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
        except Exception as exc:
            logger.warning("egress_execute_fail_closed exc_type=%s", type(exc).__name__)
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_EGRESS_ERROR",
                request_digest="",
            )

    def _execute_inner(
        self,
        *,
        envelope: HostEnvelope,
        source_node_id: str,
        method: str,
        url: str,
        headers: Mapping[str, str] | None,
        body: Any,
        tool_name: str,
        fencing_epoch: int | None,
        capability_token: str | None,
        provenance_envelope: ProvenanceEnvelope | None,
        target_node_id: str,
        mode: DigestMode,
        approval_id: str | None,
        privileged: bool | None,
        now_ts: float | None,
        now_ms: int | None,
    ) -> EgressResult:
        norm_method = str(method).strip().upper()
        if norm_method not in _ALLOWED_HTTP_METHODS:
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_INVALID_METHOD",
                request_digest="",
            )

        try:
            norm_headers = _normalize_headers(headers)
        except ValueError:
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_INVALID_HEADERS",
                request_digest="",
            )

        action_arguments = self._build_action_arguments(
            method=norm_method,
            url=str(url).strip(),
            headers=norm_headers,
            body=body,
        )
        try:
            request_digest = canonical_request_digest(
                envelope,
                tool_name,
                action_arguments,
                mode=mode,
            )
        except (TypeError, ValueError):
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_INVALID_PAYLOAD",
                request_digest="",
            )

        source_state = self.coordinator.store.get_node_state(
            envelope.tenant_id,
            source_node_id,
        )
        if source_state is None:
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_UNKNOWN_NODE",
                request_digest=request_digest,
            )

        if source_state.integrity == IntegrityLevel.QUARANTINED:
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_NODE_QUARANTINED",
                request_digest=request_digest,
                fencing_epoch=source_state.epoch,
                effective_integrity=source_state.integrity,
            )

        if fencing_epoch is not None and int(fencing_epoch) != int(source_state.epoch):
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_STALE_FENCING_EPOCH",
                request_digest=request_digest,
                fencing_epoch=source_state.epoch,
                effective_integrity=source_state.integrity,
            )

        try:
            target = validate_egress_target(
                url,
                self.policy,
                dns_resolver=self._dns_resolver,
            )
        except EgressPolicyViolation as exc:
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code=exc.error_code,
                request_digest=request_digest,
                fencing_epoch=source_state.epoch,
                effective_integrity=source_state.integrity,
            )

        if privileged is not None:
            is_privileged = bool(privileged)
        elif self.policy.privileged_hosts:
            is_privileged = target.hostname in self.policy.privileged_hosts
        else:
            is_privileged = True

        effective_integrity = source_state.integrity
        if provenance_envelope is not None:
            hop = self.coordinator.evaluate_incoming_hop(
                envelope.tenant_id,
                target_node_id,
                tool_name,
                action_arguments,
                provenance_envelope,
                block_on_low_integrity=is_privileged,
                now_ts=now_ts,
            )
            effective_integrity = hop.effective_integrity
            if not hop.allowed:
                denied_code = (
                    "DENY_TAINTED_EGRESS"
                    if hop.code == "DENY_TAINTED_PRIVILEGED_HOP"
                    else hop.code
                )
                return EgressResult(
                    allowed=False,
                    decision="DENIED",
                    error_code=denied_code,
                    request_digest=request_digest,
                    fencing_epoch=source_state.epoch,
                    effective_integrity=effective_integrity,
                )
        elif source_state.integrity == IntegrityLevel.LOW and is_privileged:
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_TAINTED_EGRESS",
                request_digest=request_digest,
                fencing_epoch=source_state.epoch,
                effective_integrity=source_state.integrity,
            )

        if capability_token is not None or (provenance_envelope is None and self.policy.require_lease):
            if self.capability_signer is None or capability_token is None:
                return EgressResult(
                    allowed=False,
                    decision="DENIED",
                    error_code="DENY_MISSING_CAPABILITY_LEASE",
                    request_digest=request_digest,
                    fencing_epoch=source_state.epoch,
                    effective_integrity=effective_integrity,
                )
            ok, cap_reason = self.capability_signer.verify(
                capability_token,
                expected_session_id=envelope.session_id or source_node_id,
                expected_state_version=source_state.epoch,
                expected_intent_hash=request_digest,
                now_ms=now_ms,
            )
            if not ok:
                return EgressResult(
                    allowed=False,
                    decision="DENIED",
                    error_code=_map_cap_token_error(cap_reason),
                    request_digest=request_digest,
                    fencing_epoch=source_state.epoch,
                    effective_integrity=effective_integrity,
                )

        try:
            outbound_headers, resolved_secrets = self._inject_header_secrets(
                norm_headers,
                envelope.tenant_id,
            )
        except PermissionError:
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_SECRET_RESOLUTION_FAILED",
                request_digest=request_digest,
                fencing_epoch=source_state.epoch,
                effective_integrity=effective_integrity,
            )

        try:
            claim = self.ledger.claim_or_replay(
                envelope,
                tool_name,
                action_arguments,
                mode=mode,
                lease_seconds=self.policy.lease_seconds,
                now_ms=now_ms,
                approval_id=approval_id,
                expected_approval_digest=request_digest if approval_id is not None else None,
            )
        except PermissionError:
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_APPROVAL_MISMATCH",
                request_digest=request_digest,
                fencing_epoch=source_state.epoch,
                effective_integrity=effective_integrity,
            )
        except TimeoutError:
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_APPROVAL_EXPIRED",
                request_digest=request_digest,
                fencing_epoch=source_state.epoch,
                effective_integrity=effective_integrity,
            )
        except (KeyError, ValueError):
            return EgressResult(
                allowed=False,
                decision="DENIED",
                error_code="DENY_APPROVAL_INVALID",
                request_digest=request_digest,
                fencing_epoch=source_state.epoch,
                effective_integrity=effective_integrity,
            )

        action = str(claim["action"])
        if action == "REPLAY_RECEIPT":
            stored_receipt = claim.get("receipt") or {}
            excerpt = str(stored_receipt.get("body_excerpt", ""))
            scrubbed_excerpt = _scrub_secret_values(excerpt, resolved_secrets)
            raw_resp_headers = stored_receipt.get("headers") or {}
            scrubbed_headers = {
                str(k): _scrub_secret_values(str(v), resolved_secrets)
                for k, v in raw_resp_headers.items()
            }
            return EgressResult(
                allowed=True,
                decision="REPLAYED",
                error_code="OK",
                request_digest=request_digest,
                status_code=stored_receipt.get("status_code"),
                response_body_excerpt=scrubbed_excerpt,
                response_headers=scrubbed_headers,
                fencing_epoch=source_state.epoch,
                effective_integrity=effective_integrity,
            )

        if action == "REJECT_IN_PROGRESS":
            return EgressResult(
                allowed=False,
                decision="REJECT_IN_PROGRESS",
                error_code="EGRESS_IN_PROGRESS",
                request_digest=request_digest,
                fencing_epoch=source_state.epoch,
                effective_integrity=effective_integrity,
            )

        if action == "HALT_RECONCILE_REQUIRED":
            current_state = str(claim.get("state", STATE_OUTCOME_UNKNOWN))
            code = (
                "EGRESS_OUTCOME_UNKNOWN"
                if current_state == STATE_OUTCOME_UNKNOWN
                else "EGRESS_PREVIOUSLY_FAILED"
            )
            return EgressResult(
                allowed=False,
                decision=current_state,
                error_code=code,
                request_digest=request_digest,
                fencing_epoch=source_state.epoch,
                effective_integrity=effective_integrity,
            )

        return self._dispatch_http(
            request_digest=request_digest,
            method=norm_method,
            url=target.url,
            outbound_headers=outbound_headers,
            body=body,
            resolved_secrets=resolved_secrets,
            fencing_epoch=source_state.epoch,
            effective_integrity=effective_integrity,
            now_ms=now_ms,
        )

    def _dispatch_http(
        self,
        *,
        request_digest: str,
        method: str,
        url: str,
        outbound_headers: dict[str, str],
        body: Any,
        resolved_secrets: list[str],
        fencing_epoch: int,
        effective_integrity: IntegrityLevel,
        now_ms: int | None,
    ) -> EgressResult:
        request_kwargs: dict[str, Any] = {"headers": outbound_headers}
        if isinstance(body, (dict, list)):
            request_kwargs["json"] = body
        elif isinstance(body, bytes):
            request_kwargs["content"] = body
        elif body is not None:
            request_kwargs["content"] = str(body).encode("utf-8")

        try:
            with httpx.Client(
                transport=self._transport,
                follow_redirects=False,
                timeout=self.policy.timeout_seconds,
            ) as client:
                response = client.request(method, url, **request_kwargs)
        except (httpx.TimeoutException, httpx.NetworkError, httpx.TransportError, OSError) as exc:
            logger.warning(
                "egress_socket_outcome_unknown digest=%s exc_type=%s",
                request_digest,
                type(exc).__name__,
            )
            self.ledger.record_dispatch_unknown(
                request_digest,
                reason="EGRESS_SOCKET_OUTCOME_UNKNOWN",
                now_ms=now_ms,
            )
            return EgressResult(
                allowed=False,
                decision="OUTCOME_UNKNOWN",
                error_code="EGRESS_SOCKET_OUTCOME_UNKNOWN",
                request_digest=request_digest,
                fencing_epoch=fencing_epoch,
                effective_integrity=effective_integrity,
            )
        except Exception as exc:
            logger.warning(
                "egress_unexpected_dispatch_unknown digest=%s exc_type=%s",
                request_digest,
                type(exc).__name__,
            )
            self.ledger.record_dispatch_unknown(
                request_digest,
                reason="EGRESS_DISPATCH_OUTCOME_UNKNOWN",
                now_ms=now_ms,
            )
            return EgressResult(
                allowed=False,
                decision="OUTCOME_UNKNOWN",
                error_code="EGRESS_DISPATCH_OUTCOME_UNKNOWN",
                request_digest=request_digest,
                fencing_epoch=fencing_epoch,
                effective_integrity=effective_integrity,
            )

        if 300 <= response.status_code < 400:
            self.ledger.record_failure(
                request_digest,
                reason="DENY_REDIRECT_BLOCKED",
                now_ms=now_ms,
            )
            return EgressResult(
                allowed=False,
                decision="FAILED",
                error_code="DENY_REDIRECT_BLOCKED",
                request_digest=request_digest,
                status_code=response.status_code,
                fencing_epoch=fencing_epoch,
                effective_integrity=effective_integrity,
            )

        max_chars = self.policy.max_response_excerpt_chars
        raw_excerpt = response.text[:max_chars] if max_chars > 0 else ""
        scrubbed_excerpt = _scrub_secret_values(raw_excerpt, resolved_secrets)
        scrubbed_headers = {
            k.lower(): _scrub_secret_values(v, resolved_secrets)
            for k, v in response.headers.items()
            if k.lower() in _SAFE_RESPONSE_HEADER_NAMES
        }
        canonical_receipt = {
            "status_code": response.status_code,
            "body_excerpt": scrubbed_excerpt,
            "headers": scrubbed_headers,
        }
        commit_res = self.ledger.record_commit(
            request_digest,
            canonical_receipt,
            now_ms=now_ms,
        )
        if not commit_res.get("transition_applied", True):
            return EgressResult(
                allowed=False,
                decision="OUTCOME_UNKNOWN",
                error_code="EGRESS_LATE_COMPLETION_OUTCOME_UNKNOWN",
                request_digest=request_digest,
                status_code=response.status_code,
                fencing_epoch=fencing_epoch,
                effective_integrity=effective_integrity,
            )

        return EgressResult(
            allowed=True,
            decision="COMMITTED",
            error_code="OK",
            request_digest=request_digest,
            status_code=response.status_code,
            response_body_excerpt=scrubbed_excerpt,
            response_headers=scrubbed_headers,
            fencing_epoch=fencing_epoch,
            effective_integrity=effective_integrity,
        )
