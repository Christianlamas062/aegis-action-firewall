"""Profile 2 adapter: Multi-Agent Fleets / M2M HTTP & Queue Consumers."""

from __future__ import annotations

import logging
from typing import Any, Mapping

from ..contracts import HopDecision
from ..coordinator import MeshQuarantineCoordinator
from ._common import decode_provenance_value, deny_decision, get_header_case_insensitive

logger = logging.getLogger(__name__)


def verify_service_hop(
    coordinator: MeshQuarantineCoordinator,
    expected_tenant_id: str,
    expected_target_node_id: str,
    action_name: str,
    payload: Any,
    headers: Mapping[str, str] | None,
    require_high_integrity: bool = False,
    now_ts: float | None = None,
) -> tuple[HopDecision, dict[str, str]]:
    """Verify an incoming M2M HTTP/queue hop and emit normalized provenance response headers."""
    try:
        raw_header = get_header_case_insensitive(headers, "X-Aegis-Provenance")
        envelope, err_code = decode_provenance_value(raw_header)
        if err_code is not None or envelope is None:
            decision = deny_decision(err_code or "DENY_MALFORMED_PROVENANCE")
        else:
            decision = coordinator.evaluate_incoming_hop(
                expected_tenant_id=expected_tenant_id,
                expected_target_node_id=expected_target_node_id,
                tool_name=action_name,
                arguments=payload,
                envelope=envelope,
                block_on_low_integrity=bool(require_high_integrity),
                now_ts=now_ts,
            )
    except Exception as exc:
        logger.warning("Service edge adapter failed closed (%s)", type(exc).__name__)
        decision = deny_decision("DENY_COORDINATOR_ERROR")

    response_headers = {
        "X-Aegis-Integrity": decision.effective_integrity.name,
        "X-Aegis-Decision": decision.code,
    }
    return decision, response_headers
