"""Profile 1 adapter: Workstations -> Internal MCP Servers (`X-Aegis-Provenance` / `_meta`)."""

from __future__ import annotations

from collections.abc import Set as AbstractSet
import logging
from typing import Any, Mapping

from ..contracts import HopDecision
from ..coordinator import MeshQuarantineCoordinator
from ._common import decode_provenance_value, deny_decision, get_header_case_insensitive

logger = logging.getLogger(__name__)


def verify_mcp_hop(
    coordinator: MeshQuarantineCoordinator,
    expected_tenant_id: str,
    expected_target_node_id: str,
    rpc_payload: Any,
    headers: Mapping[str, str] | None = None,
    privileged_tools: AbstractSet[str] = frozenset(),
    now_ts: float | None = None,
) -> tuple[HopDecision, dict[str, Any] | None]:
    """Verify an incoming JSON-RPC `tools/call` request against East-West mesh provenance."""
    try:
        if not isinstance(rpc_payload, Mapping):
            decision = deny_decision("DENY_MALFORMED_PROVENANCE")
            return decision, {"code": -32003, "message": decision.code}

        params = rpc_payload.get("params")
        if not isinstance(params, Mapping):
            decision = deny_decision("DENY_MALFORMED_PROVENANCE")
            return decision, {"code": -32003, "message": decision.code}

        raw_tool = params.get("name")
        if not isinstance(raw_tool, str) or not raw_tool.strip():
            decision = deny_decision("DENY_MALFORMED_PROVENANCE")
            return decision, {"code": -32003, "message": decision.code}
        tool_name = raw_tool.strip()

        if "arguments" in params and not isinstance(params.get("arguments"), Mapping):
            decision = deny_decision("DENY_MALFORMED_PROVENANCE")
            return decision, {"code": -32003, "message": decision.code}
        arguments = dict(params.get("arguments") or {})

        header_raw = get_header_case_insensitive(headers, "X-Aegis-Provenance")
        if header_raw is not None:
            raw_prov: Any = header_raw
        else:
            meta = params.get("_meta")
            raw_prov = meta.get("aegis_provenance") if isinstance(meta, Mapping) else None

        envelope, err_code = decode_provenance_value(raw_prov)
        if err_code is not None or envelope is None:
            decision = deny_decision(err_code or "DENY_MALFORMED_PROVENANCE")
            return decision, {"code": -32003, "message": decision.code}

        decision = coordinator.evaluate_incoming_hop(
            expected_tenant_id=expected_tenant_id,
            expected_target_node_id=expected_target_node_id,
            tool_name=tool_name,
            arguments=arguments,
            envelope=envelope,
            block_on_low_integrity=(tool_name in privileged_tools),
            now_ts=now_ts,
        )
        if not decision.allowed:
            return decision, {"code": -32003, "message": decision.code}
        return decision, None
    except Exception as exc:
        logger.warning("MCP edge adapter failed closed (%s)", type(exc).__name__)
        decision = deny_decision("DENY_COORDINATOR_ERROR")
        return decision, {"code": -32003, "message": decision.code}
