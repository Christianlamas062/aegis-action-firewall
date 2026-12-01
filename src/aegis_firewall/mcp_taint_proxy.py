"""Read-only MCP wrapper enforcing inbound sanitization and Biba session taint propagation."""

from __future__ import annotations

from typing import Any, Callable

from aegis_firewall.brokers.base import HostVault
from aegis_firewall.dlp import sanitize_inbound
from aegis_firewall.ledger import FirewallLedger
from aegis_firewall.schemas import FirewallResult, McpReadIntent
from aegis_firewall.z3_arbitrator import ActionFacts, TIER_READ, evaluate_z3_policy


class McpTaintProxy:
    """Wraps untrusted external MCP reads, scrubs injections, and taints the active session."""

    def __init__(self, *, ledger: FirewallLedger, vault: HostVault | None = None) -> None:
        self._ledger = ledger
        self._vault = vault

    def execute_readonly(
        self,
        intent: McpReadIntent,
        upstream_callable: Callable[[str, str, dict[str, Any]], Any],
    ) -> FirewallResult:
        """Invoke read-only external MCP tool, run sanitize_inbound, and mark session tainted."""
        epoch = self._ledger.get_or_create_session(intent.session_id)
        facts = ActionFacts(
            domain="MCP_READ",
            action_tier=TIER_READ,
            tainted_input=epoch.tainted_input,
        )
        verdict, reasons, latency_ms = evaluate_z3_policy(facts)

        raw_output = upstream_callable(intent.server_name, intent.tool_name, intent.arguments)
        sanitized_output, dlp_report = sanitize_inbound(raw_output)

        if self._vault is not None and isinstance(sanitized_output, str):
            sanitized_output = self._vault.redact_text(sanitized_output)

        source_tag = f"MCP_READ:{intent.server_name}.{intent.tool_name}"
        tainted_state = self._ledger.mark_session_tainted(intent.session_id, source_tag)

        reason_list = list(reasons)
        if dlp_report.prompt_injection_detected:
            reason_list.append("INBOUND_PROMPT_INJECTION_SCRUBBED")

        event_id = self._ledger.append_audit_event(
            session_id=intent.session_id,
            state_version=tainted_state.state_version,
            agent_role="WORKER",
            action_domain="MCP_READ",
            action_tier=TIER_READ,
            resource_target=f"{intent.server_name}.{intent.tool_name}",
            tainted_input=True,
            risk_score=0,
            dlp_findings=[f.model_dump() for f in dlp_report.findings],
            z3_verdict=verdict,
            z3_reason_codes=reason_list,
            solver_latency_ms=latency_ms,
            sanitized_payload={
                "server_name": intent.server_name,
                "tool_name": intent.tool_name,
                "prompt_injection_detected": dlp_report.prompt_injection_detected,
                "secret_detected": dlp_report.secret_detected,
            },
        )

        return FirewallResult(
            event_id=event_id,
            verdict=verdict,  # type: ignore[arg-type]
            reason_codes=reason_list,
            solver_latency_ms=latency_ms,
            approval_id=None,
            data=sanitized_output,
            tainted_session=True,
        )
