"""Public package exports for `aegis-action-firewall`."""

from __future__ import annotations

from typing import Any

from aegis_firewall.action_ledger import (
    ActionLedgerStore,
    HostEnvelope,
    canonical_jcs_str,
    canonical_request_digest,
)
from aegis_firewall.brokers import HostBrokerError, HostVault, HttpHostBroker, SqlHostBroker
from aegis_firewall.dlp import DlpFinding, DlpReport, sanitize_inbound, scan_outbound
from aegis_firewall.egress import (
    EgressEnforcementProxy,
    EgressPolicy,
    EgressResult,
    SecretProvider,
)
from aegis_firewall.ledger import FirewallLedger, SessionEpochState
from aegis_firewall.mcp_taint_proxy import McpTaintProxy
from aegis_firewall.orchestrator import ActionFirewallOrchestrator
from aegis_firewall.pipeline import AegisEnforcementPipeline
from aegis_firewall.parsers import (
    HttpValidationFacts,
    SqlAstFacts,
    analyze_sql_ast,
    validate_http_intent,
)
from aegis_firewall.schemas import (
    FirewallPolicies,
    FirewallResult,
    HitlPolicyConfig,
    HttpActionIntent,
    HttpPolicyConfig,
    McpReadIntent,
    SqlActionIntent,
    SqlPolicyConfig,
    load_policies,
)
from aegis_firewall.z3_arbitrator import (
    ActionFacts,
    CapabilityTokenSigner,
    TIER_DESTRUCTIVE,
    TIER_READ,
    TIER_WRITE_SCOPED,
    TIER_WRITE_SENSITIVE,
    evaluate_z3_policy,
)

__all__ = [
    "ActionFacts",
    "ActionFirewallOrchestrator",
    "ActionLedgerStore",
    "AegisEnforcementPipeline",
    "CapabilityTokenSigner",
    "DlpFinding",
    "DlpReport",
    "EgressEnforcementProxy",
    "EgressPolicy",
    "EgressResult",
    "FirewallLedger",
    "FirewallPolicies",
    "FirewallResult",
    "HitlPolicyConfig",
    "HostBrokerError",
    "HostEnvelope",
    "HostVault",
    "HttpActionIntent",
    "HttpHostBroker",
    "HttpPolicyConfig",
    "HttpValidationFacts",
    "McpReadIntent",
    "McpTaintProxy",
    "SecretProvider",
    "SessionEpochState",
    "SqlActionIntent",
    "SqlAstFacts",
    "SqlHostBroker",
    "SqlPolicyConfig",
    "TIER_DESTRUCTIVE",
    "TIER_READ",
    "TIER_WRITE_SCOPED",
    "TIER_WRITE_SENSITIVE",
    "analyze_sql_ast",
    "canonical_jcs_str",
    "canonical_request_digest",
    "create_console_app",
    "create_mcp_server",
    "evaluate_z3_policy",
    "load_policies",
    "sanitize_inbound",
    "scan_outbound",
    "validate_http_intent",
]


def __getattr__(name: str) -> Any:
    """Lazy-export servers so `python -m aegis_firewall.<mod>` avoids runpy warnings."""
    if name == "create_mcp_server":
        from aegis_firewall.mcp_server import create_mcp_server

        return create_mcp_server
    if name == "create_console_app":
        from aegis_firewall.console_api import create_console_app

        return create_console_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
