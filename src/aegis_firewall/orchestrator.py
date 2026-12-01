"""Single-pipeline Zero-Trust Action Firewall Orchestrator: Parse -> DLP -> Z3 -> Ledger -> Broker / HITL."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from typing import Any, Callable

import httpx

from aegis_firewall.brokers.base import HostVault
from aegis_firewall.brokers.http_broker import HttpHostBroker
from aegis_firewall.brokers.sql_broker import SqlHostBroker
from aegis_firewall.dlp import sanitize_inbound, scan_outbound
from aegis_firewall.ledger import FirewallLedger
from aegis_firewall.mcp_taint_proxy import McpTaintProxy
from aegis_firewall.parsers.http_validator import validate_http_intent
from aegis_firewall.parsers.sql_ast import analyze_sql_ast
from aegis_firewall.schemas import (
    FirewallPolicies,
    FirewallResult,
    HttpActionIntent,
    McpReadIntent,
    SqlActionIntent,
)
from aegis_firewall.z3_arbitrator import (
    ActionFacts,
    CapabilityTokenSigner,
    TIER_WRITE_SCOPED,
    evaluate_z3_policy,
)


def _canonical_intent_hash(domain: str, intent_dict: dict[str, Any]) -> str:
    canonical = json.dumps(
        {"domain": domain, "intent": intent_dict},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ActionFirewallOrchestrator:
    """Coordinates deterministic parsing, DLP, Z3 SMT verification, SHA-256 WAL ledger, and host brokers."""

    def __init__(
        self,
        *,
        policies: FirewallPolicies,
        ledger: FirewallLedger,
        vault: HostVault,
        sql_broker: SqlHostBroker | None = None,
        http_broker: HttpHostBroker | None = None,
        http_transport: httpx.BaseTransport | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self._policies = policies
        self._ledger = ledger
        self._vault = vault
        self._signer = CapabilityTokenSigner(vault.get_master_key())
        self._sql_broker = (
            sql_broker
            if sql_broker is not None
            else SqlHostBroker(
                vault=vault,
                signer=self._signer,
                max_select_rows=policies.sql.max_select_rows,
            )
        )
        self._http_broker = (
            http_broker
            if http_broker is not None
            else HttpHostBroker(
                vault=vault,
                signer=self._signer,
                transport=http_transport,
            )
        )
        self._mcp_proxy = McpTaintProxy(ledger=ledger, vault=vault)
        self._dns_resolver = dns_resolver
        self._approval_lock = threading.RLock()

    def __repr__(self) -> str:
        return "<ActionFirewallOrchestrator>"

    @property
    def ledger(self) -> FirewallLedger:
        """Underlying SHA-256 WAL ledger."""
        return self._ledger

    @property
    def policies(self) -> FirewallPolicies:
        """Loaded firewall policies."""
        return self._policies

    def execute_sql(
        self,
        intent: SqlActionIntent,
        *,
        human_approved: bool = False,
        agent_role_override: str | None = None,
    ) -> FirewallResult:
        """Evaluate an agent SQL intent through AST -> DLP -> Z3 -> Ledger -> SqlHostBroker."""
        epoch = self._ledger.get_or_create_session(
            intent.session_id,
            max_writes_per_epoch=self._policies.sql.max_writes_per_epoch,
        )
        ast_facts = analyze_sql_ast(intent.query, self._policies.sql)
        dlp_out = scan_outbound({"query": intent.query, "params": intent.params})

        facts = ActionFacts(
            domain="SQL",
            action_tier=ast_facts.action_tier,
            statement_count=ast_facts.statement_count,
            is_ddl=ast_facts.is_ddl,
            is_write_sql=ast_facts.is_write_sql,
            requires_where=ast_facts.requires_where,
            has_where=ast_facts.has_where,
            tautology_where=ast_facts.tautology_where,
            table_allowed=ast_facts.table_allowed,
            row_limit=ast_facts.row_limit,
            max_select_rows=ast_facts.max_select_rows,
            tainted_input=epoch.tainted_input,
            outbound_secret_detected=dlp_out.secret_detected,
            pii_detected=dlp_out.pii_detected,
            risk_score=intent.risk_score,
            writes_in_epoch=epoch.writes_in_epoch,
            max_writes_per_epoch=epoch.max_writes_per_epoch,
            human_approved=human_approved,
        )
        verdict, reasons, latency_ms = evaluate_z3_policy(facts)

        query_preview = (
            "[REDACTED_SECRET_QUERY]"
            if dlp_out.secret_detected
            else self._vault.redact_text(intent.query[:200])
        )
        sanitized_payload = {
            "connection_id": intent.connection_id,
            "operation": ast_facts.operation,
            "tables": list(ast_facts.tables),
            "row_limit": ast_facts.row_limit,
            "params_count": len(intent.params),
            "query_preview": query_preview,
            "human_approved": human_approved,
        }
        effective_role = agent_role_override or intent.agent_role
        event_id = self._ledger.append_audit_event(
            session_id=intent.session_id,
            state_version=epoch.state_version,
            agent_role=effective_role,
            action_domain="SQL",
            action_tier=ast_facts.action_tier,
            resource_target=ast_facts.resource_target,
            tainted_input=epoch.tainted_input,
            risk_score=intent.risk_score,
            dlp_findings=[f.model_dump() for f in dlp_out.findings],
            z3_verdict=verdict,
            z3_reason_codes=reasons,
            solver_latency_ms=latency_ms,
            sanitized_payload=sanitized_payload,
        )

        if verdict in {"DENY", "QUARANTINE"}:
            return FirewallResult(
                event_id=event_id,
                verdict=verdict,  # type: ignore[arg-type]
                reason_codes=reasons,
                solver_latency_ms=latency_ms,
                approval_id=None,
                data=None,
                tainted_session=epoch.tainted_input,
            )

        intent_dict = intent.model_dump(mode="json")
        intent_hash = _canonical_intent_hash("SQL", intent_dict)

        if verdict == "PENDING_APPROVAL":
            approval_id = self._ledger.enqueue_approval(
                event_id=event_id,
                session_id=intent.session_id,
                state_version=epoch.state_version,
                action_domain="SQL",
                resource_target=ast_facts.resource_target,
                intent_hash=intent_hash,
                frozen_intent_json=json.dumps(intent_dict, sort_keys=True),
                ttl_seconds=self._policies.hitl.approval_ttl_seconds,
            )
            return FirewallResult(
                event_id=event_id,
                verdict="PENDING_APPROVAL",
                reason_codes=reasons,
                solver_latency_ms=latency_ms,
                approval_id=approval_id,
                data=None,
                tainted_session=epoch.tainted_input,
            )

        cap_token = self._signer.mint(
            session_id=intent.session_id,
            state_version=epoch.state_version,
            intent_hash=intent_hash,
        )
        exec_out = self._sql_broker.execute(
            cap_token=cap_token,
            session_id=intent.session_id,
            state_version=epoch.state_version,
            intent_hash=intent_hash,
            connection_id=intent.connection_id,
            query=intent.query,
            params=intent.params,
            is_write=ast_facts.is_write_sql,
            max_rows=ast_facts.row_limit if not ast_facts.is_write_sql else None,
        )

        tainted_now = epoch.tainted_input
        if ast_facts.is_write_sql:
            self._ledger.increment_epoch_write(intent.session_id)
            result_data: Any = {"rowcount": exec_out["rowcount"]}
        else:
            clean_rows, in_dlp = sanitize_inbound(exec_out["rows"])
            if in_dlp.tainted:
                updated = self._ledger.mark_session_tainted(
                    intent.session_id,
                    f"SQL_READ:{','.join(ast_facts.tables) or 'unknown'}",
                )
                tainted_now = updated.tainted_input
            result_data = clean_rows

        return FirewallResult(
            event_id=event_id,
            verdict="COMMIT",
            reason_codes=reasons,
            solver_latency_ms=latency_ms,
            approval_id=None,
            data=result_data,
            tainted_session=tainted_now,
        )

    def execute_http(
        self,
        intent: HttpActionIntent,
        *,
        human_approved: bool = False,
        agent_role_override: str | None = None,
    ) -> FirewallResult:
        """Evaluate an outbound HTTP intent through SSRF/DLP/Z3/Ledger/HttpHostBroker."""
        epoch = self._ledger.get_or_create_session(
            intent.session_id,
            max_writes_per_epoch=self._policies.sql.max_writes_per_epoch,
        )
        http_facts = validate_http_intent(
            intent,
            self._policies.http,
            dns_resolver=self._dns_resolver,
        )
        dlp_out = scan_outbound(
            {"url": intent.url, "headers": intent.headers, "json_body": intent.json_body}
        )

        facts = ActionFacts(
            domain="HTTP",
            action_tier=http_facts.action_tier,
            domain_allowed=http_facts.domain_allowed,
            is_https=http_facts.is_https,
            is_private_ip=http_facts.is_private_ip,
            payload_bytes=http_facts.payload_bytes,
            max_payload_bytes=http_facts.max_payload_bytes,
            tainted_input=epoch.tainted_input,
            outbound_secret_detected=dlp_out.secret_detected,
            pii_detected=dlp_out.pii_detected,
            risk_score=intent.risk_score,
            writes_in_epoch=epoch.writes_in_epoch,
            max_writes_per_epoch=epoch.max_writes_per_epoch,
            human_approved=human_approved,
        )
        verdict, reasons, latency_ms = evaluate_z3_policy(facts)

        sanitized_payload = {
            "service_id": intent.service_id,
            "method": http_facts.method,
            "hostname": http_facts.hostname,
            "path": http_facts.path,
            "payload_bytes": http_facts.payload_bytes,
            "human_approved": human_approved,
        }
        effective_role = agent_role_override or intent.agent_role
        event_id = self._ledger.append_audit_event(
            session_id=intent.session_id,
            state_version=epoch.state_version,
            agent_role=effective_role,
            action_domain="HTTP",
            action_tier=http_facts.action_tier,
            resource_target=http_facts.resource_target,
            tainted_input=epoch.tainted_input,
            risk_score=intent.risk_score,
            dlp_findings=[f.model_dump() for f in dlp_out.findings],
            z3_verdict=verdict,
            z3_reason_codes=reasons,
            solver_latency_ms=latency_ms,
            sanitized_payload=sanitized_payload,
        )

        if verdict in {"DENY", "QUARANTINE"}:
            return FirewallResult(
                event_id=event_id,
                verdict=verdict,  # type: ignore[arg-type]
                reason_codes=reasons,
                solver_latency_ms=latency_ms,
                approval_id=None,
                data=None,
                tainted_session=epoch.tainted_input,
            )

        intent_dict = intent.model_dump(mode="json")
        intent_hash = _canonical_intent_hash("HTTP", intent_dict)

        if verdict == "PENDING_APPROVAL":
            approval_id = self._ledger.enqueue_approval(
                event_id=event_id,
                session_id=intent.session_id,
                state_version=epoch.state_version,
                action_domain="HTTP",
                resource_target=http_facts.resource_target,
                intent_hash=intent_hash,
                frozen_intent_json=json.dumps(intent_dict, sort_keys=True),
                ttl_seconds=self._policies.hitl.approval_ttl_seconds,
            )
            return FirewallResult(
                event_id=event_id,
                verdict="PENDING_APPROVAL",
                reason_codes=reasons,
                solver_latency_ms=latency_ms,
                approval_id=approval_id,
                data=None,
                tainted_session=epoch.tainted_input,
            )

        cap_token = self._signer.mint(
            session_id=intent.session_id,
            state_version=epoch.state_version,
            intent_hash=intent_hash,
        )
        resp = self._http_broker.execute(
            cap_token=cap_token,
            session_id=intent.session_id,
            state_version=epoch.state_version,
            intent_hash=intent_hash,
            service_id=intent.service_id,
            method=intent.method,
            url=intent.url,
            headers=intent.headers,
            json_body=intent.json_body,
        )
        if http_facts.action_tier >= TIER_WRITE_SCOPED:
            self._ledger.increment_epoch_write(intent.session_id)

        clean_body, in_dlp = sanitize_inbound(resp["body"])
        tainted_now = epoch.tainted_input
        if in_dlp.tainted:
            updated = self._ledger.mark_session_tainted(
                intent.session_id,
                f"HTTP_READ:{http_facts.hostname}",
            )
            tainted_now = updated.tainted_input

        return FirewallResult(
            event_id=event_id,
            verdict="COMMIT",
            reason_codes=reasons,
            solver_latency_ms=latency_ms,
            approval_id=None,
            data={"status_code": resp["status_code"], "body": clean_body},
            tainted_session=tainted_now,
        )

    def execute_mcp_readonly(
        self,
        intent: McpReadIntent,
        upstream_callable: Callable[[str, str, dict[str, Any]], Any],
    ) -> FirewallResult:
        """Execute an external read-only MCP tool under inbound DLP sanitization and taint lock."""
        return self._mcp_proxy.execute_readonly(intent, upstream_callable)

    def execute_approved_action(
        self,
        approval_id: str,
        reviewer_id: str,
        *,
        note: str = "",
        now_ms: int | None = None,
    ) -> FirewallResult:
        """Atomically verify expiration, constant-time intent hash, claim once, and execute with HITL."""
        cur_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
        with self._approval_lock:
            row = self._ledger.get_approval(approval_id)
            if row is None:
                raise KeyError(f"Unknown approval_id: {approval_id!r}")

            status = str(row["status"])
            if status not in {"PENDING", "APPROVED"}:
                raise ValueError(f"Approval {approval_id} already finalized as {status}")

            if cur_ms > int(row["expires_at_ms"]):
                self._ledger.mark_approval_expired(approval_id, now_ms=cur_ms)
                raise TimeoutError(f"Approval {approval_id} has expired")

            try:
                frozen_dict = json.loads(str(row["frozen_intent_json"]))
            except json.JSONDecodeError:
                raise ValueError("Frozen approval intent JSON is corrupted") from None
            if not isinstance(frozen_dict, dict):
                raise ValueError("Frozen approval intent JSON must be an object")

            domain = str(row["action_domain"])
            recomputed_hash = _canonical_intent_hash(domain, frozen_dict)
            if not hmac.compare_digest(recomputed_hash, str(row["intent_hash"])):
                raise ValueError("Frozen approval intent failed integrity hash verification")

            self._ledger.claim_approval_for_execution(
                approval_id,
                reviewer_id,
                note=note,
                now_ms=cur_ms,
            )

            if domain == "SQL":
                result = self.execute_sql(
                    SqlActionIntent.model_validate(frozen_dict),
                    human_approved=True,
                    agent_role_override="HUMAN",
                )
            elif domain == "HTTP":
                result = self.execute_http(
                    HttpActionIntent.model_validate(frozen_dict),
                    human_approved=True,
                    agent_role_override="HUMAN",
                )
            else:
                raise ValueError(f"Unsupported approval domain: {domain!r}")

            return result.model_copy(update={"approval_id": approval_id})
