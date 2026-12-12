"""Stdio MCP server exposing Zero-Trust SQL, HTTP, HITL approval, ledger audit, and Ed25519 context signing tools."""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
from pathlib import Path
import re
import sys
import time
from typing import Any
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from aegis_firewall.brokers.base import HostBrokerError, HostVault
from aegis_firewall.ledger import FirewallLedger
from aegis_firewall.orchestrator import ActionFirewallOrchestrator
from aegis_firewall.schemas import HttpActionIntent, SqlActionIntent, load_policies

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONTEXT_KEY_PATH = PACKAGE_ROOT.parent / ".aegis-keys" / "firewall_context_private.pem"
logger = logging.getLogger(__name__)

_ALLOWED_TRUST_LEVELS = frozenset({"TRUSTED_INTERNAL", "UNTRUSTED_WEB", "UNTRUSTED_EMAIL"})
_ALLOWED_BIBA_LEVELS = frozenset({"HIGH", "LOW"})

_BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*|bearer\s+)\S+")
_DSN_RE = re.compile(r"(?i)(?:postgres(?:ql)?|mysql|sqlite)://[^\s\"']+")
_HOST_PATH_RE = re.compile(r"(?:[A-Za-z]:[\\/]|/(?:Users|home|tmp|var|etc|opt|root)/)[^\s\"'<>]+")


def _scrub_message(raw: str, vault: HostVault | None = None) -> str:
    first_line = ""
    for line in str(raw).splitlines():
        stripped = line.strip()
        if stripped:
            first_line = stripped
            break
    cleaned = first_line[:240]
    if vault is not None:
        cleaned = vault.redact_text(cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _DSN_RE.sub("[REDACTED_DSN]", cleaned)
    cleaned = _HOST_PATH_RE.sub("[REDACTED_PATH]", cleaned)
    return cleaned or "Action rejected fail-closed."


def _sanitize_error(exc: Exception, vault: HostVault | None = None) -> dict[str, Any]:
    if isinstance(exc, (ValidationError, ValueError, KeyError, PermissionError, HostBrokerError, TimeoutError, FileNotFoundError)):
        return {
            "ok": False,
            "error_type": type(exc).__name__,
            "message": _scrub_message(str(exc), vault),
        }
    return {
        "ok": False,
        "error_type": type(exc).__name__,
        "message": "Internal firewall error; request denied fail-closed.",
    }


def _build_default_orchestrator() -> ActionFirewallOrchestrator:
    policies_path = Path(
        (os.getenv("AEGIS_POLICIES_PATH") or "").strip()
        or (os.getenv("AEGIS_FIREWALL_POLICIES_PATH") or "").strip()
        or str(PACKAGE_ROOT / "config" / "policies.yaml")
    )
    db_path = Path(
        (os.getenv("AEGIS_LEDGER_PATH") or "").strip()
        or (os.getenv("AEGIS_FIREWALL_DB_PATH") or "").strip()
        or str(PACKAGE_ROOT / "data" / "aegis_firewall.db")
    )
    vault_path = Path(
        (os.getenv("AEGIS_VAULT_PATH") or "").strip()
        or (os.getenv("AEGIS_FIREWALL_VAULT_PATH") or "").strip()
        or str(PACKAGE_ROOT / ".secrets" / "vault.json")
    )
    policies = load_policies(policies_path)
    ledger = FirewallLedger(db_path, default_max_writes=policies.sql.max_writes_per_epoch)
    vault = HostVault(vault_path=vault_path)
    return ActionFirewallOrchestrator(policies=policies, ledger=ledger, vault=vault)


def _sign_context_token(
    *,
    tenant_id: str,
    actor_id: str,
    trace_id: str,
    trust_level: str = "TRUSTED_INTERNAL",
    biba_integrity: str = "HIGH",
    ttl_sec: int = 60,
    scopes: list[str] | None = None,
) -> dict[str, Any]:
    norm_trust = trust_level.strip().upper()
    norm_biba = biba_integrity.strip().upper()
    if norm_trust not in _ALLOWED_TRUST_LEVELS:
        raise ValueError(f"Unsupported trust_level: {trust_level!r}")
    if norm_biba not in _ALLOWED_BIBA_LEVELS:
        raise ValueError(f"Unsupported biba_integrity: {biba_integrity!r}")
    if ttl_sec <= 0 or ttl_sec > 60:
        raise ValueError("ttl_sec must be within 1..60 seconds")
    if not tenant_id.strip() or not actor_id.strip() or not trace_id.strip():
        raise ValueError("tenant_id, actor_id, and trace_id must be non-empty")

    key_path = Path(
        (os.getenv("AEGIS_FIREWALL_CONTEXT_KEY_PATH") or "").strip()
        or str(DEFAULT_CONTEXT_KEY_PATH)
    )
    if not key_path.is_file():
        raise FileNotFoundError("Firewall Ed25519 context signing key not found")

    loaded = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 private key PEM for context signing")

    iat = int(time.time())
    exp = iat + int(ttl_sec)
    jti = f"ctx-{uuid.uuid4().hex}"
    claims: dict[str, Any] = {
        "tenant_id": tenant_id.strip(),
        "actor_id": actor_id.strip(),
        "trace_id": trace_id.strip(),
        "jti": jti,
        "iat": iat,
        "exp": exp,
        "trust_level": norm_trust,
        "biba_integrity": norm_biba,
        "scopes": list(scopes or ["checkout"]),
    }
    raw = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    sig = loaded.sign(payload_b64.encode("ascii"))
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")

    return {
        "ok": True,
        "context_token": f"{payload_b64}.{sig_b64}",
        "jti": jti,
        "iat": iat,
        "exp": exp,
        "tenant_id": claims["tenant_id"],
        "actor_id": claims["actor_id"],
        "trace_id": claims["trace_id"],
        "trust_level": norm_trust,
        "biba_integrity": norm_biba,
    }


def create_mcp_server(orchestrator: ActionFirewallOrchestrator | None = None) -> MCPServer:
    """Create the `aegis-action-firewall` MCPServer registering the 5 Zero-Trust tools."""
    mcp = MCPServer("aegis-action-firewall")
    holder: list[ActionFirewallOrchestrator | None] = [orchestrator]

    def _get_orch() -> ActionFirewallOrchestrator:
        if holder[0] is None:
            holder[0] = _build_default_orchestrator()
        return holder[0]

    def _vault_or_none() -> HostVault | None:
        return holder[0]._vault if holder[0] is not None else None

    @mcp.tool()
    def sql_execute_safe(
        session_id: str,
        connection_id: str,
        query: str,
        params: list[Any] | dict[str, Any] | None = None,
        risk_score: int = 0,
        agent_role: str = "WORKER",
    ) -> dict[str, Any]:
        """Parse SQL AST, scan outbound DLP, evaluate Z3 policy invariants, and execute safely."""
        try:
            intent = SqlActionIntent(
                session_id=session_id,
                agent_role=agent_role,  # type: ignore[arg-type]
                connection_id=connection_id,
                query=query,
                params=[] if params is None else params,
                risk_score=risk_score,
            )
            res = _get_orch().execute_sql(intent)
            return {"ok": res.verdict == "COMMIT", **res.model_dump(mode="json")}
        except Exception as exc:
            logger.warning(
                "MCP tool rejected fail-closed (%s): %s",
                type(exc).__name__,
                _scrub_message(str(exc), _vault_or_none()),
            )
            return {
                "ok": False,
                "error_type": "FirewallError",
                "message": "Action rejected fail-closed.",
            }

    @mcp.tool()
    def http_request_safe(
        session_id: str,
        service_id: str,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        risk_score: int = 0,
        agent_role: str = "WORKER",
    ) -> dict[str, Any]:
        """Validate HTTPS allowlist/anti-SSRF, scan outbound DLP, evaluate Z3, and execute HTTP."""
        try:
            intent = HttpActionIntent(
                session_id=session_id,
                agent_role=agent_role,  # type: ignore[arg-type]
                service_id=service_id,
                method=method,
                url=url,
                headers={} if headers is None else headers,
                json_body=json_body,
                risk_score=risk_score,
            )
            res = _get_orch().execute_http(intent)
            return {"ok": res.verdict == "COMMIT", **res.model_dump(mode="json")}
        except Exception as exc:
            logger.warning(
                "MCP tool rejected fail-closed (%s): %s",
                type(exc).__name__,
                _scrub_message(str(exc), _vault_or_none()),
            )
            return {
                "ok": False,
                "error_type": "FirewallError",
                "message": "Action rejected fail-closed.",
            }

    @mcp.tool()
    def list_pending_approvals(session_id: str | None = None) -> dict[str, Any]:
        """Return queued HITL PENDING_APPROVAL entries cleanly without secrets or DSNs."""
        try:
            items = _get_orch().ledger.list_pending_approvals(session_id=session_id)
            return {"ok": True, "approvals": items}
        except Exception as exc:
            logger.warning(
                "MCP tool rejected fail-closed (%s): %s",
                type(exc).__name__,
                _scrub_message(str(exc), _vault_or_none()),
            )
            return {
                "ok": False,
                "error_type": "FirewallError",
                "message": "Action rejected fail-closed.",
            }

    @mcp.tool()
    def verify_ledger_integrity() -> dict[str, Any]:
        """Audit full SHA-256 chain continuity across `aegis_audit_events`."""
        try:
            verified, detail = _get_orch().ledger.verify_audit_chain()
            return {"ok": True, "verified": verified, "detail": detail}
        except Exception as exc:
            logger.warning(
                "MCP tool rejected fail-closed (%s): %s",
                type(exc).__name__,
                _scrub_message(str(exc), _vault_or_none()),
            )
            return {
                "ok": False,
                "error_type": "FirewallError",
                "message": "Action rejected fail-closed.",
            }

    @mcp.tool()
    def mint_signed_context_token(
        tenant_id: str,
        actor_id: str,
        trace_id: str,
        trust_level: str = "TRUSTED_INTERNAL",
        biba_integrity: str = "HIGH",
        ttl_sec: int = 60,
        scopes: list[str] | None = None,
    ) -> dict[str, Any]:
        """Sign a short-lived Ed25519 X-Aegis-Context-Token (`ttl_sec <= 60`) for Vault lease checkout."""
        try:
            return _sign_context_token(
                tenant_id=tenant_id,
                actor_id=actor_id,
                trace_id=trace_id,
                trust_level=trust_level,
                biba_integrity=biba_integrity,
                ttl_sec=ttl_sec,
                scopes=scopes,
            )
        except Exception as exc:
            logger.warning(
                "MCP tool rejected fail-closed (%s): %s",
                type(exc).__name__,
                _scrub_message(str(exc), _vault_or_none()),
            )
            return {
                "ok": False,
                "error_type": "FirewallError",
                "message": "Action rejected fail-closed.",
            }

    return mcp


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI parser defaulting to stdio MCP transport."""
    parser = argparse.ArgumentParser(
        prog="aegis-action-firewall",
        description="Zero-Trust SQL/HTTP Action Firewall with Z3 SMT Formal Policy Arbitration",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="MCP transport mode (default: stdio)",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    """CLI entrypoint launching the `aegis-action-firewall` MCPServer."""
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, force=True)
    args = build_arg_parser().parse_args(argv)
    mcp = create_mcp_server()
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
