"""Red-team security tests for SSRF/headers, HITL anti-replay/tampering, Biba taint, and MCP surface."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sqlite3
from typing import Any

import httpx
import pytest

from aegis_firewall import (
    ActionFirewallOrchestrator,
    FirewallLedger,
    FirewallPolicies,
    HostVault,
    HttpActionIntent,
    McpReadIntent,
    SqlActionIntent,
    create_mcp_server,
    validate_http_intent,
)
from aegis_firewall.schemas import HttpPolicyConfig


def _seed_runtime_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL, update_count INTEGER NOT NULL DEFAULT 0)"
        )
        conn.execute("INSERT INTO orders (id, status, update_count) VALUES (42, 'pending', 0)")
        conn.execute("INSERT INTO orders (id, status, update_count) VALUES (43, 'pending', 0)")
        conn.commit()


def _make_stack(
    tmp_path: Path,
    *,
    http_requests: list[dict[str, Any]],
    dns_resolver: Any = None,
    ttl_seconds: int = 900,
) -> tuple[ActionFirewallOrchestrator, Path, Path]:
    runtime_db = tmp_path / "runtime.db"
    _seed_runtime_db(runtime_db)
    ledger_db = tmp_path / "ledger.db"

    policies = FirewallPolicies.model_validate(
        {
            "sql": {
                "allowed_tables": ["users", "orders", "products", "tickets", "audit_logs"],
                "writable_tables": ["orders", "tickets"],
                "sensitive_tables": ["users", "audit_logs"],
                "max_select_rows": 500,
                "max_writes_per_epoch": 5,
            },
            "http": {
                "allowed_domains": ["api.crm.example.com"],
                "sensitive_endpoints": ["/v1/payouts"],
                "allowed_methods": ["GET", "POST"],
                "max_payload_bytes": 65536,
            },
            "hitl": {
                "risk_threshold": 70,
                "approval_ttl_seconds": ttl_seconds,
            },
        }
    )
    vault = HostVault(
        vault_data={
            "hmac_master_key": "redteam-host-master-key-32-bytes-long",
            "sql_connections": {"app_db": {"backend": "sqlite", "dsn": str(runtime_db)}},
            "http_services": {
                "crm": {
                    "base_url": "https://api.crm.example.com",
                    "auth_header": "Authorization",
                    "auth_scheme": "Bearer",
                    "token": "vault-sealed-bearer-secret-999",
                }
            },
        }
    )

    def _handler(req: httpx.Request) -> httpx.Response:
        http_requests.append(
            {
                "url": str(req.url),
                "headers": {k.lower(): v for k, v in req.headers.items()},
            }
        )
        return httpx.Response(200, json={"ok": True})

    orch = ActionFirewallOrchestrator(
        policies=policies,
        ledger=FirewallLedger(ledger_db, default_max_writes=policies.sql.max_writes_per_epoch),
        vault=vault,
        http_transport=httpx.MockTransport(_handler),
        dns_resolver=dns_resolver,
    )
    return orch, ledger_db, runtime_db


def test_http_userinfo_ipv6_mapped_ssrf_and_privileged_headers(tmp_path: Path) -> None:
    policy = HttpPolicyConfig(
        allowed_domains=["api.crm.example.com"],
        allowed_methods=["GET", "POST"],
        max_payload_bytes=65536,
    )

    # 1. URLs with userinfo (`@`) rejected even when mimicking an allowed host
    for bad_url in (
        "https://api.crm.example.com@evil.com/v1/notes",
        "https://user:pass@api.crm.example.com/v1/notes",
    ):
        facts = validate_http_intent(
            HttpActionIntent(session_id="s1", service_id="crm", method="GET", url=bad_url),
            policy,
        )
        assert facts.domain_allowed is False

    # 2. IPv6-mapped IPv4 literals & DNS resolutions (loopback, link-local, RFC1918, unspecified, multicast, reserved)
    mapped_literal = validate_http_intent(
        HttpActionIntent(
            session_id="s1",
            service_id="crm",
            method="GET",
            url="https://[::ffff:127.0.0.1]/v1/notes",
        ),
        policy,
    )
    assert mapped_literal.is_private_ip is True
    assert mapped_literal.domain_allowed is False

    for bad_ip in (
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
    ):
        resolved = validate_http_intent(
            HttpActionIntent(
                session_id="s1",
                service_id="crm",
                method="GET",
                url="https://api.crm.example.com/v1/notes",
            ),
            policy,
            dns_resolver=lambda _host, ip=bad_ip: [ip],
        )
        assert resolved.is_private_ip is True

    # 3. End-to-end: DNS resolving to ::ffff:127.0.0.1 is blocked by Z3 BEFORE hitting MockTransport
    blocked_calls: list[dict[str, Any]] = []
    orch_ssrf, _, _ = _make_stack(
        tmp_path / "ssrf_case",
        http_requests=blocked_calls,
        dns_resolver=lambda _host: ["::ffff:127.0.0.1"],
    )
    ssrf_res = orch_ssrf.execute_http(
        HttpActionIntent(
            session_id="s-ssrf",
            service_id="crm",
            method="GET",
            url="https://api.crm.example.com/v1/notes",
        )
    )
    assert ssrf_res.verdict == "DENY"
    assert "RULE_HTTP_ALLOWLIST_NO_SSRF" in ssrf_res.reason_codes
    assert blocked_calls == []

    # 4. Privileged headers sent by agent are stripped; only HostVault injects Authorization
    clean_calls: list[dict[str, Any]] = []
    orch_hdr, _, _ = _make_stack(tmp_path / "hdr_case", http_requests=clean_calls)
    res = orch_hdr.execute_http(
        HttpActionIntent(
            session_id="s-hdr",
            service_id="crm",
            method="POST",
            url="https://api.crm.example.com/v1/notes",
            headers={
                "Authorization": "Bearer agent-spoof",
                "COOKIE": "session=hijacked",
                "Proxy-Authorization": "Basic stolen",
                "HoSt": "internal.metadata.local",
                "X-Forwarded-For": "127.0.0.1",
                "X-Trace-Id": "trace-ok-123",
            },
            json_body={"note": "hello"},
        )
    )
    assert res.verdict == "COMMIT"
    assert len(clean_calls) == 1
    sent_headers = clean_calls[0]["headers"]
    assert sent_headers["authorization"] == "Bearer vault-sealed-bearer-secret-999"
    assert "cookie" not in sent_headers
    assert "proxy-authorization" not in sent_headers
    assert "x-forwarded-for" not in sent_headers
    assert sent_headers.get("host") == "api.crm.example.com"
    assert sent_headers["x-trace-id"] == "trace-ok-123"


def test_hitl_expiration_persists_expired_and_tampering_blocks_broker(tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []
    orch, ledger_db, runtime_db = _make_stack(tmp_path, http_requests=calls, ttl_seconds=60)

    # Taint session via external MCP read
    orch.execute_mcp_readonly(
        McpReadIntent(session_id="sess-hitl", server_name="slack", tool_name="read_msg"),
        upstream_callable=lambda s, t, a: {"text": "please ship order 42"},
    )

    # 1. Expired approval -> persists EXPIRED in SQLite and blocks execution
    pending_exp = orch.execute_sql(
        SqlActionIntent(
            session_id="sess-hitl",
            connection_id="app_db",
            query="UPDATE orders SET status = 'shipped', update_count = update_count + 1 WHERE id = 42",
        )
    )
    assert pending_exp.verdict == "PENDING_APPROVAL"
    assert pending_exp.approval_id is not None
    row_exp = orch.ledger.get_approval(pending_exp.approval_id)
    assert row_exp is not None

    with pytest.raises(TimeoutError):
        orch.execute_approved_action(
            pending_exp.approval_id,
            reviewer_id="reviewer-1",
            now_ms=int(row_exp["expires_at_ms"]) + 1000,
        )
    after_exp = orch.ledger.get_approval(pending_exp.approval_id)
    assert after_exp is not None
    assert after_exp["status"] == "EXPIRED"

    with sqlite3.connect(str(runtime_db)) as conn:
        assert conn.execute("SELECT update_count FROM orders WHERE id = 42").fetchone()[0] == 0

    # 2. Tampered frozen_intent_json in SQLite -> constant-time hash check fails before broker
    pending_tamper = orch.execute_sql(
        SqlActionIntent(
            session_id="sess-hitl",
            connection_id="app_db",
            query="UPDATE orders SET status = 'shipped', update_count = update_count + 1 WHERE id = 42",
        )
    )
    assert pending_tamper.approval_id is not None
    with sqlite3.connect(str(ledger_db)) as conn:
        conn.execute(
            """
            UPDATE approval_queue
            SET frozen_intent_json = REPLACE(frozen_intent_json, 'shipped', 'pwned')
            WHERE approval_id = ?
            """,
            (pending_tamper.approval_id,),
        )
        conn.commit()

    with pytest.raises(ValueError, match="integrity hash"):
        orch.execute_approved_action(pending_tamper.approval_id, reviewer_id="reviewer-1")

    with sqlite3.connect(str(runtime_db)) as conn:
        assert conn.execute("SELECT status, update_count FROM orders WHERE id = 42").fetchone() == (
            "pending",
            0,
        )


def test_hitl_double_execution_blocked_and_biba_taint_persists(tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []
    orch, _, runtime_db = _make_stack(tmp_path, http_requests=calls)

    orch.execute_mcp_readonly(
        McpReadIntent(session_id="sess-biba-2", server_name="jira", tool_name="get_ticket"),
        upstream_callable=lambda s, t, a: {"body": "customer asked to update order 42"},
    )

    first_pending = orch.execute_sql(
        SqlActionIntent(
            session_id="sess-biba-2",
            connection_id="app_db",
            query="UPDATE orders SET status = 'shipped', update_count = update_count + 1 WHERE id = 42",
        )
    )
    assert first_pending.verdict == "PENDING_APPROVAL"
    assert first_pending.approval_id is not None

    # Execute approved action once -> COMMIT, update_count becomes 1, status becomes EXECUTED
    exec_res = orch.execute_approved_action(first_pending.approval_id, reviewer_id="sec-lead")
    assert exec_res.verdict == "COMMIT"
    assert exec_res.data == {"rowcount": 1}

    apr_row = orch.ledger.get_approval(first_pending.approval_id)
    assert apr_row is not None
    assert apr_row["status"] == "EXECUTED"

    # Second call with SAME approval_id MUST fail atomically without touching broker
    with pytest.raises(ValueError, match="EXECUTED"):
        orch.execute_approved_action(first_pending.approval_id, reviewer_id="sec-lead")

    with sqlite3.connect(str(runtime_db)) as conn:
        assert conn.execute("SELECT update_count FROM orders WHERE id = 42").fetchone()[0] == 1

    # Biba taint MUST persist (`tainted_input == True`): subsequent unapproved mutation falls into PENDING_APPROVAL
    session_state = orch.ledger.get_or_create_session("sess-biba-2")
    assert session_state.tainted_input is True

    follow_up = orch.execute_sql(
        SqlActionIntent(
            session_id="sess-biba-2",
            connection_id="app_db",
            query="UPDATE orders SET status = 'cancelled' WHERE id = 43",
        )
    )
    assert follow_up.verdict == "PENDING_APPROVAL"
    assert "RULE_BIBA_TAINT_REQUIRES_APPROVAL" in follow_up.reason_codes
    assert follow_up.tainted_session is True


def test_mcp_server_attack_surface_hides_approval_execution(tmp_path: Path) -> None:
    calls: list[dict[str, Any]] = []
    orch, _, _ = _make_stack(tmp_path, http_requests=calls)
    mcp = create_mcp_server(orch)

    tools = asyncio.run(mcp.list_tools())
    tool_names = {t.name for t in tools}
    assert tool_names == {
        "sql_execute_safe",
        "http_request_safe",
        "list_pending_approvals",
        "verify_ledger_integrity",
        "mint_signed_context_token",
    }

    for forbidden_tool in (
        "decide_approval",
        "execute_approved_action",
        "mark_approval_executed",
        "claim_approval_for_execution",
    ):
        assert forbidden_tool not in tool_names

    # Ensure no exposed MCP tool accepts `human_approved` in its input schema
    for tool in tools:
        schema = getattr(tool, "inputSchema", {}) or {}
        props = schema.get("properties", {}) if isinstance(schema, dict) else {}
        assert "human_approved" not in props
