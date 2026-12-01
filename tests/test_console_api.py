"""Automated integration tests for the FastAPI Audit & HITL Web Console."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any

from fastapi.testclient import TestClient
import httpx

from aegis_firewall import (
    ActionFirewallOrchestrator,
    FirewallLedger,
    FirewallPolicies,
    HostVault,
    HttpActionIntent,
    McpReadIntent,
    SqlActionIntent,
    create_console_app,
)


def _seed_runtime_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT NOT NULL, update_count INTEGER NOT NULL DEFAULT 0)"
        )
        conn.execute("INSERT INTO orders (id, status, update_count) VALUES (42, 'pending', 0)")
        conn.execute("INSERT INTO orders (id, status, update_count) VALUES (43, 'pending', 0)")
        conn.commit()


def _seed_mail_triage_db(db_path: Path) -> None:
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            CREATE TABLE audit_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                verdicts_json TEXT NOT NULL,
                chain_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        verdicts = [
            {
                "proposal_id": "draft-mail-001",
                "agent_id": "mail-auditor",
                "role": 30,
                "decision": "COMMIT",
                "reason": "Z3_SMT_OPTIMAL_COMMIT",
                "write_set": ["mail/draft_compose/e70bc8496a"],
                "risk_score": 15,
                "solver_latency_ms": 4.2,
            }
        ]
        conn.execute(
            """
            INSERT INTO audit_ledger (session_id, version, prev_hash, verdicts_json, chain_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "mail-triage-session",
                1,
                "GENESIS_MAIL",
                json.dumps(verdicts),
                "a" * 64,
                "2099-01-01T00:00:00+00:00",
            ),
        )
        conn.commit()


def _build_console_client(
    tmp_path: Path,
    *,
    with_mail_triage: bool = False,
) -> tuple[TestClient, ActionFirewallOrchestrator, Path, str]:
    runtime_db = tmp_path / "runtime.db"
    _seed_runtime_db(runtime_db)
    ledger_db = tmp_path / "aegis_firewall.db"
    admin_token = "console-admin-secret-token-xyz"
    vault_token = "vault-only-secret-crm-bearer-999"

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
            "hitl": {"risk_threshold": 70, "approval_ttl_seconds": 900},
        }
    )
    vault = HostVault(
        vault_data={
            "hmac_master_key": "console-host-hmac-secret-32-bytes",
            "sql_connections": {"app_db": {"backend": "sqlite", "dsn": str(runtime_db)}},
            "http_services": {
                "crm": {
                    "base_url": "https://api.crm.example.com",
                    "auth_header": "Authorization",
                    "auth_scheme": "Bearer",
                    "token": vault_token,
                }
            },
        }
    )
    orch = ActionFirewallOrchestrator(
        policies=policies,
        ledger=FirewallLedger(ledger_db, default_max_writes=policies.sql.max_writes_per_epoch),
        vault=vault,
        http_transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True})),
    )

    mail_db: Path | None = None
    if with_mail_triage:
        mail_db = tmp_path / "mail_triage.db"
        _seed_mail_triage_db(mail_db)

    app = create_console_app(orch, admin_token=admin_token, mail_triage_db_path=mail_db)
    return TestClient(app), orch, runtime_db, admin_token


def test_console_api_rejects_missing_or_invalid_admin_token(tmp_path: Path) -> None:
    client, _, _, admin_token = _build_console_client(tmp_path)

    # Index HTML serves without token so operator UI can prompt
    idx = client.get("/")
    assert idx.status_code == 200
    assert "AEGIS ACTION FIREWALL — Zero-Trust Control Plane" in idx.text
    assert "innerHTML" not in idx.text
    assert ".rule-pills" in idx.text
    assert 'tdRules.style.display = "flex"' not in idx.text
    for spanish_text in (
        "Consola Zero-Trust",
        "Aprobaciones Pendientes",
        "Ledger de Auditoría",
        "Verificar Cadena Ahora",
        "Aprobar y Ejecutar",
    ):
        assert spanish_text not in idx.text

    protected: list[tuple[str, str, dict[str, Any] | None]] = [
        ("GET", "/api/overview", None),
        ("GET", "/api/events", None),
        ("GET", "/api/sessions", None),
        ("GET", "/api/approvals", None),
        ("POST", "/api/approvals/apr-missing/approve", {"reviewer_id": "op1", "note": ""}),
        ("POST", "/api/approvals/apr-missing/reject", {"reviewer_id": "op1", "note": ""}),
    ]
    for method, url, body in protected:
        resp_missing = client.request(method, url, json=body)
        assert resp_missing.status_code == 401

        resp_wrong = client.request(
            method,
            url,
            headers={"X-Aegis-Admin-Token": "wrong-token"},
            json=body,
        )
        assert resp_wrong.status_code == 401

    # CORS allows localhost:8000 and rejects arbitrary origins
    ok_cors = client.get(
        "/api/overview",
        headers={
            "X-Aegis-Admin-Token": admin_token,
            "Origin": "http://localhost:8000",
        },
    )
    assert ok_cors.status_code == 200
    assert ok_cors.headers.get("access-control-allow-origin") == "http://localhost:8000"

    bad_cors = client.get(
        "/api/overview",
        headers={
            "X-Aegis-Admin-Token": admin_token,
            "Origin": "https://attacker.evil.example",
        },
    )
    assert bad_cors.headers.get("access-control-allow-origin") is None


def test_console_api_overview_events_sessions_and_mail_triage_merge(tmp_path: Path) -> None:
    client, orch, runtime_db, admin_token = _build_console_client(tmp_path, with_mail_triage=True)
    auth = {"X-Aegis-Admin-Token": admin_token}

    orch.execute_sql(
        SqlActionIntent(
            session_id="sess-console-1",
            connection_id="app_db",
            query="SELECT id, status FROM orders WHERE id = ? LIMIT 10",
            params=[42],
        )
    )
    orch.execute_http(
        HttpActionIntent(
            session_id="sess-console-1",
            service_id="crm",
            method="GET",
            url="https://169.254.169.254/latest/meta-data",
        )
    )

    ov = client.get("/api/overview", headers=auth)
    assert ov.status_code == 200
    ov_data = ov.json()
    assert ov_data["ok"] is True
    assert ov_data["chain_verified"] is True
    assert ov_data["total_events"] == 2
    assert ov_data["verdict_counts"]["COMMIT"] == 1
    assert ov_data["verdict_counts"]["DENY"] == 1
    assert ov_data["avg_solver_latency_ms"] >= 0.0

    # Events merge action-firewall + read-only mail_triage.db without leaking secrets or DSNs
    evs = client.get("/api/events?limit=20", headers=auth)
    assert evs.status_code == 200
    ev_data = evs.json()
    products = {e["source_product"] for e in ev_data["events"]}
    assert products == {"action-firewall", "mail-triage"}
    assert ev_data["events"][0]["source_product"] == "mail-triage"

    filtered_deny = client.get("/api/events?verdict=DENY&domain=HTTP", headers=auth)
    assert filtered_deny.status_code == 200
    assert filtered_deny.json()["count"] == 1
    assert filtered_deny.json()["events"][0]["z3_verdict"] == "DENY"

    sess = client.get("/api/sessions", headers=auth)
    assert sess.status_code == 200
    assert sess.json()["sessions"][0]["session_id"] == "sess-console-1"

    blob = json.dumps([ov_data, ev_data, sess.json()])
    for secret in (
        admin_token,
        "vault-only-secret-crm-bearer-999",
        "console-host-hmac-secret-32-bytes",
        str(runtime_db),
    ):
        assert secret not in blob


def test_console_api_hitl_approve_conflict_on_replay_and_reject(tmp_path: Path) -> None:
    client, orch, runtime_db, admin_token = _build_console_client(tmp_path)
    auth = {"X-Aegis-Admin-Token": admin_token}

    # 1. Taint session via external MCP read
    orch.execute_mcp_readonly(
        McpReadIntent(session_id="sess-hitl-api", server_name="jira", tool_name="get_ticket"),
        upstream_callable=lambda s, t, a: {"note": "Ship order 42 please"},
    )

    # 2. Tainted SQL UPDATE enters PENDING_APPROVAL
    pending = orch.execute_sql(
        SqlActionIntent(
            session_id="sess-hitl-api",
            connection_id="app_db",
            query="UPDATE orders SET status = 'shipped', update_count = update_count + 1 WHERE id = 42",
        )
    )
    assert pending.verdict == "PENDING_APPROVAL"
    approval_id = pending.approval_id
    assert approval_id is not None

    apr_list = client.get("/api/approvals?status=PENDING", headers=auth)
    assert apr_list.status_code == 200
    approvals = apr_list.json()["approvals"]
    assert len(approvals) == 1
    assert approvals[0]["approval_id"] == approval_id
    assert approvals[0]["expires_in_seconds"] > 0
    assert "RULE_BIBA_TAINT_REQUIRES_APPROVAL" in approvals[0]["z3_reason_codes"]

    # 3. Approve via REST API -> executes SQL, updates DB, verifies chain
    apr_resp = client.post(
        f"/api/approvals/{approval_id}/approve",
        headers=auth,
        json={"reviewer_id": "human-sec-lead", "note": "Verified ticket #42"},
    )
    assert apr_resp.status_code == 200
    apr_body = apr_resp.json()
    assert apr_body["ok"] is True
    assert apr_body["result"]["verdict"] == "COMMIT"
    assert apr_body["chain_verified"] is True

    with sqlite3.connect(str(runtime_db)) as conn:
        assert conn.execute("SELECT status, update_count FROM orders WHERE id = 42").fetchone() == (
            "shipped",
            1,
        )

    # 4. Second POST to SAME approval_id returns 409 Conflict without re-executing
    replay_resp = client.post(
        f"/api/approvals/{approval_id}/approve",
        headers=auth,
        json={"reviewer_id": "human-sec-lead", "note": "Replay attempt"},
    )
    assert replay_resp.status_code == 409

    with sqlite3.connect(str(runtime_db)) as conn:
        assert conn.execute("SELECT update_count FROM orders WHERE id = 42").fetchone()[0] == 1

    # 5. Reject workflow logs HUMAN_APPROVAL_REJECTED and leaves DB row untouched
    pending2 = orch.execute_sql(
        SqlActionIntent(
            session_id="sess-hitl-api",
            connection_id="app_db",
            query="UPDATE orders SET status = 'cancelled' WHERE id = 43",
        )
    )
    assert pending2.approval_id is not None
    rej_resp = client.post(
        f"/api/approvals/{pending2.approval_id}/reject",
        headers=auth,
        json={"reviewer_id": "human-sec-lead", "note": "Unexpected cancellation"},
    )
    assert rej_resp.status_code == 200
    assert rej_resp.json()["status"] == "REJECTED"
    assert rej_resp.json()["chain_verified"] is True

    with sqlite3.connect(str(runtime_db)) as conn:
        assert conn.execute("SELECT status FROM orders WHERE id = 43").fetchone()[0] == "pending"

    evs_after = client.get("/api/events?verdict=DENY&session_id=sess-hitl-api", headers=auth).json()
    assert any(
        "HUMAN_APPROVAL_REJECTED" in e["z3_reason_codes"] for e in evs_after["events"]
    )
