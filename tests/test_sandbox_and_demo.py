"""Automated tests for reproducible demo seeder and fail-closed Red-Team Sandbox API."""

from __future__ import annotations

import contextlib
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient

from aegis_firewall import create_console_app
from aegis_firewall.console_api import ensure_demo_environment_ready
from aegis_firewall.demo_seed import build_demo_orchestrator, seed_demo_environment


def test_seed_demo_environment_generates_six_scenarios_and_valid_chain(tmp_path: Path) -> None:
    ledger_db = tmp_path / "demo_firewall.db"
    target_db = tmp_path / "demo_target.db"

    summary = seed_demo_environment(ledger_db, target_db, reset=True)
    assert summary["chain_verified"] is True
    assert summary["pending_approval_id"] is not None

    verdicts = summary["verdicts"]
    assert "COMMIT" in verdicts
    assert "DENY" in verdicts
    assert "QUARANTINE" in verdicts
    assert "PENDING_APPROVAL" in verdicts

    orch = build_demo_orchestrator(ledger_db, target_db)
    tainted_session = orch.ledger.get_or_create_session("demo-biba-hitl-session")
    assert tainted_session.tainted_input is True

    # Verify reset=True idempotently rebuilds cleanly
    summary_reset = seed_demo_environment(ledger_db, target_db, reset=True)
    assert summary_reset["chain_verified"] is True
    assert len(orch.ledger.list_audit_events(limit=50)) == len(summary_reset["scenarios"])


def test_sandbox_endpoints_return_403_when_disabled_in_production(tmp_path: Path) -> None:
    ledger_db = tmp_path / "prod_firewall.db"
    target_db = tmp_path / "prod_target.db"
    seed_demo_environment(ledger_db, target_db, reset=True)
    orch = build_demo_orchestrator(ledger_db, target_db)
    admin_token = "prod-admin-secret-token"

    app = create_console_app(orch, admin_token=admin_token, enable_sandbox=False)
    client = TestClient(app)
    auth = {"X-Aegis-Admin-Token": admin_token}

    ov = client.get("/api/overview", headers=auth)
    assert ov.status_code == 200
    assert ov.json()["sandbox_enabled"] is False

    presets_resp = client.get("/api/sandbox/presets", headers=auth)
    assert presets_resp.status_code == 403

    sim_resp = client.post(
        "/api/sandbox/simulate",
        headers=auth,
        json={"preset": "safe_sql_select"},
    )
    assert sim_resp.status_code == 403


def test_sandbox_simulate_requires_token_and_executes_all_five_presets(tmp_path: Path) -> None:
    ledger_db = tmp_path / "sb_firewall.db"
    target_db = tmp_path / "sb_target.db"
    seed_demo_environment(ledger_db, target_db, reset=True)
    orch = build_demo_orchestrator(ledger_db, target_db)
    admin_token = "demo-sandbox-admin-token"

    app = create_console_app(orch, admin_token=admin_token, enable_sandbox=True)
    client = TestClient(app)
    auth = {"X-Aegis-Admin-Token": admin_token}

    ov = client.get("/api/overview", headers=auth)
    assert ov.status_code == 200
    assert ov.json()["sandbox_enabled"] is True

    # Missing/wrong token fails with 401
    assert client.get("/api/sandbox/presets").status_code == 401
    assert client.post("/api/sandbox/simulate", json={"preset": "safe_sql_select"}).status_code == 401

    presets_resp = client.get("/api/sandbox/presets", headers=auth)
    assert presets_resp.status_code == 200
    presets = presets_resp.json()["presets"]
    preset_ids = [p["id"] for p in presets]
    assert preset_ids == [
        "safe_sql_select",
        "cte_destructive_sql",
        "ssrf_aws_metadata",
        "dlp_secret_leak",
        "biba_taint_hitl_flow",
    ]
    assert [p["title"] for p in presets] == [
        "Safe SQL Read",
        "Destructive SQL CTE",
        "Cloud Metadata SSRF",
        "Outbound DLP Secret Leak",
        "Biba Taint -> HITL",
    ]

    expected = {
        "safe_sql_select": ("COMMIT", "ALL_INVARIANTS_PROVED"),
        "cte_destructive_sql": ("DENY", "RULE_NO_DESTRUCTIVE_TIER"),
        "ssrf_aws_metadata": ("DENY", "RULE_HTTP_ALLOWLIST_NO_SSRF"),
        "dlp_secret_leak": ("QUARANTINE", "RULE_DLP_NO_SECRETS"),
        "biba_taint_hitl_flow": ("PENDING_APPROVAL", "RULE_BIBA_TAINT_REQUIRES_APPROVAL"),
    }

    for pid, (exp_verdict, exp_reason) in expected.items():
        sim = client.post(
            "/api/sandbox/simulate",
            headers=auth,
            json={"preset": pid},
        )
        assert sim.status_code == 200
        body = sim.json()
        assert body["ok"] is True
        assert body["chain_verified"] is True
        assert body["result"]["verdict"] == exp_verdict
        assert exp_reason in body["result"]["reason_codes"]
        if pid == "dlp_secret_leak":
            assert any(f["category"] == "SECRET" for f in body["dlp_findings"])
        if pid == "biba_taint_hitl_flow":
            assert body["result"]["approval_id"] is not None
            assert body["result"]["tainted_session"] is True


def test_demo_auto_reseeds_when_zero_active_pending_approvals(tmp_path: Path) -> None:
    ledger_db = tmp_path / "auto_reseed_firewall.db"
    target_db = tmp_path / "auto_reseed_target.db"

    seed_demo_environment(ledger_db, target_db, reset=True)

    # Simulate TTL expiration leaving 0 active PENDING approvals
    with contextlib.closing(sqlite3.connect(str(ledger_db))) as conn:
        conn.execute("UPDATE approval_queue SET expires_at_ms = 1 WHERE status = 'PENDING'")
        conn.commit()

    pre_orch = build_demo_orchestrator(ledger_db, target_db)
    assert pre_orch.ledger.get_overview_stats()["pending_approvals"] == 0

    # Auto-reseed restores an active PENDING approval and verified SHA-256 chain
    orch = ensure_demo_environment_ready(ledger_db, target_db)
    stats = orch.ledger.get_overview_stats()
    assert stats["pending_approvals"] >= 1
    assert stats["chain_verified"] is True
