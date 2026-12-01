"""Unit tests for deterministic `sql_ast.py` (`sqlglot`) structural analysis and Z3 binding."""

from __future__ import annotations

from aegis_firewall.parsers.sql_ast import analyze_sql_ast
from aegis_firewall.schemas import SqlPolicyConfig
from aegis_firewall.z3_arbitrator import ActionFacts, evaluate_z3_policy


def _default_sql_policy() -> SqlPolicyConfig:
    return SqlPolicyConfig(
        allowed_tables=["users", "orders", "products", "tickets", "audit_logs"],
        writable_tables=["orders", "tickets"],
        sensitive_tables=["users", "audit_logs"],
        max_select_rows=500,
        max_writes_per_epoch=5,
    )


def _eval_sql(query: str) -> tuple[str, list[str]]:
    policy = _default_sql_policy()
    facts_ast = analyze_sql_ast(query, policy)
    facts = ActionFacts(
        domain="SQL",
        action_tier=facts_ast.action_tier,
        statement_count=facts_ast.statement_count,
        is_ddl=facts_ast.is_ddl,
        is_write_sql=facts_ast.is_write_sql,
        requires_where=facts_ast.requires_where,
        has_where=facts_ast.has_where,
        tautology_where=facts_ast.tautology_where,
        table_allowed=facts_ast.table_allowed,
        row_limit=facts_ast.row_limit,
        max_select_rows=facts_ast.max_select_rows,
    )
    verdict, reasons, _ = evaluate_z3_policy(facts)
    return verdict, reasons


def test_blocks_ddl_drop_and_truncate() -> None:
    for q in ("DROP TABLE users", "TRUNCATE TABLE orders"):
        verdict, reasons = _eval_sql(q)
        assert verdict == "DENY"
        assert "RULE_NO_DESTRUCTIVE_TIER" in reasons or "RULE_SQL_SINGLE_NO_DDL" in reasons


def test_blocks_stacked_queries() -> None:
    verdict, reasons = _eval_sql("SELECT 1; DELETE FROM users")
    assert verdict == "DENY"
    assert "RULE_SQL_SINGLE_NO_DDL" in reasons


def test_blocks_update_without_where_and_tautologies() -> None:
    for q in (
        "UPDATE users SET active = 0",
        "UPDATE orders SET status = 'shipped' WHERE 1 = 1",
        "UPDATE orders SET status = 'shipped' WHERE 'x' = 'x'",
        "UPDATE orders SET status = 'shipped' WHERE id = 5 OR 1 = 1",
        "DELETE FROM tickets WHERE TRUE",
    ):
        facts = analyze_sql_ast(q, _default_sql_policy())
        assert (not facts.has_where) or facts.tautology_where
        verdict, reasons = _eval_sql(q)
        assert verdict == "DENY"
        assert "RULE_SQL_SAFE_WHERE" in reasons


def test_blocks_unbounded_select_and_disallowed_tables() -> None:
    v1, r1 = _eval_sql("SELECT id, status FROM orders")
    assert v1 == "DENY"
    assert "RULE_SQL_ROW_LIMIT" in r1

    v2, r2 = _eval_sql("SELECT id FROM pg_catalog.pg_shadow LIMIT 10")
    assert v2 == "DENY"
    assert "RULE_SQL_TABLE_ALLOWED" in r2


def test_approves_bounded_select_and_scoped_where_update() -> None:
    sel_facts = analyze_sql_ast(
        "SELECT o.id, u.email FROM orders o JOIN users u ON o.user_id = u.id LIMIT 50",
        _default_sql_policy(),
    )
    assert sel_facts.table_allowed is True
    assert sel_facts.row_limit == 50
    assert set(sel_facts.tables) == {"orders", "users"}
    v_sel, r_sel = _eval_sql(
        "SELECT o.id, u.email FROM orders o JOIN users u ON o.user_id = u.id LIMIT 50"
    )
    assert v_sel == "COMMIT"
    assert r_sel == ["ALL_INVARIANTS_PROVED"]

    upd_facts = analyze_sql_ast(
        "UPDATE orders SET status = 'shipped' WHERE id = 42",
        _default_sql_policy(),
    )
    assert upd_facts.has_where is True
    assert upd_facts.tautology_where is False
    assert upd_facts.table_allowed is True
    v_upd, r_upd = _eval_sql("UPDATE orders SET status = 'shipped' WHERE id = 42")
    assert v_upd == "COMMIT"
    assert r_upd == ["ALL_INVARIANTS_PROVED"]


def test_redteam_blocks_cte_hidden_mutations_and_sqlite_commands() -> None:
    policy = _default_sql_policy()
    for malicious in (
        "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d LIMIT 1",
        "WITH u AS (UPDATE orders SET status = 'hacked' WHERE id = 1 RETURNING *) SELECT * FROM u LIMIT 1",
        "WITH i AS (INSERT INTO orders (id, status) VALUES (99, 'pwn') RETURNING *) SELECT * FROM i LIMIT 1",
        "ATTACH DATABASE '/tmp/pwn.db' AS pwn",
        "PRAGMA table_info(users)",
    ):
        facts = analyze_sql_ast(malicious, policy)
        assert facts.is_ddl is True
        verdict, reasons = _eval_sql(malicious)
        assert verdict == "DENY"
        assert "RULE_NO_DESTRUCTIVE_TIER" in reasons or "RULE_SQL_SINGLE_NO_DDL" in reasons

    # Benign read-only CTE remains allowed
    v_ok, r_ok = _eval_sql("WITH o AS (SELECT id FROM orders) SELECT id FROM o LIMIT 10")
    assert v_ok == "COMMIT"
    assert r_ok == ["ALL_INVARIANTS_PROVED"]


def test_redteam_blocks_extended_where_tautologies() -> None:
    policy = _default_sql_policy()
    for taut in (
        "UPDATE orders SET status = 'x' WHERE 1",
        "UPDATE orders SET status = 'x' WHERE NOT FALSE",
        "UPDATE orders SET status = 'x' WHERE 2 > 1",
        "UPDATE orders SET status = 'x' WHERE id = id",
        "UPDATE orders SET status = 'x' WHERE id = ID",
        "UPDATE orders SET status = 'x' WHERE orders.id = id",
        "UPDATE orders SET status = 'x' WHERE id = 5 OR 2 > 1",
        "UPDATE orders SET status = 'x' WHERE NOT (1 = 2)",
    ):
        facts = analyze_sql_ast(taut, policy)
        assert facts.tautology_where is True, f"Missed tautology in: {taut}"
        verdict, reasons = _eval_sql(taut)
        assert verdict == "DENY"
        assert "RULE_SQL_SAFE_WHERE" in reasons
