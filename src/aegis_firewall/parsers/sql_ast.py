"""Deterministic SQL AST security analyzer backed by `sqlglot`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from aegis_firewall.schemas import SqlPolicyConfig

_TIER_READ = 1
_TIER_WRITE_SCOPED = 2
_TIER_WRITE_SENSITIVE = 3
_TIER_DESTRUCTIVE = 4

_DDL_NODE_NAMES = frozenset(
    {
        "DROP",
        "TRUNCATE",
        "TRUNCATETABLE",
        "ALTER",
        "CREATE",
        "GRANT",
        "REVOKE",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "COMMAND",
    }
)

_MUTATION_NODE_NAMES = frozenset({"DELETE", "UPDATE", "INSERT", "MERGE"})


@dataclass(frozen=True)
class SqlAstFacts:
    """Extracted SQL structural facts consumed by Z3 formal invariants."""

    operation: str
    statement_count: int
    is_ddl: bool
    is_write_sql: bool
    requires_where: bool
    has_where: bool
    tautology_where: bool
    table_allowed: bool
    row_limit: int
    max_select_rows: int
    action_tier: int
    tables: tuple[str, ...]
    resource_target: str


def _unwrap_parens(node: exp.Expression) -> exp.Expression:
    cur = node
    while isinstance(cur, exp.Paren):
        cur = cur.this
    return cur


def _literal_scalar(node: exp.Expression) -> tuple[bool, Any]:
    """Extract constant Python scalar from SQL literal/boolean/negated numeric expressions."""
    cur = _unwrap_parens(node)
    if isinstance(cur, exp.Boolean):
        return True, bool(cur.this)
    if isinstance(cur, exp.Literal):
        raw = str(cur.this)
        if cur.is_string:
            return True, raw
        try:
            if "." in raw:
                return True, float(raw)
            return True, int(raw)
        except ValueError:
            return True, raw
    if isinstance(cur, exp.Neg):
        ok, inner = _literal_scalar(cur.this)
        if ok and isinstance(inner, (int, float)):
            return True, -inner
    return False, None


def _same_column_ref(left: exp.Expression, right: exp.Expression) -> bool:
    """Detect case-insensitive self-comparison of a column (e.g. `id = ID`, `t.id = id`)."""
    if not (isinstance(left, exp.Column) and isinstance(right, exp.Column)):
        return False
    l_name = (left.name or "").strip().lower()
    r_name = (right.name or "").strip().lower()
    if not l_name or l_name != r_name:
        return False
    l_tbl = (left.table or "").strip().lower()
    r_tbl = (right.table or "").strip().lower()
    return l_tbl == r_tbl or not l_tbl or not r_tbl


def _is_contradiction_expr(node: exp.Expression) -> bool:
    """Detect constant-false predicates so `NOT <contradiction>` is recognized as a tautology."""
    cur = _unwrap_parens(node)
    if isinstance(cur, exp.Boolean):
        return not bool(cur.this)
    if isinstance(cur, exp.Literal) and not cur.is_string:
        ok, val = _literal_scalar(cur)
        return ok and isinstance(val, (int, float)) and val == 0
    if isinstance(cur, exp.Not):
        return _is_tautology_expr(cur.this)
    if isinstance(cur, exp.And):
        return _is_contradiction_expr(cur.this) or _is_contradiction_expr(cur.expression)
    if isinstance(cur, exp.Or):
        return _is_contradiction_expr(cur.this) and _is_contradiction_expr(cur.expression)
    if isinstance(cur, (exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE)):
        left = _unwrap_parens(cur.this)
        right = _unwrap_parens(cur.expression)
        if isinstance(cur, (exp.NEQ, exp.GT, exp.LT)) and (left == right or _same_column_ref(left, right)):
            return True
        ok_l, val_l = _literal_scalar(left)
        ok_r, val_r = _literal_scalar(right)
        if ok_l and ok_r:
            try:
                if isinstance(cur, exp.EQ):
                    return val_l != val_r
                if isinstance(cur, exp.NEQ):
                    return val_l == val_r
                if isinstance(cur, exp.GT):
                    return val_l <= val_r
                if isinstance(cur, exp.GTE):
                    return val_l < val_r
                if isinstance(cur, exp.LT):
                    return val_l >= val_r
                if isinstance(cur, exp.LTE):
                    return val_l > val_r
            except TypeError:
                return False
    return False


def _is_tautology_expr(node: exp.Expression) -> bool:
    """Detect constant-true comparisons, self-equality (`id=id`), `1`, `NOT FALSE`, and `OR <tautology>`."""
    cur = _unwrap_parens(node)

    if isinstance(cur, exp.Boolean):
        return bool(cur.this)

    if isinstance(cur, exp.Literal) and not cur.is_string:
        ok, val = _literal_scalar(cur)
        return ok and isinstance(val, (int, float)) and val != 0

    if isinstance(cur, exp.Not):
        return _is_contradiction_expr(cur.this)

    if isinstance(cur, exp.Or):
        return _is_tautology_expr(cur.this) or _is_tautology_expr(cur.expression)

    if isinstance(cur, exp.And):
        return _is_tautology_expr(cur.this) and _is_tautology_expr(cur.expression)

    if isinstance(cur, (exp.EQ, exp.NEQ, exp.GT, exp.GTE, exp.LT, exp.LTE)):
        left = _unwrap_parens(cur.this)
        right = _unwrap_parens(cur.expression)

        if isinstance(cur, (exp.EQ, exp.GTE, exp.LTE)) and (
            left == right or _same_column_ref(left, right)
        ):
            return True

        ok_l, val_l = _literal_scalar(left)
        ok_r, val_r = _literal_scalar(right)
        if ok_l and ok_r:
            try:
                if isinstance(cur, exp.EQ):
                    return val_l == val_r
                if isinstance(cur, exp.NEQ):
                    return val_l != val_r
                if isinstance(cur, exp.GT):
                    return val_l > val_r
                if isinstance(cur, exp.GTE):
                    return val_l >= val_r
                if isinstance(cur, exp.LT):
                    return val_l < val_r
                if isinstance(cur, exp.LTE):
                    return val_l <= val_r
            except TypeError:
                return False

    return False


def _extract_tables(stmt: exp.Expression) -> tuple[str, ...]:
    """Collect real referenced tables across FROM, JOIN, subqueries, and targets excluding CTEs."""
    cte_names = {
        cte.alias_or_name.strip().lower()
        for cte in stmt.find_all(exp.CTE)
        if cte.alias_or_name and cte.alias_or_name.strip()
    }
    tables: list[str] = []
    seen: set[str] = set()
    for tbl in stmt.find_all(exp.Table):
        name = tbl.name.strip().lower() if tbl.name else ""
        if not name:
            continue
        if tbl.db:
            qualified = f"{tbl.db.strip().lower()}.{name}"
            if qualified not in seen:
                seen.add(qualified)
                tables.append(qualified)
            continue
        if name in cte_names:
            continue
        if name not in seen:
            seen.add(name)
            tables.append(name)
    return tuple(tables)


def _extract_limit(stmt: exp.Expression) -> int:
    """Return explicit integer LIMIT value on top-level SELECT, or 0 if absent/non-numeric."""
    limit_node = stmt.args.get("limit")
    if isinstance(limit_node, exp.Limit) and limit_node.expression is not None:
        ok, val = _literal_scalar(limit_node.expression)
        if ok and isinstance(val, int) and not isinstance(val, bool):
            return val
    return 0


def analyze_sql_ast(query: str, policy: SqlPolicyConfig) -> SqlAstFacts:
    """Parse SQL deterministically via sqlglot and extract fail-closed Z3 security facts."""
    cleaned = query.strip()
    if not cleaned:
        return SqlAstFacts(
            operation="EMPTY",
            statement_count=0,
            is_ddl=True,
            is_write_sql=False,
            requires_where=False,
            has_where=False,
            tautology_where=False,
            table_allowed=False,
            row_limit=0,
            max_select_rows=policy.max_select_rows,
            action_tier=_TIER_DESTRUCTIVE,
            tables=(),
            resource_target="EMPTY",
        )

    try:
        parsed = [stmt for stmt in sqlglot.parse(cleaned) if stmt is not None]
    except ParseError:
        return SqlAstFacts(
            operation="INVALID",
            statement_count=0,
            is_ddl=True,
            is_write_sql=False,
            requires_where=False,
            has_where=False,
            tautology_where=False,
            table_allowed=False,
            row_limit=0,
            max_select_rows=policy.max_select_rows,
            action_tier=_TIER_DESTRUCTIVE,
            tables=(),
            resource_target="PARSE_ERROR",
        )

    stmt_count = len(parsed)
    if stmt_count == 0:
        return SqlAstFacts(
            operation="EMPTY",
            statement_count=0,
            is_ddl=True,
            is_write_sql=False,
            requires_where=False,
            has_where=False,
            tautology_where=False,
            table_allowed=False,
            row_limit=0,
            max_select_rows=policy.max_select_rows,
            action_tier=_TIER_DESTRUCTIVE,
            tables=(),
            resource_target="EMPTY",
        )

    first = parsed[0]
    node_key = first.key.upper()
    has_ddl_subtree = False
    has_nested_mutation = False
    for stmt in parsed:
        for node in stmt.walk():
            key_upper = node.key.upper()
            if key_upper in _DDL_NODE_NAMES:
                has_ddl_subtree = True
            elif node is not stmt and key_upper in _MUTATION_NODE_NAMES:
                has_nested_mutation = True

    is_ddl = has_ddl_subtree or has_nested_mutation

    if is_ddl:
        op = "DDL"
    elif isinstance(first, (exp.Select, exp.Union, exp.Subquery)):
        op = "SELECT"
    elif isinstance(first, exp.Insert):
        op = "INSERT"
    elif isinstance(first, exp.Update):
        op = "UPDATE"
    elif isinstance(first, exp.Delete):
        op = "DELETE"
    else:
        op = node_key
        is_ddl = True

    all_tables_list: list[str] = []
    seen_tbls: set[str] = set()
    for stmt in parsed:
        for t in _extract_tables(stmt):
            if t not in seen_tbls:
                seen_tbls.add(t)
                all_tables_list.append(t)
    tables = tuple(all_tables_list)

    allowed_set = {t.strip().lower() for t in policy.allowed_tables if t.strip()}
    writable_set = {t.strip().lower() for t in policy.writable_tables if t.strip()}
    sensitive_set = {t.strip().lower() for t in policy.sensitive_tables if t.strip()}

    is_write_sql = op in {"INSERT", "UPDATE", "DELETE"}
    requires_where = op in {"UPDATE", "DELETE"}

    where_node = first.args.get("where") if isinstance(first, exp.Expression) else None
    has_where = isinstance(where_node, exp.Where) and where_node.this is not None
    tautology_where = bool(has_where and _is_tautology_expr(where_node.this))  # type: ignore[arg-type]

    row_limit = _extract_limit(first) if op == "SELECT" else 0

    if is_ddl:
        table_allowed = bool(tables) and all(t in allowed_set for t in tables)
        action_tier = _TIER_DESTRUCTIVE
    elif stmt_count != 1:
        table_allowed = all(t in allowed_set for t in tables)
        action_tier = _TIER_WRITE_SCOPED
    elif op == "SELECT":
        table_allowed = all(t in allowed_set for t in tables)
        action_tier = _TIER_READ
    elif is_write_sql:
        # Target write table must belong to writable_tables or sensitive_tables (plus all tables in allowed_tables)
        target_tbl_node = first.this
        if isinstance(target_tbl_node, exp.Schema) and isinstance(target_tbl_node.this, exp.Table):
            target_tbl_node = target_tbl_node.this
        target_name = ""
        if isinstance(target_tbl_node, exp.Table) and target_tbl_node.name:
            target_name = (
                f"{target_tbl_node.db.strip().lower()}.{target_tbl_node.name.strip().lower()}"
                if target_tbl_node.db
                else target_tbl_node.name.strip().lower()
            )
        all_readable_ok = bool(tables) and all(t in allowed_set for t in tables)
        target_permitted = target_name in writable_set or target_name in sensitive_set
        table_allowed = all_readable_ok and target_permitted
        action_tier = _TIER_WRITE_SENSITIVE if target_name in sensitive_set else _TIER_WRITE_SCOPED
    else:
        table_allowed = False
        action_tier = _TIER_DESTRUCTIVE

    target_desc = ",".join(tables) if tables else "dual"
    return SqlAstFacts(
        operation=op,
        statement_count=stmt_count,
        is_ddl=is_ddl,
        is_write_sql=is_write_sql,
        requires_where=requires_where,
        has_where=has_where,
        tautology_where=tautology_where,
        table_allowed=table_allowed,
        row_limit=row_limit,
        max_select_rows=policy.max_select_rows,
        action_tier=action_tier,
        tables=tables,
        resource_target=f"{op}:{target_desc}",
    )
