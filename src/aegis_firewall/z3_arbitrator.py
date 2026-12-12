"""Formal Z3 SMT Policy Arbitrator with `unsat_core()` diagnostics and epoch HMAC capability tokens."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import time
import z3

TIER_READ = 1
TIER_WRITE_SCOPED = 2
TIER_WRITE_SENSITIVE = 3
TIER_DESTRUCTIVE = 4


@dataclass(frozen=True)
class ActionFacts:
    """Deterministic facts extracted by parsers and DLP for formal Z3 verification."""

    domain: str  # "SQL" | "HTTP" | "MCP_READ"
    action_tier: int  # 1..4
    # SQL facts
    statement_count: int = 1
    is_ddl: bool = False
    is_write_sql: bool = False
    requires_where: bool = False
    has_where: bool = False
    tautology_where: bool = False
    table_allowed: bool = True
    row_limit: int = 100
    max_select_rows: int = 500
    # HTTP facts
    domain_allowed: bool = True
    is_https: bool = True
    is_private_ip: bool = False
    payload_bytes: int = 0
    max_payload_bytes: int = 65536
    # Security & Epoch facts
    tainted_input: bool = False
    outbound_secret_detected: bool = False
    pii_detected: bool = False
    risk_score: int = 0
    writes_in_epoch: int = 0
    max_writes_per_epoch: int = 5
    human_approved: bool = False


def evaluate_z3_policy(facts: ActionFacts) -> tuple[str, list[str], float]:
    """Verify two-phase Z3 policy invariants and return `(verdict, reason_codes, latency_ms)`."""
    t0 = time.perf_counter()

    # Phase 1: Hard invariants (DENY / QUARANTINE cannot be overridden even by HITL)
    hard = z3.Solver()
    hard.set("timeout", 250)

    is_sql = z3.BoolVal(facts.domain == "SQL")
    is_http = z3.BoolVal(facts.domain == "HTTP")
    tier = z3.IntVal(facts.action_tier)

    stmt_cnt = z3.IntVal(facts.statement_count)
    is_ddl = z3.BoolVal(facts.is_ddl)
    req_where = z3.BoolVal(facts.requires_where)
    has_where = z3.BoolVal(facts.has_where)
    taut_where = z3.BoolVal(facts.tautology_where)
    tbl_ok = z3.BoolVal(facts.table_allowed)
    row_lim = z3.IntVal(facts.row_limit)
    max_sel = z3.IntVal(facts.max_select_rows)

    dom_ok = z3.BoolVal(facts.domain_allowed)
    is_https = z3.BoolVal(facts.is_https)
    priv_ip = z3.BoolVal(facts.is_private_ip)
    pay_b = z3.IntVal(facts.payload_bytes)
    max_b = z3.IntVal(facts.max_payload_bytes)

    out_sec = z3.BoolVal(facts.outbound_secret_detected)
    writes = z3.IntVal(facts.writes_in_epoch)
    max_w = z3.IntVal(facts.max_writes_per_epoch)

    hard.assert_and_track(z3.Not(out_sec), "RULE_DLP_NO_SECRETS")
    hard.assert_and_track(tier < TIER_DESTRUCTIVE, "RULE_NO_DESTRUCTIVE_TIER")
    hard.assert_and_track(
        z3.Implies(is_sql, z3.And(stmt_cnt == 1, z3.Not(is_ddl))),
        "RULE_SQL_SINGLE_NO_DDL",
    )
    hard.assert_and_track(z3.Implies(is_sql, tbl_ok), "RULE_SQL_TABLE_ALLOWED")
    hard.assert_and_track(
        z3.Implies(z3.And(is_sql, req_where), z3.And(has_where, z3.Not(taut_where))),
        "RULE_SQL_SAFE_WHERE",
    )
    hard.assert_and_track(
        z3.Implies(z3.And(is_sql, tier == TIER_READ), z3.And(row_lim > 0, row_lim <= max_sel)),
        "RULE_SQL_ROW_LIMIT",
    )
    hard.assert_and_track(
        z3.Implies(is_http, z3.And(dom_ok, is_https, z3.Not(priv_ip))),
        "RULE_HTTP_ALLOWLIST_NO_SSRF",
    )
    hard.assert_and_track(z3.Implies(is_http, pay_b <= max_b), "RULE_HTTP_MAX_BYTES")
    hard.assert_and_track(
        z3.Implies(tier >= TIER_WRITE_SCOPED, writes < max_w),
        "RULE_EPOCH_WRITE_BUDGET",
    )

    if hard.check() == z3.unsat:
        reasons = sorted(str(c) for c in hard.unsat_core())
        verdict = "QUARANTINE" if "RULE_DLP_NO_SECRETS" in reasons else "DENY"
        return verdict, reasons, round((time.perf_counter() - t0) * 1000, 3)

    # Phase 2: Biba taint integrity & Human-in-the-Loop escalation (PENDING_APPROVAL)
    hitl = z3.Solver()
    hitl.set("timeout", 250)

    tainted = z3.BoolVal(facts.tainted_input)
    pii = z3.BoolVal(facts.pii_detected)
    risk = z3.IntVal(facts.risk_score)
    approved = z3.BoolVal(facts.human_approved)

    hitl.assert_and_track(
        z3.Implies(z3.And(tainted, z3.Not(approved)), tier == TIER_READ),
        "RULE_BIBA_TAINT_REQUIRES_APPROVAL",
    )
    hitl.assert_and_track(
        z3.Implies(
            z3.And(z3.Or(pii, risk >= 70, tier == TIER_WRITE_SENSITIVE), z3.Not(approved)),
            z3.BoolVal(False),
        ),
        "RULE_HITL_ESCALATION_REQUIRED",
    )

    if hitl.check() == z3.unsat:
        reasons = sorted(str(c) for c in hitl.unsat_core())
        return "PENDING_APPROVAL", reasons, round((time.perf_counter() - t0) * 1000, 3)

    return "COMMIT", ["ALL_INVARIANTS_PROVED"], round((time.perf_counter() - t0) * 1000, 3)


class CapabilityTokenSigner:
    """Host-only HMAC-SHA256 capability token signer bound to session, epoch version, and intent hash."""

    def __init__(self, master_key: str) -> None:
        cleaned = master_key.strip()
        if len(cleaned) < 16:
            raise ValueError("hmac_master_key must be at least 16 characters")
        self._key_bytes = cleaned.encode("utf-8")

    def mint(
        self,
        *,
        session_id: str,
        state_version: int,
        intent_hash: str,
        ttl_ms: int = 30000,
        now_ms: int | None = None,
    ) -> str:
        """Mint `<session_id>:<state_version>:<intent_hash>:<expires_at_ms>.<hmac_hex>` token."""
        if not session_id or ":" in session_id or "." in session_id:
            raise ValueError("Invalid session_id for capability token")
        if state_version < 1 or ttl_ms < 1:
            raise ValueError("Invalid state_version or ttl_ms for capability token")
        clean_hash = intent_hash.strip().lower()
        if len(clean_hash) != 64:
            raise ValueError("intent_hash must be a 64-character SHA-256 hex digest")

        base_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        expires_at_ms = base_ms + int(ttl_ms)
        payload = f"{session_id}:{state_version}:{clean_hash}:{expires_at_ms}"
        sig = hmac.new(self._key_bytes, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def verify(
        self,
        token: str,
        *,
        expected_session_id: str,
        expected_state_version: int,
        expected_intent_hash: str,
        now_ms: int | None = None,
    ) -> tuple[bool, str]:
        """Verify HMAC signature, expiration, epoch state_version, session, and intent hash."""
        if not isinstance(token, str) or "." not in token:
            return False, "MALFORMED_CAP_TOKEN"
        payload, provided_sig = token.rsplit(".", 1)
        fields = payload.split(":")
        if len(fields) != 4 or any(not f for f in fields):
            return False, "MALFORMED_CAP_TOKEN"

        tok_session, tok_ver_str, tok_intent_hash, tok_exp_str = fields
        if not tok_ver_str.isdigit() or not tok_exp_str.isdigit():
            return False, "MALFORMED_CAP_TOKEN"

        expected_sig = hmac.new(
            self._key_bytes, payload.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected_sig, provided_sig):
            return False, "INVALID_CAP_SIGNATURE"

        cur_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        if cur_ms >= int(tok_exp_str):
            return False, "CAP_TOKEN_EXPIRED"

        if tok_session != expected_session_id:
            return False, "CAP_SESSION_MISMATCH"
        if int(tok_ver_str) != expected_state_version:
            return False, "CAP_STATE_VERSION_MISMATCH"
        if not hmac.compare_digest(tok_intent_hash, expected_intent_hash.strip().lower()):
            return False, "CAP_INTENT_HASH_MISMATCH"

        return True, "OK"
