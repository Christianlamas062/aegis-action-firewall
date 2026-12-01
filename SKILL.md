---
name: aegis-action-firewall
version: 0.1.0
category: zero-trust-agent-firewall
description: >
  Zero-Trust SQL/HTTP Action Firewall and HITL Audit Console for AI agents using
  sqlglot full-subtree AST analysis, anti-SSRF validation, bidirectional DLP,
  Z3 SMT formal policy verification (unsat_core), Biba taint tracking, sealed
  host credential brokers, and SHA-256 WAL ledger auditing.
tags:
  - mcp
  - zero-trust
  - z3
  - sqlglot
  - ssrf-defense
  - biba-integrity
  - hitl
  - dlp
  - audit-ledger
mcp_dependencies:
  mcpServers:
    aegis-action-firewall:
      command: aegis-action-firewall
      args:
        - "--transport"
        - "stdio"
      env:
        AEGIS_POLICIES_PATH: "./config/policies.yaml"
        AEGIS_VAULT_PATH: "./.secrets/vault.json"
        AEGIS_LEDGER_PATH: "./data/aegis_firewall.db"
---

# Aegis-Action-Firewall Skill Specification

## 1. Problem Solved

Connecting autonomous agents directly to SQL databases, REST APIs, and untrusted external MCP tools creates critical risks:
- **SQL Injection & CTE Smuggling:** `DROP`, `TRUNCATE`, `ATTACH DATABASE`, `PRAGMA`, stacked queries, tautological predicates (`WHERE 1=1`, `WHERE id = id OR 2 > 1`), and `DELETE`/`UPDATE` hidden inside `WITH (...)` CTEs.
- **SSRF & Header Spoofing:** Requests to `169.254.169.254`, private RFC1918 networks, `userinfo` URLs (`https://allowed.com@evil.com`), IPv6-mapped loopbacks (`::ffff:127.0.0.1`), and spoofed `Authorization`/`Cookie`/`Host`/`X-Forwarded-For` headers.
- **Credential & Secret Exfiltration:** Outbound API keys (`sk-`, `ghp_`, `AKIA`), JWTs, PEM private keys, and high-entropy secrets inside queries or JSON payloads.
- **Second-Order Biba Taint Violations:** Prompt injections in external MCP/SQL reads hijacking subsequent agent tool calls into unauthorized database or REST mutations.

`aegis-action-firewall` places an unbypassable Z3 SMT formal gate, HMAC capability tokens, and a host-only `HostVault` between the agent and every host action.

---

## 2. Four-Plane Architecture & Formal Z3 Invariants

1. **Plane 1 — Strict Pydantic v2 & MCP Surface (`schemas.py`, `mcp_server.py`):**
   `extra="forbid"` on all intent contracts; approval and execution APIs (`decide_approval`, `execute_approved_action`) are completely hidden from the agent MCP server.
2. **Plane 2 — Deterministic Parsers & Bidirectional DLP (`sql_ast.py`, `http_validator.py`, `dlp.py`):**
   Full `stmt.walk()` AST inspection via `sqlglot`, IPv6-mapped IPv4 + `userinfo` SSRF blocking, outbound secret/Luhn scanning, and inbound prompt-injection scrubbing.
3. **Plane 3 — Formal Z3 Arbitrator & SHA-256 WAL Ledger (`z3_arbitrator.py`, `ledger.py`):**
   Two-phase Z3 `assert_and_track` (`unsat_core()`) enforcing hard blocks (`QUARANTINE`, `DENY`) and Biba/HITL escalation (`PENDING_APPROVAL`), chained atomically with canonical SHA-256 digests.
4. **Plane 4 — Sealed Host Brokers & HITL Web Console (`brokers/`, `console_api.py`, `static/index.html`):**
   Brokers verify single-epoch HMAC-SHA256 capability tokens before reading `HostVault` credentials. Human operators review `PENDING_APPROVAL` items in the dark-mode FastAPI console protected by `X-Aegis-Admin-Token` and atomic single-use execution claims.

---

## 3. Registered MCP Tools (Agent Surface)

1. **`sql_execute_safe(session_id, connection_id, query, params=None, risk_score=0, agent_role="WORKER") -> dict`**
2. **`http_request_safe(session_id, service_id, method, url, headers=None, json_body=None, risk_score=0, agent_role="WORKER") -> dict`**
3. **`list_pending_approvals(session_id=None) -> dict`**
4. **`verify_ledger_integrity() -> dict`**

*(CLI for HITL & Audit Web Console: `aegis-firewall-console --demo --host 127.0.0.1 --port 8000`)*

---

## 4. Agensi 100/100 Packaging & Code Security

- **Zero Restricted Calls:** Zero uses of `eval`, `exec`, `compile`, `subprocess`, `os.system`, `os.popen`, `pickle`, or `__import__` across `src/`, `tests/`, and `scripts/`.
- **Zero Credential Leaks:** Packaged bundles exclude `.secrets/*` (retaining only `.secrets/vault.example.json`), `.env`, `data/`, and all `*.db*` / `*.jsonl` / `*.enc` files.
