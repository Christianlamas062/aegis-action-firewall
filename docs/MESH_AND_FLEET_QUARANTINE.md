# Aegis Mesh & Fleet Quarantine (`[mesh]`)

`aegis_firewall.mesh` is an optional, extraction-ready submodule (`pip install -e ".[mesh]"`) that extends Aegis single-node Biba integrity enforcement to **East-West multi-node agent hops**.

---

## 1. Threat Model: East-West Lateral Movement & Taint Washing

Single-node firewalls track Biba integrity (`HIGH -> LOW -> QUARANTINED`) inside one local session. In multi-node corporate and agent deployments, two cross-node bypasses emerge:

1. **Taint Laundering ("Washing") Across Hops:** Node `A` ingests untrusted content (external PDF, compromised email, untrusted web MCP read) and transitions to `Biba LOW`. Instead of executing a privileged write locally, `A` sends an internal RPC or HTTP message to a clean Node `B` (`HIGH`). Without East-West provenance propagation, `B` treats the request as clean and executes sensitive writes on `A`'s behalf.
2. **Stale In-Flight Credentials After Compromise:** An incident or policy rule quarantines Node `A`, yet `A` or an intermediary still holds short-lived capability tokens or in-flight envelopes signed moments earlier.

`aegis_firewall.mesh` closes both gaps:
- Every East-West hop requires an HMAC-SHA256-signed single-use **`ProvenanceEnvelope`** bound to canonical JCS `{"tool_name": ..., "arguments": ...}`.
- Integrity transitions ratcheting **`HIGH -> LOW -> QUARANTINED`** are strictly monotonic (`max(origin.integrity, envelope.origin_integrity, target.integrity)`): receiving tainted traffic permanently ratchets the target node to `LOW` in durable storage until explicit HITL operator intervention.
- Quarantining a node atomically increments its monotonic `epoch` and invokes `LeaseRevoker.revoke_node_leases(tenant_id, node_id, new_epoch)` immediately.

---

## 2. Deployment Profiles (Shared Coordinator Core)

Both deployment profiles share 100% of `MeshQuarantineCoordinator` and `NodeStateStore`:

```text
  [Profile 1: Workstation -> Internal MCP Server]
     JSON-RPC tools/call + (X-Aegis-Provenance | params._meta.aegis_provenance)
        └─► adapters/mcp_edge.py::verify_mcp_hop()

  [Profile 2: Multi-Agent Fleet / M2M HTTP & Queue Consumers]
     HTTP / Queue headers (X-Aegis-Provenance) + action payload
        └─► adapters/service_edge.py::verify_service_hop()
                                 │
                                 ▼
              MeshQuarantineCoordinator.evaluate_incoming_hop()
                  ├─► NodeStateStore (SqliteNodeStateStore WAL / BEGIN IMMEDIATE)
                  └─► LeaseRevoker Protocol (aegis-tenant-vault / lease store)
```

- **Profile 1 (`adapters/mcp_edge.py`):** Drops in front of internal MCP servers handling workstation traffic. Returns `(HopDecision, None)` on allow or `(HopDecision, {"code": -32003, "message": decision.code})` on fail-closed denial without leaking raw exceptions or stack traces.
- **Profile 2 (`adapters/service_edge.py`):** Drops in front of M2M HTTP routes and queue consumers. Fails closed on missing/malformed `X-Aegis-Provenance` headers and emits downstream response/forwarding headers (`X-Aegis-Integrity`, `X-Aegis-Decision`).

---

## 3. Provenance Envelope & Fail-Closed Quarantine Lifecycle

### State Machine (`HIGH = 0 -> LOW = 1 -> QUARANTINED = 2`)
1. **Issuance (`issue_hop_envelope`):** Origin must not be `QUARANTINED`. Mints a single-use `secrets.token_hex(16)` nonce, computes canonical JCS `request_digest = sha256(canonical_json_bytes({"tool_name": ..., "arguments": ...}))`, and signs all 8 fields with HMAC-SHA256 (`>= 32`-byte secret).
2. **Fail-Closed Verification Order (`evaluate_incoming_hop`):**
   `tenant_id` match -> `target_node_id` match -> constant-time HMAC signature (`hmac.compare_digest`) -> bounded TTL window (`-5.0s <= age <= envelope_ttl_s`) -> constant-time `request_digest` match -> atomic single-use `consume_nonce` (`INSERT OR IGNORE`) -> live `origin` state (`QUARANTINED`, `epoch == envelope.origin_epoch`, heartbeat freshness) -> live `target` state (`QUARANTINED`) -> monotonic `ratchet_integrity` propagation -> privileged hop gate (`block_on_low_integrity`).
   Any unhandled error inside evaluation returns `HopDecision(allowed=False, effective_integrity=IntegrityLevel.QUARANTINED, code="DENY_COORDINATOR_ERROR")`.
3. **Quarantine & HITL Release:**
   - `quarantine_node(...)` sets `QUARANTINED`, bumps `epoch`, records `NODE_QUARANTINED` in `mesh_audit_events`, and calls `LeaseRevoker.revoke_node_leases(...)`.
   - `release_quarantine(tenant_id, node_id, operator_id, approval_digest, ...)` requires explicit operator identity and approval digest, restores `HIGH`, bumps `epoch` again (keeping all pre-release in-flight envelopes invalid via `DENY_STALE_EPOCH`), refreshes heartbeat, and writes an immutable `HITL_RELEASE` audit record.

---

## 4. Repo-Extraction Boundary & Criteria

All modules under `src/aegis_firewall/mesh/` depend exclusively on the Python standard library and internal `Protocol` contracts (`NodeStateStore`, `LeaseRevoker`) in `mesh/contracts.py`—importing **zero** modules from the single-node firewall (`action_ledger`, `ledger`, `orchestrator`, `z3_arbitrator`, etc.).

Extract `mesh/` into a dedicated standalone repository (`aegis-mesh-quarantine`) when any of the following triggers is met:
1. **Distributed Backing Store Migration:** Multi-region/multi-cluster fleet coordination moves beyond single-node SQLite WAL (`SqliteNodeStateStore`) to PostgreSQL (`SELECT ... FOR UPDATE`) or Raft/etcd consensus.
2. **OS-Level Network Isolation Daemons:** Host-firewall enforcement adapters (`netsh`, `nftables`, eBPF/XDP quarantine daemons) require elevated OS privileges and independent release/packaging cadences.
3. **Commercial Deployment Threshold:** Two or more paid enterprise pilots deploy East-West workstation/fleet quarantine standalone independently of the single-node MCP action firewall.
