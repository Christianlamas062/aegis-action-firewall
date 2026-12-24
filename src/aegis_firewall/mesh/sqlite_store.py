"""Thread-safe SQLite WAL implementation of `NodeStateStore` using explicit `BEGIN IMMEDIATE`."""

from __future__ import annotations

import contextlib
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any, Iterable, Iterator

from .contracts import IntegrityLevel, NodeState

_LOWER_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _row_to_node_state(row: sqlite3.Row) -> NodeState:
    return NodeState(
        tenant_id=str(row["tenant_id"]),
        node_id=str(row["node_id"]),
        integrity=IntegrityLevel(int(row["integrity"])),
        epoch=int(row["epoch"]),
        last_heartbeat_ts=float(row["last_heartbeat_ts"]),
        updated_ts=float(row["updated_ts"]),
        reason=str(row["reason"] or ""),
    )


class SqliteNodeStateStore:
    """Atomic SQLite WAL store for node integrity, single-use nonces, and HITL audit trails."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._closed = False
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._closed:
            raise RuntimeError("SqliteNodeStateStore is closed")
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = FULL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            yield conn
        finally:
            conn.close()

    @contextlib.contextmanager
    def _immediate_tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                yield conn
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK;")
                raise
            else:
                conn.execute("COMMIT;")

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS mesh_nodes (
                    tenant_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    integrity INTEGER NOT NULL CHECK (integrity IN (0, 1, 2)),
                    epoch INTEGER NOT NULL CHECK (epoch >= 1),
                    last_heartbeat_ts REAL NOT NULL,
                    updated_ts REAL NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (tenant_id, node_id)
                );

                CREATE TABLE IF NOT EXISTS mesh_seen_nonces (
                    tenant_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    expires_at_ts REAL NOT NULL,
                    consumed_at_ts REAL NOT NULL,
                    PRIMARY KEY (tenant_id, nonce)
                );

                CREATE INDEX IF NOT EXISTS idx_mesh_seen_nonces_exp
                    ON mesh_seen_nonces(tenant_id, expires_at_ts);

                CREATE TABLE IF NOT EXISTS mesh_audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    integrity INTEGER NOT NULL,
                    epoch INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    approval_digest TEXT,
                    reason TEXT NOT NULL,
                    created_at_ts REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_mesh_audit_tenant_node
                    ON mesh_audit_events(tenant_id, node_id, id);

                CREATE TABLE IF NOT EXISTS tainted_content_hashes (
                    tenant_id TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    source_ref TEXT,
                    recorded_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, sha256)
                );
                """
            )

    def close(self) -> None:
        """Mark store closed so callers cannot open new connections after teardown."""
        with self._lock:
            self._closed = True

    def __enter__(self) -> SqliteNodeStateStore:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    @staticmethod
    def _append_audit(
        conn: sqlite3.Connection,
        *,
        tenant_id: str,
        node_id: str,
        event_type: str,
        integrity: IntegrityLevel,
        epoch: int,
        actor: str,
        approval_digest: str | None,
        reason: str,
        now_ts: float,
    ) -> None:
        conn.execute(
            """
            INSERT INTO mesh_audit_events (
                tenant_id, node_id, event_type, integrity, epoch,
                actor, approval_digest, reason, created_at_ts
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tenant_id,
                node_id,
                event_type,
                int(integrity),
                int(epoch),
                actor,
                approval_digest,
                reason,
                float(now_ts),
            ),
        )

    def get_node_state(self, tenant_id: str, node_id: str) -> NodeState | None:
        """Return the current authoritative state for *(tenant_id, node_id)*, or None."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM mesh_nodes WHERE tenant_id = ? AND node_id = ?",
                (tenant_id, node_id),
            ).fetchone()
            return _row_to_node_state(row) if row is not None else None

    def record_heartbeat(self, tenant_id: str, node_id: str, now_ts: float) -> NodeState:
        """Create node as `HIGH` (`epoch=1`) if unseen, or refresh heartbeat without lowering integrity."""
        ts = float(now_ts)
        with self._immediate_tx() as conn:
            row = conn.execute(
                "SELECT * FROM mesh_nodes WHERE tenant_id = ? AND node_id = ?",
                (tenant_id, node_id),
            ).fetchone()
            if row is None:
                conn.execute(
                    """
                    INSERT INTO mesh_nodes (
                        tenant_id, node_id, integrity, epoch, last_heartbeat_ts, updated_ts, reason
                    ) VALUES (?, ?, ?, 1, ?, ?, '')
                    """,
                    (tenant_id, node_id, int(IntegrityLevel.HIGH), ts, ts),
                )
            else:
                conn.execute(
                    """
                    UPDATE mesh_nodes
                    SET last_heartbeat_ts = ?, updated_ts = ?
                    WHERE tenant_id = ? AND node_id = ?
                    """,
                    (ts, ts, tenant_id, node_id),
                )
            updated = conn.execute(
                "SELECT * FROM mesh_nodes WHERE tenant_id = ? AND node_id = ?",
                (tenant_id, node_id),
            ).fetchone()
            assert updated is not None
            return _row_to_node_state(updated)

    def ratchet_integrity(
        self,
        tenant_id: str,
        node_id: str,
        min_level: IntegrityLevel,
        reason: str,
        now_ts: float,
    ) -> NodeState:
        """Monotonically escalate node integrity via ``max(existing, min_level)``."""
        ts = float(now_ts)
        target_level = IntegrityLevel(int(min_level))
        with self._immediate_tx() as conn:
            row = conn.execute(
                "SELECT * FROM mesh_nodes WHERE tenant_id = ? AND node_id = ?",
                (tenant_id, node_id),
            ).fetchone()
            if row is None:
                conn.execute(
                    """
                    INSERT INTO mesh_nodes (
                        tenant_id, node_id, integrity, epoch, last_heartbeat_ts, updated_ts, reason
                    ) VALUES (?, ?, ?, 1, ?, ?, ?)
                    """,
                    (tenant_id, node_id, int(target_level), ts, ts, reason),
                )
                self._append_audit(
                    conn,
                    tenant_id=tenant_id,
                    node_id=node_id,
                    event_type="INTEGRITY_RATCHET",
                    integrity=target_level,
                    epoch=1,
                    actor="mesh-coordinator",
                    approval_digest=None,
                    reason=reason,
                    now_ts=ts,
                )
            else:
                existing_level = IntegrityLevel(int(row["integrity"]))
                new_level = IntegrityLevel(max(int(existing_level), int(target_level)))
                existing_epoch = int(row["epoch"])
                new_reason = reason if new_level > existing_level else str(row["reason"] or "")
                conn.execute(
                    """
                    UPDATE mesh_nodes
                    SET integrity = ?, updated_ts = ?, reason = ?
                    WHERE tenant_id = ? AND node_id = ?
                    """,
                    (int(new_level), ts, new_reason, tenant_id, node_id),
                )
                if new_level > existing_level:
                    self._append_audit(
                        conn,
                        tenant_id=tenant_id,
                        node_id=node_id,
                        event_type="INTEGRITY_RATCHET",
                        integrity=new_level,
                        epoch=existing_epoch,
                        actor="mesh-coordinator",
                        approval_digest=None,
                        reason=reason,
                        now_ts=ts,
                    )

            updated = conn.execute(
                "SELECT * FROM mesh_nodes WHERE tenant_id = ? AND node_id = ?",
                (tenant_id, node_id),
            ).fetchone()
            assert updated is not None
            return _row_to_node_state(updated)

    def quarantine_node(
        self, tenant_id: str, node_id: str, reason: str, now_ts: float
    ) -> NodeState:
        """Immediately quarantine *(tenant_id, node_id)* and increment its monotonic epoch."""
        ts = float(now_ts)
        with self._immediate_tx() as conn:
            row = conn.execute(
                "SELECT * FROM mesh_nodes WHERE tenant_id = ? AND node_id = ?",
                (tenant_id, node_id),
            ).fetchone()
            if row is None:
                new_epoch = 2
                conn.execute(
                    """
                    INSERT INTO mesh_nodes (
                        tenant_id, node_id, integrity, epoch, last_heartbeat_ts, updated_ts, reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (tenant_id, node_id, int(IntegrityLevel.QUARANTINED), new_epoch, ts, ts, reason),
                )
            else:
                new_epoch = int(row["epoch"]) + 1
                conn.execute(
                    """
                    UPDATE mesh_nodes
                    SET integrity = ?, epoch = ?, updated_ts = ?, reason = ?
                    WHERE tenant_id = ? AND node_id = ?
                    """,
                    (int(IntegrityLevel.QUARANTINED), new_epoch, ts, reason, tenant_id, node_id),
                )
            self._append_audit(
                conn,
                tenant_id=tenant_id,
                node_id=node_id,
                event_type="NODE_QUARANTINED",
                integrity=IntegrityLevel.QUARANTINED,
                epoch=new_epoch,
                actor="mesh-coordinator",
                approval_digest=None,
                reason=reason,
                now_ts=ts,
            )
            updated = conn.execute(
                "SELECT * FROM mesh_nodes WHERE tenant_id = ? AND node_id = ?",
                (tenant_id, node_id),
            ).fetchone()
            assert updated is not None
            return _row_to_node_state(updated)

    def release_quarantine(
        self,
        tenant_id: str,
        node_id: str,
        operator_id: str,
        approval_digest: str,
        now_ts: float,
    ) -> NodeState:
        """Explicit HITL quarantine release restoring `HIGH`, bumping epoch, and auditing."""
        if not isinstance(operator_id, str) or not operator_id.strip():
            raise ValueError("operator_id must be a non-empty string")
        if not isinstance(approval_digest, str) or not approval_digest.strip():
            raise ValueError("approval_digest must be a non-empty string")
        norm_operator = operator_id.strip()
        norm_digest = approval_digest.strip().lower()
        ts = float(now_ts)

        with self._immediate_tx() as conn:
            row = conn.execute(
                "SELECT * FROM mesh_nodes WHERE tenant_id = ? AND node_id = ?",
                (tenant_id, node_id),
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown node ({tenant_id!r}, {node_id!r})")
            if IntegrityLevel(int(row["integrity"])) != IntegrityLevel.QUARANTINED:
                raise ValueError(f"Node {node_id!r} is not QUARANTINED")

            new_epoch = int(row["epoch"]) + 1
            conn.execute(
                """
                UPDATE mesh_nodes
                SET integrity = ?, epoch = ?, last_heartbeat_ts = ?, updated_ts = ?, reason = ?
                WHERE tenant_id = ? AND node_id = ? AND integrity = ?
                """,
                (
                    int(IntegrityLevel.HIGH),
                    new_epoch,
                    ts,
                    ts,
                    f"HITL_RELEASE:{norm_operator}",
                    tenant_id,
                    node_id,
                    int(IntegrityLevel.QUARANTINED),
                ),
            )
            self._append_audit(
                conn,
                tenant_id=tenant_id,
                node_id=node_id,
                event_type="HITL_RELEASE",
                integrity=IntegrityLevel.HIGH,
                epoch=new_epoch,
                actor=norm_operator,
                approval_digest=norm_digest,
                reason="Explicit HITL quarantine release",
                now_ts=ts,
            )
            updated = conn.execute(
                "SELECT * FROM mesh_nodes WHERE tenant_id = ? AND node_id = ?",
                (tenant_id, node_id),
            ).fetchone()
            assert updated is not None
            return _row_to_node_state(updated)

    def consume_nonce(
        self, tenant_id: str, nonce: str, expires_at_ts: float, now_ts: float
    ) -> bool:
        """Atomically consume a single-use nonce under `BEGIN IMMEDIATE`; returns False on replay."""
        if not isinstance(nonce, str) or not nonce.strip():
            return False
        with self._immediate_tx() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO mesh_seen_nonces (
                    tenant_id, nonce, expires_at_ts, consumed_at_ts
                ) VALUES (?, ?, ?, ?)
                """,
                (tenant_id, nonce.strip(), float(expires_at_ts), float(now_ts)),
            )
            return cur.rowcount == 1

    def record_tainted_hashes(
        self,
        tenant_id: str,
        sha256s: Iterable[str],
        *,
        reason_code: str = "LOW_TAINTED_CONTENT_HASH",
        source_ref: str | None = None,
        now_ts: float | None = None,
    ) -> int:
        """Persist unique lowercase 64-hex tainted content hashes for *tenant_id* atomically."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("tenant_id must be a non-empty string")
        if not isinstance(reason_code, str) or not reason_code.strip():
            raise ValueError("reason_code must be a non-empty string")
        norm_tenant = tenant_id.strip()
        norm_reason = reason_code.strip()
        norm_source = source_ref.strip() if isinstance(source_ref, str) and source_ref.strip() else None

        validated: list[str] = []
        seen: set[str] = set()
        for raw_hash in sha256s:
            if not isinstance(raw_hash, str) or not _LOWER_SHA256_RE.fullmatch(raw_hash):
                raise ValueError("INVALID_TAINTED_SHA256")
            if raw_hash not in seen:
                seen.add(raw_hash)
                validated.append(raw_hash)

        if not validated:
            return 0

        ts = float(now_ts) if now_ts is not None else time.time()
        recorded_at_ms = int(ts * 1000.0)
        inserted = 0
        with self._immediate_tx() as conn:
            for digest in validated:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO tainted_content_hashes (
                        tenant_id, sha256, reason_code, source_ref, recorded_at_ms
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (norm_tenant, digest, norm_reason, norm_source, recorded_at_ms),
                )
                if cur.rowcount == 1:
                    inserted += 1
            if inserted > 0:
                self._append_audit(
                    conn,
                    tenant_id=norm_tenant,
                    node_id=norm_source or "__tenant__",
                    event_type="TAINTED_HASHES_RECORDED",
                    integrity=IntegrityLevel.LOW,
                    epoch=0,
                    actor="mesh-store",
                    approval_digest=None,
                    reason=f"{norm_reason}:count={inserted}",
                    now_ts=ts,
                )
        return inserted

    def get_tainted_hashes(self, tenant_id: str) -> frozenset[str]:
        """Return all persisted tainted lowercase SHA-256 content hashes for *tenant_id*."""
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("tenant_id must be a non-empty string")
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT sha256 FROM tainted_content_hashes WHERE tenant_id = ?",
                (tenant_id.strip(),),
            ).fetchall()
            return frozenset(str(row["sha256"]) for row in rows)

    def list_audit_events(
        self, tenant_id: str, node_id: str | None = None
    ) -> list[dict[str, Any]]:
        """Return chronological audit rows for *tenant_id* (optionally filtered by *node_id*)."""
        with self._lock, self._connect() as conn:
            if node_id is not None:
                rows = conn.execute(
                    "SELECT * FROM mesh_audit_events WHERE tenant_id = ? AND node_id = ? ORDER BY id ASC",
                    (tenant_id, node_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM mesh_audit_events WHERE tenant_id = ? ORDER BY id ASC",
                    (tenant_id,),
                ).fetchall()
            return [dict(r) for r in rows]
