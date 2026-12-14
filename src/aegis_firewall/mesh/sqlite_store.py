"""Thread-safe SQLite WAL implementation of `NodeStateStore` using explicit `BEGIN IMMEDIATE`."""

from __future__ import annotations

import contextlib
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator

from .contracts import IntegrityLevel, NodeState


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
