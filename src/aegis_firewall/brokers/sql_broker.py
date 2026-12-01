"""Host-only SQLite / PostgreSQL broker executing capability-verified SQL intents."""

from __future__ import annotations

import contextlib
import sqlite3
from typing import Any, Iterator

from aegis_firewall.brokers.base import BaseHostBroker, HostBrokerError, HostVault
from aegis_firewall.z3_arbitrator import CapabilityTokenSigner


class SqlHostBroker(BaseHostBroker):
    """Executes verified SQL queries with sealed DSNs, `fetchmany`, and deterministic close."""

    def __init__(
        self,
        *,
        vault: HostVault,
        signer: CapabilityTokenSigner,
        max_select_rows: int = 500,
    ) -> None:
        super().__init__(vault=vault, signer=signer)
        self._max_select_rows = int(max_select_rows)

    @contextlib.contextmanager
    def _sqlite_conn(self, dsn: str) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(dsn, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            if dsn != ":memory:":
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute("PRAGMA synchronous = NORMAL;")
                conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def execute(
        self,
        *,
        cap_token: str,
        session_id: str,
        state_version: int,
        intent_hash: str,
        connection_id: str,
        query: str,
        params: list[Any] | dict[str, Any] | tuple[Any, ...] = (),
        is_write: bool = False,
        max_rows: int | None = None,
    ) -> dict[str, Any]:
        """Verify HMAC token and execute parameterized SQL query via host credentials."""
        self._verify_cap_token(
            cap_token=cap_token,
            session_id=session_id,
            state_version=state_version,
            intent_hash=intent_hash,
        )

        cfg = self._vault.get_sql_connection(connection_id)
        backend = str(cfg.get("backend", "sqlite")).strip().lower()
        dsn = str(cfg["dsn"])
        row_cap = min(int(max_rows), self._max_select_rows) if max_rows else self._max_select_rows

        try:
            if backend == "sqlite":
                with self._sqlite_conn(dsn) as conn:
                    cur = conn.execute(query, params)
                    if is_write or cur.description is None:
                        return {"rowcount": int(cur.rowcount), "rows": []}
                    cols = [col[0] for col in cur.description]
                    raw_rows = cur.fetchmany(row_cap)
                    rows = [{cols[idx]: row[idx] for idx in range(len(cols))} for row in raw_rows]
                    return {"rowcount": len(rows), "rows": rows}

            if backend in {"postgresql", "postgres", "psycopg"}:
                try:
                    import psycopg  # type: ignore[import-not-found]
                except ImportError:
                    raise HostBrokerError("psycopg driver is not installed on host") from None

                with psycopg.connect(dsn, connect_timeout=5) as pg_conn:
                    with pg_conn.cursor() as cur:
                        cur.execute(query, params)
                        if is_write or cur.description is None:
                            pg_conn.commit()
                            return {"rowcount": int(cur.rowcount), "rows": []}
                        cols = [col[0] for col in cur.description]
                        raw_rows = cur.fetchmany(row_cap)
                        rows = [{cols[idx]: row[idx] for idx in range(len(cols))} for row in raw_rows]
                        return {"rowcount": len(rows), "rows": rows}

            raise HostBrokerError(f"Unsupported SQL backend: {backend}")
        except HostBrokerError:
            raise
        except Exception as exc:
            raise HostBrokerError(
                f"SQL execution failed: {self._vault.redact_text(str(exc))}"
            ) from None
