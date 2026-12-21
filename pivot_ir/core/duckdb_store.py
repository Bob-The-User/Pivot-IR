"""Hardened DuckDB timeline store with serialized writes and non-destructive clock skew."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, Final, Literal

import duckdb

from pivot_ir.core.canonicalize import canonical_json
from pivot_ir.core.errors import QueryTimeoutError, SchemaMigrationError, SQLSandboxError
from pivot_ir.core.models import (
    EffectiveEvent,
    Event,
    EventEntity,
    SQLQueryResult,
    normalize_utc_datetime,
)
from pivot_ir.core.sql_sandbox import normalize_cell_value, validate_hunt_sql

CURRENT_DUCKDB_SCHEMA_VERSION: Final[int] = 1

HARDENED_DUCKDB_CONFIG: Final[dict[str, bool | str]] = {
    "enable_external_access": False,
    "autoinstall_known_extensions": False,
    "autoload_known_extensions": False,
    "allow_persistent_secrets": False,
    "memory_limit": "512MB",
}

EFFECTIVE_EVENTS_VIEW_SQL: Final[str] = """
CREATE OR REPLACE VIEW effective_events AS
SELECT
    e.*,
    COALESCE(s.clock_skew_ms, 0) AS clock_skew_ms,
    e.timestamp_utc + (COALESCE(s.clock_skew_ms, 0) * INTERVAL '1 millisecond')
        AS effective_timestamp_utc
FROM events e
LEFT JOIN artifact_skew s ON e.artifact_id = s.artifact_id
"""

_CREATE_SCHEMA_META_SQL: Final[str] = """
CREATE TABLE IF NOT EXISTS schema_meta (
    schema_version INTEGER PRIMARY KEY,
    updated_at TIMESTAMPTZ NOT NULL
)
"""

_CREATE_EVENTS_SQL: Final[str] = """
CREATE TABLE IF NOT EXISTS events (
    event_id VARCHAR PRIMARY KEY,
    case_id VARCHAR NOT NULL,
    timestamp_utc TIMESTAMPTZ NOT NULL,
    timestamp_raw VARCHAR NOT NULL,
    tz_assumed VARCHAR,
    source_type VARCHAR NOT NULL,
    event_category VARCHAR NOT NULL DEFAULT '',
    action VARCHAR NOT NULL DEFAULT '',
    summary VARCHAR NOT NULL DEFAULT '',
    severity VARCHAR NOT NULL DEFAULT 'info',
    host VARCHAR,
    user_name VARCHAR,
    process_name VARCHAR,
    src_ip VARCHAR,
    dst_ip VARCHAR,
    artifact_id VARCHAR NOT NULL,
    raw_offset VARCHAR NOT NULL,
    normalized_json JSON NOT NULL,
    raw_preview VARCHAR NOT NULL DEFAULT ''
)
"""

_CREATE_ARTIFACT_SKEW_SQL: Final[str] = """
CREATE TABLE IF NOT EXISTS artifact_skew (
    artifact_id VARCHAR PRIMARY KEY,
    clock_skew_ms BIGINT NOT NULL DEFAULT 0
)
"""

_CREATE_EVENT_ENTITIES_SQL: Final[str] = """
CREATE TABLE IF NOT EXISTS event_entities (
    event_id VARCHAR NOT NULL,
    entity_id VARCHAR NOT NULL,
    artifact_id VARCHAR NOT NULL,
    role VARCHAR NOT NULL,
    PRIMARY KEY (event_id, entity_id, role)
)
"""


class DuckDBTimelineStore:
    """Thread-safe, hardened DuckDB implementation of `TimelineStore`."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._write_lock = threading.RLock()
        self._conn = duckdb.connect(str(db_path), config=dict(HARDENED_DUCKDB_CONFIG))
        try:
            self._run_migrations()
        except Exception:
            self._conn.close()
            raise

    @property
    def connection(self) -> duckdb.DuckDBPyConnection:
        """Return the underlying DuckDB connection (cursors for reads, lock for writes)."""
        return self._conn

    def _run_migrations(self) -> None:
        with self._write_lock:
            self._conn.execute("BEGIN TRANSACTION")
            try:
                self._conn.execute(_CREATE_SCHEMA_META_SQL)
                row = self._conn.execute("SELECT MAX(schema_version) FROM schema_meta").fetchone()
                current_version = int(row[0]) if row is not None and row[0] is not None else 0
                if current_version > CURRENT_DUCKDB_SCHEMA_VERSION:
                    raise SchemaMigrationError(
                        f"Unsupported DuckDB schema version {current_version}; "
                        f"maximum supported is {CURRENT_DUCKDB_SCHEMA_VERSION}."
                    )
                if current_version < 1:
                    self._conn.execute(_CREATE_EVENTS_SQL)
                    self._conn.execute(_CREATE_ARTIFACT_SKEW_SQL)
                    self._conn.execute(_CREATE_EVENT_ENTITIES_SQL)
                    self._conn.execute(
                        "INSERT INTO schema_meta (schema_version, updated_at) "
                        "VALUES (?, CURRENT_TIMESTAMP)",
                        [CURRENT_DUCKDB_SCHEMA_VERSION],
                    )
                self._conn.execute(EFFECTIVE_EVENTS_VIEW_SQL)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def replace_artifact_events(
        self,
        artifact_id: str,
        events: Sequence[Event],
        event_entities: Sequence[EventEntity],
        *,
        clock_skew_ms: int = 0,
    ) -> int:
        with self._write_lock:
            self._conn.execute("BEGIN TRANSACTION")
            try:
                self._conn.execute(
                    "DELETE FROM event_entities WHERE artifact_id = ?",
                    [artifact_id],
                )
                self._conn.execute(
                    "DELETE FROM events WHERE artifact_id = ?",
                    [artifact_id],
                )
                if events:
                    self._conn.executemany(
                        """
                        INSERT INTO events (
                            event_id, case_id, timestamp_utc, timestamp_raw, tz_assumed,
                            source_type, event_category, action, summary, severity,
                            host, user_name, process_name, src_ip, dst_ip,
                            artifact_id, raw_offset, normalized_json, raw_preview
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                ev.event_id,
                                ev.case_id,
                                normalize_utc_datetime(ev.timestamp_utc),
                                ev.timestamp_raw,
                                ev.tz_assumed,
                                ev.source_type,
                                ev.event_category,
                                ev.action,
                                ev.summary,
                                ev.severity,
                                ev.host,
                                ev.user_name,
                                ev.process_name,
                                ev.src_ip,
                                ev.dst_ip,
                                ev.artifact_id,
                                ev.raw_offset,
                                canonical_json(ev.normalized_json),
                                ev.raw_preview,
                            )
                            for ev in events
                        ],
                    )
                if event_entities:
                    self._conn.executemany(
                        """
                        INSERT INTO event_entities (event_id, entity_id, artifact_id, role)
                        VALUES (?, ?, ?, ?)
                        """,
                        [
                            (link.event_id, link.entity_id, link.artifact_id, link.role.value)
                            for link in event_entities
                        ],
                    )
                self._conn.execute(
                    """
                    INSERT INTO artifact_skew (artifact_id, clock_skew_ms)
                    VALUES (?, ?)
                    ON CONFLICT (artifact_id) DO UPDATE SET clock_skew_ms = excluded.clock_skew_ms
                    """,
                    [artifact_id, clock_skew_ms],
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return len(events)

    def set_artifact_skew(self, artifact_id: str, clock_skew_ms: int) -> None:
        with self._write_lock:
            self._conn.execute("BEGIN TRANSACTION")
            try:
                self._conn.execute(
                    """
                    INSERT INTO artifact_skew (artifact_id, clock_skew_ms)
                    VALUES (?, ?)
                    ON CONFLICT (artifact_id) DO UPDATE SET clock_skew_ms = excluded.clock_skew_ms
                    """,
                    [artifact_id, clock_skew_ms],
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def query_effective_events(
        self,
        case_id: str,
        *,
        artifact_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[EffectiveEvent]:
        cursor = self._conn.cursor()
        try:
            if artifact_id is None:
                rows = cursor.execute(
                    """
                    SELECT
                        event_id, case_id, timestamp_utc, timestamp_raw, tz_assumed,
                        source_type, event_category, action, summary, severity,
                        host, user_name, process_name, src_ip, dst_ip,
                        artifact_id, raw_offset, normalized_json, raw_preview,
                        clock_skew_ms, effective_timestamp_utc
                    FROM effective_events
                    WHERE case_id = ?
                    ORDER BY effective_timestamp_utc ASC, event_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    [case_id, limit, offset],
                ).fetchall()
            else:
                rows = cursor.execute(
                    """
                    SELECT
                        event_id, case_id, timestamp_utc, timestamp_raw, tz_assumed,
                        source_type, event_category, action, summary, severity,
                        host, user_name, process_name, src_ip, dst_ip,
                        artifact_id, raw_offset, normalized_json, raw_preview,
                        clock_skew_ms, effective_timestamp_utc
                    FROM effective_events
                    WHERE case_id = ? AND artifact_id = ?
                    ORDER BY effective_timestamp_utc ASC, event_id ASC
                    LIMIT ? OFFSET ?
                    """,
                    [case_id, artifact_id, limit, offset],
                ).fetchall()
        finally:
            cursor.close()
        return [self._row_to_effective_event(r) for r in rows]

    def search_effective_events(
        self,
        case_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
        artifact_id: str | None = None,
        source_type: str | None = None,
        severity: str | None = None,
        host: str | None = None,
        user_name: str | None = None,
        process_name: str | None = None,
        entity_id: str | None = None,
        search: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        sort_dir: Literal["asc", "desc"] = "asc",
    ) -> tuple[list[EffectiveEvent], int, dict[str, dict[str, int]]]:
        clauses: list[str] = ["case_id = ?"]
        params: list[Any] = [case_id]
        if artifact_id:
            clauses.append("artifact_id = ?")
            params.append(artifact_id)
        if source_type:
            clauses.append("source_type = ?")
            params.append(source_type)
        if severity:
            clauses.append("LOWER(severity) = LOWER(?)")
            params.append(severity)
        if host:
            clauses.append("host = ?")
            params.append(host)
        if user_name:
            clauses.append("user_name = ?")
            params.append(user_name)
        if process_name:
            clauses.append("process_name = ?")
            params.append(process_name)
        if entity_id:
            clauses.append(
                "EXISTS (SELECT 1 FROM event_entities ee "
                "WHERE ee.event_id = effective_events.event_id AND ee.entity_id = ?)"
            )
            params.append(entity_id)
        if search:
            like_pat = f"%{search}%"
            clauses.append(
                "(summary ILIKE ? OR action ILIKE ? OR raw_preview ILIKE ? "
                "OR host ILIKE ? OR user_name ILIKE ? OR process_name ILIKE ? "
                "OR normalized_json ILIKE ?)"
            )
            params.extend([like_pat] * 7)
        if start_time is not None:
            clauses.append("effective_timestamp_utc >= ?")
            params.append(normalize_utc_datetime(start_time))
        if end_time is not None:
            clauses.append("effective_timestamp_utc <= ?")
            params.append(normalize_utc_datetime(end_time))

        where_sql = " AND ".join(clauses)
        order_dir = "DESC" if sort_dir == "desc" else "ASC"
        safe_limit = max(1, min(limit, 1000))
        safe_offset = max(0, offset)

        cursor = self._conn.cursor()
        try:
            count_row = cursor.execute(
                f"SELECT COUNT(*) FROM effective_events WHERE {where_sql}",  # noqa: S608
                params,
            ).fetchone()
            total = int(count_row[0]) if count_row is not None else 0

            rows = cursor.execute(
                f"""
                SELECT
                    event_id, case_id, timestamp_utc, timestamp_raw, tz_assumed,
                    source_type, event_category, action, summary, severity,
                    host, user_name, process_name, src_ip, dst_ip,
                    artifact_id, raw_offset, normalized_json, raw_preview,
                    clock_skew_ms, effective_timestamp_utc
                FROM effective_events
                WHERE {where_sql}
                ORDER BY effective_timestamp_utc {order_dir}, event_id {order_dir}
                LIMIT ? OFFSET ?
                """,  # noqa: S608
                [*params, safe_limit, safe_offset],
            ).fetchall()

            facets: dict[str, dict[str, int]] = {
                "source_type": {},
                "severity": {},
                "artifact_id": {},
            }
            for col in ("source_type", "severity", "artifact_id"):
                facet_rows = cursor.execute(
                    f"SELECT {col}, COUNT(*) FROM effective_events "  # noqa: S608
                    f"WHERE {where_sql} GROUP BY {col} ORDER BY COUNT(*) DESC, {col} ASC",
                    params,
                ).fetchall()
                facets[col] = {
                    str(fr[0]) if fr[0] is not None else "": int(fr[1]) for fr in facet_rows
                }
        finally:
            cursor.close()
        return [self._row_to_effective_event(r) for r in rows], total, facets

    def event_exists(self, case_id: str, event_id: str) -> bool:
        cursor = self._conn.cursor()
        try:
            row = cursor.execute(
                "SELECT 1 FROM events WHERE case_id = ? AND event_id = ? LIMIT 1",
                [case_id, event_id],
            ).fetchone()
        finally:
            cursor.close()
        return row is not None

    def existing_event_ids(self, case_id: str, event_ids: Sequence[str]) -> set[str]:
        unique_ids = list(dict.fromkeys(event_ids))
        if not unique_ids:
            return set()
        found: set[str] = set()
        cursor = self._conn.cursor()
        try:
            chunk_size = 500
            for start in range(0, len(unique_ids), chunk_size):
                chunk = unique_ids[start : start + chunk_size]
                placeholders = ", ".join("?" for _ in chunk)
                query = (
                    f"SELECT event_id FROM events "  # noqa: S608
                    f"WHERE case_id = ? AND event_id IN ({placeholders})"
                )
                rows = cursor.execute(query, [case_id, *chunk]).fetchall()
                for r in rows:
                    found.add(str(r[0]))
        finally:
            cursor.close()
        return found

    def get_effective_events_by_ids(
        self, case_id: str, event_ids: Sequence[str]
    ) -> dict[str, EffectiveEvent]:
        unique_ids = list(dict.fromkeys(event_ids))
        if not unique_ids:
            return {}
        results: dict[str, EffectiveEvent] = {}
        cursor = self._conn.cursor()
        try:
            chunk_size = 500
            for start in range(0, len(unique_ids), chunk_size):
                chunk = unique_ids[start : start + chunk_size]
                placeholders = ", ".join("?" for _ in chunk)
                query = (
                    "SELECT "  # noqa: S608
                    "event_id, case_id, timestamp_utc, timestamp_raw, tz_assumed, "
                    "source_type, event_category, action, summary, severity, "
                    "host, user_name, process_name, src_ip, dst_ip, "
                    "artifact_id, raw_offset, normalized_json, raw_preview, "
                    "clock_skew_ms, effective_timestamp_utc "
                    "FROM effective_events "
                    f"WHERE case_id = ? AND event_id IN ({placeholders})"
                )
                rows = cursor.execute(query, [case_id, *chunk]).fetchall()
                for r in rows:
                    ev = self._row_to_effective_event(r)
                    results[ev.event_id] = ev
        finally:
            cursor.close()
        return results

    def count_events(self, case_id: str, *, artifact_id: str | None = None) -> int:
        cursor = self._conn.cursor()
        try:
            if artifact_id is None:
                row = cursor.execute(
                    "SELECT COUNT(*) FROM events WHERE case_id = ?",
                    [case_id],
                ).fetchone()
            else:
                row = cursor.execute(
                    "SELECT COUNT(*) FROM events WHERE case_id = ? AND artifact_id = ?",
                    [case_id, artifact_id],
                ).fetchone()
        finally:
            cursor.close()
        return int(row[0]) if row is not None else 0

    def execute_sandboxed_query(
        self,
        sql: str,
        *,
        params: Mapping[str, Any] | None = None,
        timeout_seconds: float = 15.0,
        max_rows: int = 1000,
        max_bytes: int = 2 * 1024 * 1024,
    ) -> SQLQueryResult:
        """Execute a Layer-1 validated SQL query on an isolated cursor with timeout/caps."""
        validated_sql = validate_hunt_sql(sql)
        if timeout_seconds <= 0:
            raise SQLSandboxError("timeout_seconds must be > 0.")
        if max_rows < 1:
            raise SQLSandboxError("max_rows must be >= 1.")
        if max_bytes < 1024:
            raise SQLSandboxError("max_bytes must be >= 1024.")

        start = time.monotonic()
        timed_out = threading.Event()
        cursor = self._conn.cursor()

        def _on_timeout() -> None:
            timed_out.set()
            try:
                cursor.interrupt()
            except duckdb.Error:
                pass

        timer = threading.Timer(timeout_seconds, _on_timeout)
        timer.daemon = True
        timer.start()

        rows: list[list[Any]] = []
        columns: list[str] = []
        truncated = False
        truncated_reason: Literal["max_rows", "max_bytes"] | None = None
        total_bytes = 0

        try:
            if params:
                cursor.execute(validated_sql, dict(params))
            else:
                cursor.execute(validated_sql)

            columns = [str(desc[0]) for desc in (cursor.description or [])]

            while not truncated:
                batch = cursor.fetchmany(250)
                if not batch:
                    break
                for raw_row in batch:
                    if len(rows) >= max_rows:
                        truncated = True
                        truncated_reason = "max_rows"
                        break
                    norm_row = [normalize_cell_value(cell) for cell in raw_row]
                    row_bytes = len(
                        json.dumps(
                            norm_row,
                            separators=(",", ":"),
                            ensure_ascii=False,
                        ).encode("utf-8")
                    )
                    if total_bytes + row_bytes > max_bytes:
                        truncated = True
                        truncated_reason = "max_bytes"
                        break
                    rows.append(norm_row)
                    total_bytes += row_bytes

                if not truncated and len(rows) >= max_rows:
                    probe = cursor.fetchmany(1)
                    if probe:
                        truncated = True
                        truncated_reason = "max_rows"
                    break

            if timed_out.is_set():
                raise QueryTimeoutError(
                    f"Query exceeded timeout of {timeout_seconds:.2f}s."
                )
        except QueryTimeoutError:
            raise
        except duckdb.InterruptException as exc:
            raise QueryTimeoutError(
                f"Query exceeded timeout of {timeout_seconds:.2f}s."
            ) from exc
        except duckdb.Error as exc:
            if timed_out.is_set():
                raise QueryTimeoutError(
                    f"Query exceeded timeout of {timeout_seconds:.2f}s."
                ) from exc
            raise SQLSandboxError(f"DuckDB query error: {exc}") from exc
        finally:
            timer.cancel()
            cursor.close()

        duration_ms = max(0, int((time.monotonic() - start) * 1000))
        return SQLQueryResult(
            sql=validated_sql,
            columns=columns,
            rows=rows,
            row_count=len(rows),
            truncated=truncated,
            truncated_reason=truncated_reason,
            duration_ms=duration_ms,
        )

    def close(self) -> None:
        """Close the DuckDB connection."""
        with self._write_lock:
            self._conn.close()

    @staticmethod
    def _row_to_effective_event(row: tuple[Any, ...]) -> EffectiveEvent:
        norm_raw = row[17]
        norm_json = json.loads(norm_raw) if isinstance(norm_raw, str) else dict(norm_raw or {})
        return EffectiveEvent(
            event_id=str(row[0]),
            case_id=str(row[1]),
            timestamp_utc=row[2],
            timestamp_raw=str(row[3]),
            tz_assumed=str(row[4]) if row[4] is not None else None,
            source_type=str(row[5]),
            event_category=str(row[6]),
            action=str(row[7]),
            summary=str(row[8]),
            severity=str(row[9]),
            host=str(row[10]) if row[10] is not None else None,
            user_name=str(row[11]) if row[11] is not None else None,
            process_name=str(row[12]) if row[12] is not None else None,
            src_ip=str(row[13]) if row[13] is not None else None,
            dst_ip=str(row[14]) if row[14] is not None else None,
            artifact_id=str(row[15]),
            raw_offset=str(row[16]),
            normalized_json=norm_json,
            raw_preview=str(row[18]),
            clock_skew_ms=int(row[19]),
            effective_timestamp_utc=row[20],
        )
