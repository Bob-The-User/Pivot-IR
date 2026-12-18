"""Adversarial & functional tests for two-layer DuckDB SQL hunt sandbox."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.errors import QueryTimeoutError, SQLSandboxError
from pivot_ir.core.models import Event
from pivot_ir.core.sql_sandbox import (
    parse_sql_hunt_file,
    parse_sql_hunt_text,
    run_sql_hunt,
    validate_hunt_sql,
)

_FORBIDDEN_SQL_VECTORS = [
    "",
    "   ",
    "SELECT * FROM effective_events; DROP TABLE events",
    "COPY events TO '/tmp/out.csv'",
    "ATTACH '/tmp/evil.db' AS evil",
    "DETACH evil",
    "INSTALL httpfs",
    "LOAD httpfs",
    "PRAGMA version",
    "SET memory_limit='1GB'",
    "CALL duckdb_tables()",
    "SELECT * FROM read_csv_auto('/etc/passwd')",
    "SELECT * FROM read_text('/etc/passwd')",
    "SELECT * FROM '/etc/passwd'",
    "SELECT * FROM duckdb_tables()",
    "SELECT * FROM schema_meta",
    "SELECT * FROM (WITH schema_meta AS (SELECT 1) SELECT * FROM schema_meta) a, schema_meta",
    "SELECT * FROM (WITH c1 AS (SELECT * FROM events) SELECT * FROM c1) a, c1",
    "SELECT * FROM main.events",
    "SELECT json_execute_serialized_sql('{}')",
    "SELECT getenv('HOME')",
    "SELECT current_setting('memory_limit')",
    "CREATE TABLE pwn (x INT)",
    "INSERT INTO events VALUES ('1')",
    "DELETE FROM events",
    "UPDATE events SET action = 'x'",
    "WITH duckdb_secrets AS (SELECT 1) SELECT * FROM duckdb_secrets",
]


@pytest.mark.parametrize("bad_sql", _FORBIDDEN_SQL_VECTORS)
def test_sql_sandbox_blocks_forbidden_vectors(bad_sql: str) -> None:
    """Layer 1 AST allowlist must reject all dangerous DuckDB statements, tables, and functions."""
    with pytest.raises(SQLSandboxError):
        validate_hunt_sql(bad_sql)


def test_sql_sandbox_allows_safe_cte_json_and_normalizes_cells(
    case_handle: CaseHandle,
) -> None:
    """Safe CTE + json_extract_string + timedelta/datetime/Decimal normalize cleanly to JSON."""
    t1 = datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC)
    t2 = datetime(2026, 1, 15, 10, 5, 30, tzinfo=UTC)
    ev1 = Event(
        event_id="ev_1",
        case_id=case_handle.case.id,
        timestamp_utc=t1,
        timestamp_raw="2026-01-15T10:00:00Z",
        source_type="jsonl",
        action="login",
        artifact_id="art_1",
        raw_offset="line:1",
        normalized_json={"k": "alpha"},
    )
    ev2 = Event(
        event_id="ev_2",
        case_id=case_handle.case.id,
        timestamp_utc=t2,
        timestamp_raw="2026-01-15T10:05:30Z",
        source_type="jsonl",
        action="exec",
        artifact_id="art_1",
        raw_offset="line:2",
        normalized_json={"k": "beta"},
    )
    case_handle.timeline.replace_artifact_events("art_1", [ev1, ev2], [])

    sql = (
        "WITH cte AS ("
        "  SELECT json_extract_string(normalized_json, '$.k') AS k, effective_timestamp_utc "
        "  FROM effective_events"
        ") "
        "SELECT min(k) AS first_k, "
        "  max(effective_timestamp_utc) - min(effective_timestamp_utc) AS span, "
        "  max(effective_timestamp_utc) AS max_ts, "
        "  CAST(12.50 AS DECIMAL(10,2)) AS dec_val "
        "FROM cte"
    )
    res = case_handle.timeline.execute_sandboxed_query(sql)
    assert res.row_count == 1
    assert res.columns == ["first_k", "span", "max_ts", "dec_val"]
    row = res.rows[0]
    assert row[0] == "alpha"
    assert row[1] == 330.0
    assert row[2] == "2026-01-15T10:05:30.000000Z"
    assert row[3] == 12.5
    json.dumps(res.model_dump(mode="json"))


def test_sql_sandbox_timeout_interrupt_and_recovery(case_handle: CaseHandle) -> None:
    """Cross-join CPU bomb times out via cursor.interrupt() without breaking subsequent writes."""
    base_ts = datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC)
    events = [
        Event(
            event_id=f"ev_bomb_{i}",
            case_id=case_handle.case.id,
            timestamp_utc=base_ts,
            timestamp_raw="2026-01-15T10:00:00Z",
            source_type="jsonl",
            action="a",
            artifact_id="art_bomb",
            raw_offset=f"line:{i}",
        )
        for i in range(150)
    ]
    case_handle.timeline.replace_artifact_events("art_bomb", events, [])

    bomb_sql = (
        "SELECT count(*) FROM "
        "effective_events a, effective_events b, effective_events c, effective_events d "
        "WHERE md5(a.event_id || b.event_id || c.event_id || d.event_id) != ''"
    )
    t0 = time.monotonic()
    with pytest.raises(QueryTimeoutError):
        case_handle.timeline.execute_sandboxed_query(bomb_sql, timeout_seconds=0.15)
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0

    # Subsequent write and read on the same DuckDBTimelineStore must succeed cleanly
    extra = Event(
        event_id="ev_after_timeout",
        case_id=case_handle.case.id,
        timestamp_utc=base_ts,
        timestamp_raw="2026-01-15T10:00:00Z",
        source_type="jsonl",
        action="post_timeout",
        artifact_id="art_after",
        raw_offset="line:1",
    )
    assert case_handle.timeline.replace_artifact_events("art_after", [extra], []) == 1
    ok = case_handle.timeline.execute_sandboxed_query(
        "SELECT action FROM effective_events WHERE artifact_id = 'art_after'"
    )
    assert ok.rows == [["post_timeout"]]


def test_sql_sandbox_row_and_byte_caps(case_handle: CaseHandle) -> None:
    """Verify exact max_rows and max_bytes truncation flags and reasons."""
    base_ts = datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC)
    events = [
        Event(
            event_id=f"ev_cap_{i:04d}",
            case_id=case_handle.case.id,
            timestamp_utc=base_ts,
            timestamp_raw="2026-01-15T10:00:00Z",
            source_type="jsonl",
            action="x" * 200,
            artifact_id="art_cap",
            raw_offset=f"line:{i}",
        )
        for i in range(60)
    ]
    case_handle.timeline.replace_artifact_events("art_cap", events, [])

    row_capped = case_handle.timeline.execute_sandboxed_query(
        "SELECT event_id FROM effective_events",
        max_rows=10,
    )
    assert row_capped.row_count == 10
    assert row_capped.truncated is True
    assert row_capped.truncated_reason == "max_rows"

    byte_capped = case_handle.timeline.execute_sandboxed_query(
        "SELECT event_id, action FROM effective_events",
        max_rows=1000,
        max_bytes=1024,
    )
    assert byte_capped.truncated is True
    assert byte_capped.truncated_reason == "max_bytes"
    assert byte_capped.row_count < 60


def test_parameterized_hunt_injection_safe_and_symlink_guarded(
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """Bound $action rejects SQL injection payloads safely and rejects symlinked hunt files."""
    base_ts = datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC)
    ev = Event(
        event_id="ev_hunt_1",
        case_id=case_handle.case.id,
        timestamp_utc=base_ts,
        timestamp_raw="2026-01-15T10:00:00Z",
        source_type="jsonl",
        action="login",
        artifact_id="art_h",
        raw_offset="line:1",
    )
    case_handle.timeline.replace_artifact_events("art_h", [ev], [])

    hunt_path = Path(__file__).parent / "fixtures" / "sample_hunt.sql"
    hunt = parse_sql_hunt_file(hunt_path)
    res = run_sql_hunt(
        case_handle.timeline,
        hunt,
        params={"action": "'; DROP TABLE events; --"},
        case_id=case_handle.case.id,
    )
    assert res.row_count == 0
    assert case_handle.timeline.count_events(case_handle.case.id) == 1

    # Symlink hunt file rejected
    sym_hunt = tmp_path / "sym.sql"
    sym_hunt.symlink_to(hunt_path)
    with pytest.raises(SQLSandboxError, match="symlink"):
        parse_sql_hunt_file(sym_hunt)

    # Unknown param rejected
    inline = parse_sql_hunt_text(
        "---\nparams:\n  - name: action\n    type: string\n---\n"
        "SELECT * FROM events WHERE action = $action"
    )
    with pytest.raises(SQLSandboxError, match="Unknown"):
        run_sql_hunt(case_handle.timeline, inline, params={"bogus": "1"})
