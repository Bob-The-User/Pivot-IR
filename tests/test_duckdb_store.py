"""Tests for DuckDBTimelineStore hardened config, clock skew, and migrations."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import duckdb
import pytest

from pivot_ir.core.canonicalize import event_id
from pivot_ir.core.duckdb_store import DuckDBTimelineStore
from pivot_ir.core.errors import SchemaMigrationError
from pivot_ir.core.models import Event, EventEntity, EventEntityRole


def test_duckdb_clock_skew_non_destructive(tmp_path: Path) -> None:
    """`set_artifact_skew` shifts `effective_timestamp_utc` without mutating `events`."""
    store = DuckDBTimelineStore(tmp_path / "analytics.duckdb")
    try:
        ts = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        ev_id = event_id("case_1", "a" * 64, "evtx", 0)
        inserted = store.replace_artifact_events(
            "art_1",
            [
                Event(
                    event_id=ev_id,
                    case_id="case_1",
                    timestamp_utc=ts,
                    timestamp_raw="2026-01-01T12:00:00Z",
                    source_type="evtx",
                    artifact_id="art_1",
                    raw_offset="0",
                )
            ],
            [
                EventEntity(
                    event_id=ev_id,
                    entity_id="ent_1",
                    artifact_id="art_1",
                    role=EventEntityRole.SRC,
                )
            ],
        )
        assert inserted == 1
        assert store.count_events("case_1") == 1
        assert store.event_exists("case_1", ev_id) is True

        store.set_artifact_skew("art_1", 60_000)
        rows = store.query_effective_events("case_1")
        assert len(rows) == 1
        assert rows[0].timestamp_utc == ts
        assert rows[0].clock_skew_ms == 60_000
        assert rows[0].effective_timestamp_utc == ts + timedelta(minutes=1)

        store.set_artifact_skew("art_1", -5_000)
        rows_neg = store.query_effective_events("case_1", artifact_id="art_1")
        assert rows_neg[0].timestamp_utc == ts
        assert rows_neg[0].effective_timestamp_utc == ts - timedelta(seconds=5)
    finally:
        store.close()


def test_duckdb_hardened_config_blocks_external_access(tmp_path: Path) -> None:
    """`HARDENED_DUCKDB_CONFIG` rejects `read_csv('/etc/hosts')`."""
    store = DuckDBTimelineStore(tmp_path / "analytics.duckdb")
    try:
        with pytest.raises(duckdb.Error):
            store.connection.execute("SELECT * FROM read_csv('/etc/hosts')").fetchall()
    finally:
        store.close()


def test_duckdb_future_schema_version_rejected(tmp_path: Path) -> None:
    """Opening a DuckDB file with schema_version = 999 raises SchemaMigrationError."""
    duck_path = tmp_path / "future.duckdb"
    conn = duckdb.connect(str(duck_path))
    conn.execute(
        "CREATE TABLE schema_meta ("
        "schema_version INTEGER PRIMARY KEY, updated_at TIMESTAMPTZ NOT NULL)"
    )
    conn.execute("INSERT INTO schema_meta VALUES (999, CURRENT_TIMESTAMP)")
    conn.close()

    with pytest.raises(SchemaMigrationError):
        DuckDBTimelineStore(duck_path)
