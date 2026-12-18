"""Tests for SQLiteCaseRepository schema, constraints, citations, and migrations."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pivot_ir.core.canonicalize import entity_case_id, event_id, global_entity_key
from pivot_ir.core.duckdb_store import DuckDBTimelineStore
from pivot_ir.core.errors import (
    CaseIntegrityError,
    CitationIntegrityError,
    SchemaMigrationError,
)
from pivot_ir.core.models import (
    Artifact,
    Case,
    CitationTargetType,
    Edge,
    Entity,
    Event,
    Finding,
    FindingCitation,
    FindingStatus,
    IngestStatus,
    NoteReport,
    NoteReportKind,
    Proposal,
    ProposalKind,
    ProposalStatus,
)
from pivot_ir.core.sqlite_store import SQLiteCaseRepository


def test_cross_case_entity_keys_and_merge(tmp_path: Path) -> None:
    """Same canonical observable in two cases gets distinct `id` and equal `global_entity_key`."""
    repo_a = SQLiteCaseRepository(tmp_path / "a.db")
    repo_b = SQLiteCaseRepository(tmp_path / "b.db")
    try:
        repo_a.create_case(Case(id="case_a", name="Case A"))
        repo_b.create_case(Case(id="case_b", name="Case B"))

        gkey = global_entity_key("ipv4", "198.51.100.10")
        t1 = datetime(2026, 1, 1, 10, 0, tzinfo=UTC)
        t2 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

        ent_a = repo_a.upsert_entity(
            Entity(
                id=entity_case_id("case_a", "ipv4", "198.51.100.10"),
                case_id="case_a",
                global_entity_key=gkey,
                kind="ipv4",
                canonical_value="198.51.100.10",
                display_value="198.51.100.10",
                alias_token="[[PIVOT_ALIAS:IP_0001]]",
                first_seen=t2,
                last_seen=t2,
            )
        )
        # Re-upsert with earlier first_seen and alias_token=None -> preserves alias & MIN/MAX
        merged_a = repo_a.upsert_entity(
            Entity(
                id=entity_case_id("case_a", "ipv4", "198.51.100.10"),
                case_id="case_a",
                global_entity_key=gkey,
                kind="ipv4",
                canonical_value="198.51.100.10",
                display_value="198.51.100.10",
                alias_token=None,
                first_seen=t1,
                last_seen=t1,
            )
        )
        ent_b = repo_b.upsert_entity(
            Entity(
                id=entity_case_id("case_b", "ipv4", "198.51.100.10"),
                case_id="case_b",
                global_entity_key=gkey,
                kind="ipv4",
                canonical_value="198.51.100.10",
                display_value="198.51.100.10",
            )
        )

        assert ent_a.id != ent_b.id
        assert ent_a.global_entity_key == ent_b.global_entity_key
        assert merged_a.first_seen == t1
        assert merged_a.last_seen == t2
        assert merged_a.alias_token == "[[PIVOT_ALIAS:IP_0001]]"
    finally:
        repo_a.close()
        repo_b.close()


def test_sqlite_check_constraints_raw_sql(tmp_path: Path) -> None:
    """Verify raw SQL CHECK constraints on approvals, edges, and proposals."""
    repo = SQLiteCaseRepository(tmp_path / "checks.db")
    try:
        repo.create_case(Case(id="case_c", name="Checks"))
        e1 = entity_case_id("case_c", "ipv4", "10.0.0.1")
        e2 = entity_case_id("case_c", "ipv4", "10.0.0.2")
        g1 = global_entity_key("ipv4", "10.0.0.1")
        g2 = global_entity_key("ipv4", "10.0.0.2")
        repo.upsert_entity(
            Entity(
                id=e1,
                case_id="case_c",
                global_entity_key=g1,
                kind="ipv4",
                canonical_value="10.0.0.1",
                display_value="10.0.0.1",
            )
        )
        repo.upsert_entity(
            Entity(
                id=e2,
                case_id="case_c",
                global_entity_key=g2,
                kind="ipv4",
                canonical_value="10.0.0.2",
                display_value="10.0.0.2",
            )
        )

        with repo.transaction() as conn:
            conn.execute(
                "INSERT INTO agent_runs (id, case_id, role, started_at) VALUES (?, ?, ?, ?)",
                ("run_1", "case_c", "triage", "2026-01-01T00:00:00.000000Z"),
            )
            conn.execute(
                "INSERT INTO pipeline_runs (id, case_id, pipeline_name, started_at) "
                "VALUES (?, ?, ?, ?)",
                ("pip_1", "case_c", "triage_pipe", "2026-01-01T00:00:00.000000Z"),
            )

        # Both agent_run_id and pipeline_run_id set -> IntegrityError
        with pytest.raises(sqlite3.IntegrityError):
            with repo.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO approvals (
                        id, case_id, agent_run_id, pipeline_run_id, tool_name, risk_tier, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "apr_bad",
                        "case_c",
                        "run_1",
                        "pip_1",
                        "tool",
                        "local_sandbox",
                        "2026-01-01T00:00:00.000000Z",
                    ),
                )

        # Only pipeline_run_id set -> succeeds
        with repo.transaction() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    id, case_id, agent_run_id, pipeline_run_id, tool_name, risk_tier, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "apr_ok",
                    "case_c",
                    None,
                    "pip_1",
                    "tool",
                    "local_sandbox",
                    "2026-01-01T00:00:00.000000Z",
                ),
            )

        # Edge with both supporting_event_id and supporting_artifact_id NULL -> IntegrityError
        with pytest.raises(sqlite3.IntegrityError):
            with repo.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO edges (
                        id, case_id, source_entity_id, relation_type, target_entity_id,
                        supporting_event_id, supporting_artifact_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)
                    """,
                    ("edg_bad", "case_c", e1, "connected_to", e2, "2026-01-01T00:00:00.000000Z"),
                )

        # Proposal with kind = 'python_bridge' -> IntegrityError
        with pytest.raises(sqlite3.IntegrityError):
            with repo.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO proposals (
                        id, case_id, kind, name, content_yaml, content_sha256, created_at
                    ) VALUES (?, ?, 'python_bridge', 'evil', 'x: 1', 'abc', ?)
                    """,
                    ("prp_bad", "case_c", "2026-01-01T00:00:00.000000Z"),
                )
    finally:
        repo.close()


def test_finding_citation_gate_and_broken_transition(tmp_path: Path) -> None:
    """Confirming requires verified citations; removing event marks finding citation_broken."""
    repo = SQLiteCaseRepository(tmp_path / "case.db")
    timeline = DuckDBTimelineStore(tmp_path / "analytics.duckdb")
    try:
        repo.create_case(Case(id="case_f", name="Findings"))
        finding = repo.create_finding(Finding(case_id="case_f", title="Suspicious Beacon"))

        # Zero citations -> CitationIntegrityError
        with pytest.raises(CitationIntegrityError):
            repo.confirm_finding(finding.id, timeline)
        assert repo.get_finding(finding.id).status == FindingStatus.OPEN  # type: ignore[union-attr]

        # Nonexistent event citation -> CitationIntegrityError
        ev_id = event_id("case_f", "b" * 64, "jsonl", 1)
        repo.add_finding_citation(
            FindingCitation(
                finding_id=finding.id,
                target_type=CitationTargetType.EVENT,
                target_id=ev_id,
                excerpt="missing",
            )
        )
        with pytest.raises(CitationIntegrityError):
            repo.confirm_finding(finding.id, timeline)
        assert repo.get_finding(finding.id).status == FindingStatus.OPEN  # type: ignore[union-attr]

        # Insert event into DuckDB -> confirm succeeds
        art = repo.upsert_artifact(
            Artifact(
                id="art_1",
                case_id="case_f",
                sha256="b" * 64,
                original_name="log.jsonl",
                stored_relpath="artifacts/bb/" + ("b" * 64) + ".bin",
                size_bytes=128,
            )
        )
        timeline.replace_artifact_events(
            art.id,
            [
                Event(
                    event_id=ev_id,
                    case_id="case_f",
                    timestamp_utc=datetime(2026, 1, 1, 12, 0, tzinfo=UTC),
                    timestamp_raw="2026-01-01T12:00:00Z",
                    source_type="jsonl",
                    artifact_id=art.id,
                    raw_offset="1",
                )
            ],
            [],
        )
        confirmed = repo.confirm_finding(finding.id, timeline)
        assert confirmed.status == FindingStatus.CONFIRMED

        # Remove event via reindex replace -> verify_finding_citations sets citation_broken
        timeline.replace_artifact_events(art.id, [], [])
        broken = repo.verify_finding_citations("case_f", timeline)
        assert broken == [finding.id]
        assert (
            repo.get_finding(finding.id).status == FindingStatus.CITATION_BROKEN  # type: ignore[union-attr]
        )
    finally:
        timeline.close()
        repo.close()


def test_sqlite_future_schema_version_rejected(tmp_path: Path) -> None:
    """Opening a SQLite DB with user_version = 999 raises SchemaMigrationError."""
    db_path = tmp_path / "future.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA user_version = 999")
    conn.close()

    with pytest.raises(SchemaMigrationError):
        SQLiteCaseRepository(db_path)


def test_sqlite_relpath_confinement_and_proposal_reset(tmp_path: Path) -> None:
    """Path traversal in artifacts/notes_reports is rejected; validated proposals reset cleanly."""
    repo = SQLiteCaseRepository(tmp_path / "paths.db", case_dir=tmp_path)
    try:
        repo.create_case(Case(id="case_p", name="Paths"))
        with pytest.raises(CaseIntegrityError):
            repo.upsert_artifact(
                Artifact(
                    case_id="case_p",
                    sha256="a" * 64,
                    original_name="x.bin",
                    stored_relpath="../outside.bin",
                    size_bytes=10,
                )
            )
        with pytest.raises(CaseIntegrityError):
            repo.upsert_note_report(
                NoteReport(
                    case_id="case_p",
                    kind=NoteReportKind.NOTE,
                    title="Bad",
                    relpath="notes/../../etc/passwd",
                )
            )

        prop = repo.create_proposal(
            Proposal(
                case_id="case_p",
                kind=ProposalKind.SQL_HUNT,
                name="hunt",
                content_yaml="sql: SELECT 1",
                content_sha256="c" * 64,
                status=ProposalStatus.VALIDATED,
            )
        )
        reset_count = repo.reset_validated_proposals("case_p")
        assert reset_count == 1
        loaded = repo.get_proposal(prop.id)
        assert loaded is not None
        assert loaded.status == ProposalStatus.STAGED
    finally:
        repo.close()


def test_alias_preservation_and_commit_artifact_normalization(tmp_path: Path) -> None:
    """Verify FIND-P1-02 alias preservation and single-tx commit_artifact_normalization."""
    repo = SQLiteCaseRepository(tmp_path / "norm.db", case_dir=tmp_path)
    try:
        repo.create_case(Case(id="case_norm", name="Norm"))
        e1_id = entity_case_id("case_norm", "ipv4", "198.51.100.1")
        e2_id = entity_case_id("case_norm", "domain", "evil.example")
        repo.upsert_entity(
            Entity(
                id=e1_id,
                case_id="case_norm",
                global_entity_key=global_entity_key("ipv4", "198.51.100.1"),
                kind="ipv4",
                canonical_value="198.51.100.1",
                display_value="198.51.100.1",
                alias_token="[[PIVOT_ALIAS:IP_0001]]",
            )
        )
        # FIND-P1-02: Incoming non-null alias_token="NEW" must NOT overwrite existing alias_token
        kept = repo.upsert_entity(
            Entity(
                id=e1_id,
                case_id="case_norm",
                global_entity_key=global_entity_key("ipv4", "198.51.100.1"),
                kind="ipv4",
                canonical_value="198.51.100.1",
                display_value="198.51.100.1",
                alias_token="NEW_ALIAS",
            )
        )
        assert kept.alias_token == "[[PIVOT_ALIAS:IP_0001]]"

        art = repo.upsert_artifact(
            Artifact(
                id="art_norm1",
                case_id="case_norm",
                sha256="b" * 64,
                original_name="test.jsonl",
                stored_relpath="artifacts/bb/" + "b" * 64 + ".bin",
                size_bytes=123,
                ingest_status=IngestStatus.FAILED,
                metadata={"ingest_error": "previous failure", "keep": 1},
            )
        )
        fetched = repo.get_artifact_by_sha256("case_norm", "B" * 64)
        assert fetched is not None
        assert fetched.id == art.id

        ent2 = Entity(
            id=e2_id,
            case_id="case_norm",
            global_entity_key=global_entity_key("domain", "evil.example"),
            kind="domain",
            canonical_value="evil.example",
            display_value="evil.example",
        )
        edge = Edge(
            id="edg_norm1",
            case_id="case_norm",
            source_entity_id=e1_id,
            relation_type="resolved_to",
            target_entity_id=e2_id,
            supporting_artifact_id=art.id,
        )
        updated_art = repo.commit_artifact_normalization(
            "case_norm",
            art.id,
            [kept.model_copy(update={"alias_token": "OTHER"}), ent2],
            [edge],
            normalizer_version="jsonl:1.0",
        )
        assert updated_art.ingest_status == IngestStatus.NORMALIZED
        assert updated_art.normalizer_version == "jsonl:1.0"
        assert "ingest_error" not in updated_art.metadata
        assert updated_art.metadata["keep"] == 1
        reloaded_e1 = repo.get_entity(e1_id)
        assert reloaded_e1 is not None
        assert reloaded_e1.alias_token == "[[PIVOT_ALIAS:IP_0001]]"
        assert len(repo.list_edges("case_norm")) == 1
    finally:
        repo.close()
