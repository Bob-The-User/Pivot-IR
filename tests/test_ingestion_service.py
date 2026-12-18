"""Tests for 7-step IngestionService, deduplication, crash recovery, reindex, and skew."""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.errors import ArchiveBombError, CaseIntegrityError
from pivot_ir.core.models import (
    CitationTargetType,
    Event,
    Finding,
    FindingCitation,
    FindingStatus,
    IngestStatus,
)
from pivot_ir.ingest.service import IngestionService

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_ingest_dedup_crash_recovery_and_tamper_gate(
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """Test deduplication, crash recovery via reindex, and tampered artifact fail-closed."""
    svc = IngestionService()
    evtx_path = FIXTURES_DIR / "sample.evtx"

    first = svc.ingest_file(case_handle, evtx_path)
    assert first.deduplicated is False
    assert first.events_inserted == 2
    assert first.artifact.ingest_status == IngestStatus.NORMALIZED

    # Ingesting identical file again returns deduplicated=True
    second = svc.ingest_file(case_handle, evtx_path)
    assert second.deduplicated is True
    assert second.events_inserted == 0
    assert len(case_handle.repo.list_artifacts(case_handle.case.id)) == 1

    # Capture clean IDs before simulating mid-ingest crash
    clean_events = {
        e.event_id
        for e in case_handle.timeline.query_effective_events(
            case_handle.case.id, artifact_id=first.artifact.id
        )
    }
    clean_edges = {e.id for e in case_handle.repo.list_edges(case_handle.case.id)}
    assert len(clean_events) == 2
    assert len(clean_edges) >= 2

    # Simulate mid-ingest crash: artifact left PENDING with partial DuckDB row
    case_handle.repo.update_artifact_status(first.artifact.id, IngestStatus.PENDING)
    partial_ev = Event(
        event_id="ev_partial_crash",
        case_id=case_handle.case.id,
        timestamp_utc=datetime(2026, 1, 15, 0, 0, tzinfo=UTC),
        timestamp_raw="2026-01-15T00:00:00Z",
        source_type="evtx",
        artifact_id=first.artifact.id,
        raw_offset="partial:0",
    )
    case_handle.timeline.replace_artifact_events(first.artifact.id, [partial_ev], [])

    # reindex() recovers cleanly to NORMALIZED and preserves exact event_id & Edge.id sets
    re_res = svc.reindex(case_handle)
    assert re_res.artifacts_processed == 1
    assert re_res.artifacts_failed == 0
    recovered_art = case_handle.repo.get_artifact(first.artifact.id)
    assert recovered_art is not None
    assert recovered_art.ingest_status == IngestStatus.NORMALIZED
    recovered_events = {
        e.event_id
        for e in case_handle.timeline.query_effective_events(
            case_handle.case.id, artifact_id=first.artifact.id
        )
    }
    recovered_edges = {e.id for e in case_handle.repo.list_edges(case_handle.case.id)}
    assert recovered_events == clean_events
    assert recovered_edges == clean_edges

    # Gzip bomb leaves FAILED status in SQLite + audit failure entry
    bomb = tmp_path / "bomb.jsonl.gz"
    bomb.write_bytes(gzip.compress(b"\x00" * (10 * 1024 * 1024)))
    with pytest.raises(ArchiveBombError):
        svc.ingest_file(case_handle, bomb, format_name="jsonl")
    arts = case_handle.repo.list_artifacts(case_handle.case.id)
    failed_arts = [a for a in arts if a.ingest_status == IngestStatus.FAILED]
    assert len(failed_arts) == 1
    assert "ingest_error" in failed_arts[0].metadata

    # Tampered sealed artifact file on disk fails closed with CaseIntegrityError on reindex
    sealed_path = case_handle.case_dir / first.artifact.stored_relpath
    sealed_path.chmod(0o644)
    sealed_path.write_bytes(b"TAMPERED")
    with pytest.raises(CaseIntegrityError, match="tampered"):
        svc.reindex(case_handle, artifact_id=first.artifact.id)


def test_reindex_broken_citations_and_non_destructive_clock_skew(
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """Verify confirmed finding transitions to citation_broken and skew flips ordering cleanly."""
    svc = IngestionService()
    art_a_path = tmp_path / "a.jsonl"
    art_b_path = tmp_path / "b.jsonl"
    art_a_path.write_text(
        json.dumps({"@timestamp": "2026-01-15T10:00:00Z", "action": "first_a"}) + "\n",
        encoding="utf-8",
    )
    art_b_path.write_text(
        json.dumps({"@timestamp": "2026-01-15T10:00:30Z", "action": "second_b"}) + "\n",
        encoding="utf-8",
    )

    res_a = svc.ingest_file(case_handle, art_a_path)
    res_b = svc.ingest_file(case_handle, art_b_path)

    ev_a = case_handle.timeline.query_effective_events(
        case_handle.case.id, artifact_id=res_a.artifact.id
    )[0]
    ev_b = case_handle.timeline.query_effective_events(
        case_handle.case.id, artifact_id=res_b.artifact.id
    )[0]
    orig_b_ts = ev_b.timestamp_utc

    # Before skew: a then b
    ordered_before = case_handle.timeline.query_effective_events(case_handle.case.id)
    assert [e.event_id for e in ordered_before] == [ev_a.event_id, ev_b.event_id]

    # Skew art_b by -60000ms -> b precedes a in effective_events, timestamp_utc unchanged
    skew_res = svc.set_artifact_skew(case_handle, res_b.artifact.id, -60000)
    assert skew_res.old_clock_skew_ms == 0
    assert skew_res.new_clock_skew_ms == -60000

    ordered_after = case_handle.timeline.query_effective_events(case_handle.case.id)
    assert [e.event_id for e in ordered_after] == [ev_b.event_id, ev_a.event_id]
    assert ordered_after[0].timestamp_utc == orig_b_ts

    # Create and confirm a finding citing ev_a
    fnd = case_handle.repo.create_finding(
        Finding(case_id=case_handle.case.id, title="Confirmed Ev A")
    )
    case_handle.repo.add_finding_citation(
        FindingCitation(
            finding_id=fnd.id,
            target_type=CitationTargetType.EVENT,
            target_id=ev_a.event_id,
            excerpt="first_a",
        )
    )
    confirmed = case_handle.repo.confirm_finding(fnd.id, case_handle.timeline)
    assert confirmed.status == FindingStatus.CONFIRMED

    # Reindex art_a as text -> source_type changes -> old event_id disappears!
    re_res = svc.reindex(case_handle, artifact_id=res_a.artifact.id, format_name="text_eml")
    assert fnd.id in re_res.broken_finding_ids
    reloaded = case_handle.repo.get_finding(fnd.id)
    assert reloaded is not None
    assert reloaded.status == FindingStatus.CITATION_BROKEN
    assert case_handle.audit.verify_chain(case_handle.case.id).valid is True
