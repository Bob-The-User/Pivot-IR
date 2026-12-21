"""Tests for cited IR reports, STIX 2.1 round-trip/reindex, and Timesketch CSV/JSONL."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pivot_ir.core.canonicalize import entity_case_id, global_entity_key
from pivot_ir.core.case_manager import CaseManager
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import CitationIntegrityError, ExportError
from pivot_ir.core.models import (
    CitationTargetType,
    Edge,
    Entity,
    EntityKind,
    Finding,
    FindingCitation,
    FindingStatus,
    TLPLevel,
)
from pivot_ir.ingest.service import IngestionService
from pivot_ir.integrations.exporters.report import REPORT_CSP_POLICY, export_report
from pivot_ir.integrations.exporters.stix import (
    TLP_MARKING_IDS,
    export_stix_bundle,
    import_stix_bundle,
    validate_stix_bundle,
)
from pivot_ir.integrations.exporters.timesketch import (
    export_timesketch,
    import_timesketch,
    sanitize_csv_cell,
)


def test_report_html_xss_defanging_confinement_and_citations(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    mgr = CaseManager(tmp_config)
    ingest = IngestionService()
    xss_case_name = "Test </title><script>alert(0)</script>"
    with mgr.init_case(xss_case_name, tlp_level=TLPLevel.AMBER) as handle:
        src = tmp_path / "events.jsonl"
        payload = (
            "<script>alert(1)</script><img src=x onerror=alert(2)>"
            "[evil](javascript:alert(3))[ent](&#106;avascript:alert(4))"
            "[ok](https://example.org/docs)"
        )
        src.write_text(
            json.dumps(
                {
                    "timestamp": "2026-01-01T12:00:00Z",
                    "message": payload,
                    "src_ip": "198.51.100.24",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        ing = ingest.ingest_file(handle, src)
        events = handle.timeline.query_effective_events(handle.case.id, limit=5)
        ev_id = events[0].event_id

        finding = handle.repo.create_finding(
            Finding(
                case_id=handle.case.id,
                title="Suspicious C2",
                summary=payload,
                mitre_techniques=["T1059.001"],
                status=FindingStatus.OPEN,
            )
        )
        handle.repo.add_finding_citation(
            FindingCitation(
                finding_id=finding.id,
                target_type=CitationTargetType.EVENT,
                target_id=ev_id,
                excerpt=payload,
            )
        )
        handle.repo.add_finding_citation(
            FindingCitation(
                finding_id=finding.id,
                target_type=CitationTargetType.ARTIFACT,
                target_id=ing.artifact.id,
            )
        )
        handle.repo.confirm_finding(finding.id, handle.timeline)

        # Output confinement rejects case_dir/case.json
        with pytest.raises(ExportError, match="reports/"):
            export_report(handle, fmt="html", output_path=handle.case_dir / "case.json")

        # Export defanged HTML report
        res_html = export_report(handle, fmt="html", title=xss_case_name, defang_iocs=True)
        html_text = Path(res_html.output_path).read_text(encoding="utf-8")
        assert REPORT_CSP_POLICY in html_text
        assert (
            "<title>Test &lt;/title&gt;&lt;script&gt;alert(0)&lt;/script&gt;</title>" in html_text
        )
        assert "<script>" not in html_text.lower()
        assert "<img" not in html_text.lower()
        assert "&lt;img src=x onerror=alert(2)&gt;" in html_text
        assert 'href="javascript:' not in html_text.lower()
        assert 'href="&#106;avascript:' not in html_text.lower()
        assert 'href="https://example.org/docs"' in html_text
        assert "198.51.100[.]24" in html_text
        assert "[EVT-001]" in html_text
        assert "[ART-001]" in html_text
        assert "PowerShell" in html_text
        assert str(res_html.audit_head_seq) in html_text
        assert res_html.audit_head_hash in html_text

        # Re-exporting same path reuses NoteReport id (idempotent)
        res_html_2 = export_report(handle, fmt="html", title=xss_case_name, defang_iocs=False)
        assert res_html_2.note_report_id == res_html.note_report_id
        raw_html = Path(res_html_2.output_path).read_text(encoding="utf-8")
        assert "198.51.100.24" in raw_html

        # Broken citation fails closed under strict_citations=True, warns under False
        bad_finding = handle.repo.create_finding(
            Finding(case_id=handle.case.id, title="Broken", status=FindingStatus.OPEN)
        )
        handle.repo.add_finding_citation(
            FindingCitation(
                finding_id=bad_finding.id,
                target_type=CitationTargetType.EVENT,
                target_id="evt_does_not_exist",
            )
        )
        with pytest.raises(CitationIntegrityError):
            export_report(handle, fmt="md", strict_citations=True)
        warn_res = export_report(handle, fmt="md", strict_citations=False)
        warn_md = Path(warn_res.output_path).read_text(encoding="utf-8")
        assert "[WARNING: CITATION BROKEN]" in warn_md


def test_stix_export_validate_import_and_reindex_idempotent(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    mgr = CaseManager(tmp_config)
    with mgr.init_case("STIX Source", tlp_level=TLPLevel.AMBER_STRICT) as src_handle:
        ip_id = entity_case_id(src_handle.case.id, EntityKind.IPV4.value, "198.51.100.24")
        dom_id = entity_case_id(src_handle.case.id, EntityKind.DOMAIN.value, "c2.example.org")
        src_handle.repo.upsert_entity(
            Entity(
                id=ip_id,
                case_id=src_handle.case.id,
                global_entity_key=global_entity_key(EntityKind.IPV4.value, "198.51.100.24"),
                kind=EntityKind.IPV4.value,
                canonical_value="198.51.100.24",
                display_value="198.51.100.24",
            )
        )
        src_handle.repo.upsert_entity(
            Entity(
                id=dom_id,
                case_id=src_handle.case.id,
                global_entity_key=global_entity_key(EntityKind.DOMAIN.value, "c2.example.org"),
                kind=EntityKind.DOMAIN.value,
                canonical_value="c2.example.org",
                display_value="c2.example.org",
            )
        )
        from pivot_ir.core.models import Artifact, IngestStatus

        src_handle.repo.upsert_artifact(
            Artifact(
                id="art_src",
                case_id=src_handle.case.id,
                sha256="b" * 64,
                original_name="dns.jsonl",
                stored_relpath=f"artifacts/{'b' * 2}/{'b' * 64}.bin",
                size_bytes=10,
                source_tool="test",
                tlp_level=TLPLevel.AMBER_STRICT,
                ingest_status=IngestStatus.NORMALIZED,
            )
        )
        src_handle.repo.create_edge(
            Edge(
                id="edg_src_1",
                case_id=src_handle.case.id,
                source_entity_id=dom_id,
                target_entity_id=ip_id,
                relation_type="resolves-to",
                supporting_artifact_id="art_src",
            )
        )
        stix_res = export_stix_bundle(src_handle)
        assert stix_res.tlp_marking_id == TLP_MARKING_IDS[TLPLevel.AMBER_STRICT]
        bundle_path = Path(stix_res.output_path)
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        assert validate_stix_bundle(bundle) == []
        assert "spec_version" not in bundle

    with mgr.init_case("STIX Dest", tlp_level=TLPLevel.AMBER) as dst_handle:
        imp1 = import_stix_bundle(dst_handle, bundle_path)
        imp2 = import_stix_bundle(dst_handle, bundle_path)
        assert imp1.artifact_id == imp2.artifact_id
        ents_before = dst_handle.repo.list_entities(dst_handle.case.id)
        edges_before = dst_handle.repo.list_edges(dst_handle.case.id)
        assert len(ents_before) >= 2
        assert len(edges_before) >= 1

        # Full-case reindex preserves STIX entities and edges without duplication!
        IngestionService().reindex(dst_handle)
        assert len(dst_handle.repo.list_entities(dst_handle.case.id)) == len(ents_before)
        assert len(dst_handle.repo.list_edges(dst_handle.case.id)) == len(edges_before)
        assert dst_handle.audit.verify_chain(dst_handle.case.id).valid is True


def test_timesketch_export_formula_defense_skew_and_roundtrip(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    assert sanitize_csv_cell("=CMD|' /C calc'!A0").startswith("'=CMD")
    assert sanitize_csv_cell("\t=1+1").startswith("'\t=1+1")
    assert sanitize_csv_cell("+SUM(1,2)").startswith("'+SUM")
    assert sanitize_csv_cell("  =1+1").startswith("'  =1+1")
    assert sanitize_csv_cell("safe text") == "safe text"

    mgr = CaseManager(tmp_config)
    ingest = IngestionService()
    with mgr.init_case("TS Source", tlp_level=TLPLevel.AMBER) as handle:
        src = tmp_path / "raw.jsonl"
        row1 = json.dumps({"timestamp": "2026-01-01T12:00:00Z", "message": "=CMD|' /C calc'!A0"})
        row2 = json.dumps({"timestamp": "2026-01-01T12:01:00Z", "message": "\t=1+1"})
        row3 = json.dumps({"timestamp": "2026-01-01T12:02:00Z", "message": "+SUM(1,2)"})
        src.write_text(f"{row1}\n{row2}\n{row3}\n", encoding="utf-8")
        ing = ingest.ingest_file(handle, src)
        # Apply +60,000ms (+1 minute) non-destructive clock skew
        ingest.set_artifact_skew(handle, ing.artifact.id, 60_000)

        jsonl_res = export_timesketch(handle, fmt="jsonl")
        csv_res = export_timesketch(handle, fmt="csv")
        jsonl_lines = Path(jsonl_res.output_path).read_text(encoding="utf-8").splitlines()
        assert len(jsonl_lines) == 3
        first_row = json.loads(jsonl_lines[0])
        assert first_row["datetime"] == "2026-01-01T12:01:00.000000Z"
        assert {"message", "datetime", "timestamp_desc"}.issubset(first_row.keys())

        csv_text = Path(csv_res.output_path).read_text(encoding="utf-8")
        assert "'=CMD|' /C calc'!A0" in csv_text
        # JsonlNormalizer.clean_field() strips leading whitespace, so "\t=1+1" normalizes to "=1+1".
        assert "'=1+1" in csv_text
        assert "'+SUM(1,2)" in csv_text

        jsonl_path = Path(jsonl_res.output_path)

    with mgr.init_case("TS Roundtrip", tlp_level=TLPLevel.AMBER) as dst_handle:
        rt = import_timesketch(dst_handle, jsonl_path)
        assert rt.normalizer_name == "timesketch"
        assert rt.events_inserted == 3
