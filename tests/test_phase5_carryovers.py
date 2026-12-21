"""Regression tests verifying all 8 Phase 5 carryover fixes resolved in Phase 6."""

from __future__ import annotations

import io
import json
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig, MCPServerConfig, MCPToolOverrideConfig
from pivot_ir.core.errors import PolicyDeniedError
from pivot_ir.core.models import (
    CitationTargetType,
    Finding,
    FindingCitation,
    FindingStatus,
    RiskTier,
    TLPLevel,
)
from pivot_ir.ingest.service import IngestionService
from pivot_ir.integrations.exporters import atomic_write_bytes
from pivot_ir.integrations.exporters.report import (
    _collect_citation_bundle,
    render_report_html,
    render_report_markdown,
)
from pivot_ir.integrations.exporters.stix import _unescape_stix_value, import_stix_bundle
from pivot_ir.integrations.mcp_client import MCPClientManager
from pivot_ir.integrations.mitre import MitreTechnique
from pivot_ir.packs.loader import PackLoader
from pivot_ir.runtime.engine import AgentToolBus


def test_unescape_stix_value_single_pass() -> None:
    """FIND-P5-01: Single-pass unescaping does not double-unescape `\\\\'`."""
    assert _unescape_stix_value(r"a\\\'b") == r"a\'b"
    assert _unescape_stix_value(r"a\'b") == "a'b"
    assert _unescape_stix_value(r"a\\b") == r"a\b"


def test_mcp_tool_override_matches_hyphen_and_underscore(tmp_config: GlobalConfig) -> None:
    """FIND-P5-02: `get_tool_override()` and `AgentToolBus` resolve hyphenated tool keys."""
    srv = MCPServerConfig(
        name="my-mcp",
        transport="http",
        url="https://mcp.example.com/mcp",
        tools={
            "search-events": MCPToolOverrideConfig(risk_tier=RiskTier.LOCAL_READ),
        },
    )
    assert srv.get_tool_override("search_events") is not None
    assert srv.get_tool_override("search_events").risk_tier == RiskTier.LOCAL_READ  # type: ignore[union-attr]
    assert srv.get_tool_override("search-events") is not None
    assert srv.get_tool_override("missing") is None

    cfg = tmp_config.model_copy(update={"mcp_servers": {"my-mcp": srv}})
    registry = PackLoader(cfg).load()
    bus = AgentToolBus(cfg, registry)
    assert bus._effective_risk_tier("mcp__my_mcp__search_events", {}) == RiskTier.LOCAL_READ


def test_html_report_citation_anchors_and_md_mitre_pipe_escaping(
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """FIND-P5-03 & FIND-P5-05: Linked HTML anchors (deduplicated) + escaped MD MITRE pipes."""
    log_path = tmp_path / "events.jsonl"
    log_path.write_text(
        json.dumps(
            {
                "timestamp": "2026-01-01T12:00:00Z",
                "host": "srv-1",
                "message": "Suspicious cmd.exe execution",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    ing = IngestionService().ingest_file(case_handle, log_path)
    ev = case_handle.timeline.query_effective_events(case_handle.case.id, limit=1)[0]

    finding = case_handle.repo.create_finding(
        Finding(
            case_id=case_handle.case.id,
            title="Test Finding",
            summary="Verified event",
            status=FindingStatus.OPEN,
            mitre_techniques=["T1059.001"],
        )
    )
    case_handle.repo.add_finding_citation(
        FindingCitation(
            finding_id=finding.id,
            target_type=CitationTargetType.EVENT,
            target_id=ev.event_id,
            excerpt="cmd.exe",
        )
    )
    case_handle.repo.add_finding_citation(
        FindingCitation(
            finding_id=finding.id,
            target_type=CitationTargetType.ARTIFACT,
            target_id=ing.artifact.id,
            excerpt="raw log",
        )
    )
    # Second finding citing the SAME event must NOT produce duplicate `<tr id="evt-001">`.
    f2 = case_handle.repo.create_finding(
        Finding(
            case_id=case_handle.case.id,
            title="Second Finding",
            status=FindingStatus.OPEN,
        )
    )
    case_handle.repo.add_finding_citation(
        FindingCitation(
            finding_id=f2.id,
            target_type=CitationTargetType.EVENT,
            target_id=ev.event_id,
        )
    )
    case_handle.repo.confirm_finding(finding.id, case_handle.timeline)

    class _FakeMitre:
        def get(self, tid: str) -> MitreTechnique | None:
            if tid == "T1059.001":
                return MitreTechnique(
                    attack_id="T1059.001",
                    kind="technique",
                    name="PowerShell | Script Engine",
                    tactics=["execution | persist"],
                    platforms=["Windows"],
                )
            return None

    findings, cits, evs, arts, broken = _collect_citation_bundle(case_handle)
    entities = case_handle.repo.list_entities(case_handle.case.id)

    html_out = render_report_html(
        title="Anchor Test",
        handle=case_handle,
        findings=findings,
        citations_by_finding=cits,
        events_by_id=evs,
        artifacts_by_id=arts,
        entities=entities,
        broken_ids=broken,
        audit_head_seq=1,
        audit_head_hash="abc",
        defang_iocs=True,
        mitre_index=_FakeMitre(),  # type: ignore[arg-type]
    )
    assert '<a href="#evt-001"><code>[EVT-001]</code></a>' in html_out
    assert html_out.count('<tr id="evt-001">') == 1
    assert '<a href="#art-001"><code>[ART-001]</code></a>' in html_out
    assert '<tr id="art-001">' in html_out

    md_out = render_report_markdown(
        title="Pipe Test",
        handle=case_handle,
        findings=findings,
        citations_by_finding=cits,
        events_by_id=evs,
        artifacts_by_id=arts,
        entities=entities,
        broken_ids=broken,
        audit_head_seq=1,
        audit_head_hash="abc",
        defang_iocs=True,
        mitre_index=_FakeMitre(),  # type: ignore[arg-type]
    )
    assert r"PowerShell \| Script Engine" in md_out
    assert r"execution \| persist" in md_out


def test_http_mcp_gate_a_denial_writes_audit_entry(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    """FIND-P5-07: HTTP MCP Gate A denial appends `policy_denied` without HTTP or secret calls."""
    from pivot_ir.core.case_manager import CaseManager

    srv = MCPServerConfig(
        name="ext-ti",
        transport="http",
        url="https://ti.example.com/mcp",
        api_key_secret="ext_ti_key",
        default_risk_tier=RiskTier.EXTERNAL_OSINT,
    )
    cfg = tmp_config.model_copy(update={"mcp_servers": {"ext-ti": srv}})
    mgr = CaseManager(cfg)
    mcp_mgr = MCPClientManager(cfg)

    # Case 1: offline_only=True
    with mgr.init_case("Offline MCP Case", cases_dir=tmp_path / "cases1", offline_only=True) as h1:
        with patch.object(mcp_mgr, "_open_session") as mock_open:
            with pytest.raises(PolicyDeniedError):
                mcp_mgr.call_tool(h1, "mcp__ext_ti__lookup", {"ip": "1.2.3.4"})
            mock_open.assert_not_called()
        entries = h1.repo.list_audit_entries(h1.case.id)
        assert entries[-1].action_type == "policy_denied"
        manifest = load_case_manifest(h1.case_dir)
        assert manifest.audit_head_seq == entries[-1].seq
        assert h1.audit.verify_chain(h1.case.id).valid is True

    # Case 2: TLP:RED (online)
    with mgr.init_case(
        "Red MCP Case",
        cases_dir=tmp_path / "cases2",
        tlp_level=TLPLevel.RED,
        offline_only=False,
    ) as h2:
        with patch.object(mcp_mgr, "_open_session") as mock_open:
            with pytest.raises(PolicyDeniedError):
                mcp_mgr.call_tool(h2, "mcp__ext_ti__lookup", {"ip": "1.2.3.4"})
            mock_open.assert_not_called()
        entries = h2.repo.list_audit_entries(h2.case.id)
        assert entries[-1].action_type == "policy_denied"
        assert h2.audit.verify_chain(h2.case.id).valid is True


def test_atomic_write_bytes_preserves_0600_mode(tmp_path: Path) -> None:
    """FIND-P5-08: `atomic_write_bytes()` writes files with strict `0o600` owner-only mode."""
    target = tmp_path / "secret_report.md"
    atomic_write_bytes(target, b"# TLP:RED report\n")
    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode == 0o600


def test_import_stix_bundle_seals_first_and_supports_binary_stream(
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """FIND-P5-09: `import_stix_bundle()` seals into `artifacts/` and supports `BinaryIO`."""
    bundle = {
        "type": "bundle",
        "id": "bundle--11111111-1111-4111-8111-111111111111",
        "objects": [
            {
                "type": "ipv4-addr",
                "spec_version": "2.1",
                "id": "ipv4-addr--22222222-2222-4222-8222-222222222222",
                "value": "203.0.113.42",
            }
        ],
    }
    raw_bytes = json.dumps(bundle).encode("utf-8")

    # BinaryIO stream import
    res_stream = import_stix_bundle(
        case_handle,
        io.BytesIO(raw_bytes),
        original_name="uploaded.json",
    )
    assert res_stream.entities_imported == 1
    art = case_handle.repo.get_artifact(res_stream.artifact_id)
    assert art is not None
    assert (case_handle.case_dir / art.stored_relpath).exists()

    # Path import (verify sealed file exists and external path is not read via read_text)
    stix_path = tmp_path / "bundle2.json"
    bundle["objects"][0]["value"] = "198.51.100.99"  # type: ignore[index]
    stix_path.write_text(json.dumps(bundle), encoding="utf-8")
    orig_read_text = Path.read_text

    def _guarded_read_text(self: Path, *args: object, **kwargs: object) -> str:
        if self == stix_path:
            raise AssertionError("must not read external path via read_text")
        return orig_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    with patch.object(Path, "read_text", _guarded_read_text):
        res_path = import_stix_bundle(case_handle, stix_path)
    assert res_path.entities_imported == 1
    assert case_handle.audit.verify_chain(case_handle.case.id).valid is True
