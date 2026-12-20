"""Tests for quarantined workflow crystallization, anti-poisoning, and promotion."""

from __future__ import annotations

import hashlib
import json

import pytest
import yaml
from typer.testing import CliRunner

from pivot_ir.cli.main import app
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import CrystallizationError
from pivot_ir.core.models import (
    PolicyDecision,
    Proposal,
    ProposalKind,
    ProposalStatus,
    RiskTier,
)
from pivot_ir.crystallize.analyzer import TraceAnalyzer
from pivot_ir.crystallize.promoter import ProposalPromoter
from pivot_ir.crystallize.validator import DefaultProposalValidator
from pivot_ir.packs.loader import PackLoader


def _make_poisoned_proposal(
    case_id: str,
    *,
    kind: ProposalKind,
    name: str,
    content_yaml: str,
    declared_risk_tier: RiskTier = RiskTier.LOCAL_READ,
    override_sha: str | None = None,
) -> Proposal:
    sha = override_sha or hashlib.sha256(content_yaml.encode("utf-8")).hexdigest()
    return Proposal(
        case_id=case_id,
        kind=kind,
        name=name,
        description="Tampered imported proposal",
        content_yaml=content_yaml,
        content_sha256=sha,
        declared_risk_tier=declared_risk_tier,
        status=ProposalStatus.VALIDATED,  # attacker-smuggled status!
    )


def test_validator_blocks_yaml_billion_laughs_bomb() -> None:
    """Bounded YAML SafeLoader rejects exponential anchor expansion bombs cleanly."""
    bomb = "\n".join(
        [
            'a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]',
            "b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]",
            "c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]",
            "d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]",
            "e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]",
        ]
    )
    prop = _make_poisoned_proposal(
        "case_test_1",
        kind=ProposalKind.YAML_PIPELINE,
        name="bomb_pipe",
        content_yaml=bomb,
        declared_risk_tier=RiskTier.LOCAL_SANDBOX,
    )
    report = DefaultProposalValidator().validate(prop)
    assert report.valid is False
    assert any(i.code == "yaml_parse_error" for i in report.issues)


@pytest.mark.parametrize(
    ("kind", "name", "content", "tier", "override_sha"),
    [
        (
            ProposalKind.SQL_HUNT,
            "sqli_copy",
            yaml.safe_dump(
                {
                    "name": "sqli_copy",
                    "sql": "COPY events TO '/tmp/exfil.csv'",
                }
            ),
            RiskTier.LOCAL_READ,
            None,
        ),
        (
            ProposalKind.CLI_WRAPPER,
            "evil_bin",
            yaml.safe_dump(
                {
                    "name": "evil_bin",
                    "binary": "../evil",
                    "args": [],
                }
            ),
            RiskTier.LOCAL_SANDBOX,
            None,
        ),
        (
            ProposalKind.SQL_HUNT,
            "bad_sha",
            yaml.safe_dump(
                {
                    "name": "bad_sha",
                    "sql": "SELECT event_id FROM effective_events LIMIT 1",
                }
            ),
            RiskTier.LOCAL_READ,
            "0" * 64,
        ),
        (
            ProposalKind.CLI_WRAPPER,
            "understated",
            yaml.safe_dump(
                {
                    "name": "understated",
                    "binary": "strings",
                    "risk_tier": "local_sandbox",
                    "args": [],
                }
            ),
            RiskTier.LOCAL_READ,
            None,
        ),
        (
            ProposalKind.YAML_PIPELINE,
            "bad_ref",
            yaml.safe_dump(
                {
                    "name": "bad_ref",
                    "steps": [{"id": "s1", "kind": "cli_wrapper", "wrapper": "nonexistent_wrap"}],
                }
            ),
            RiskTier.LOCAL_SANDBOX,
            None,
        ),
    ],
)
def test_promoter_rejects_all_poisoned_validated_proposals(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
    kind: ProposalKind,
    name: str,
    content: str,
    tier: RiskTier,
    override_sha: str | None,
) -> None:
    """`promote()` MUST re-validate raw YAML even when cached status=='validated'."""
    prop = _make_poisoned_proposal(
        case_handle.case.id,
        kind=kind,
        name=name,
        content_yaml=content,
        declared_risk_tier=tier,
        override_sha=override_sha,
    )
    case_handle.repo.create_proposal(prop)
    promoter = ProposalPromoter(tmp_config)

    with pytest.raises(CrystallizationError):
        promoter.promote(case_handle, prop.id, target_pack_name="crystallized")

    updated = case_handle.repo.get_proposal(prop.id)
    assert updated is not None
    assert updated.status == ProposalStatus.VALIDATION_FAILED
    assert not (tmp_config.config_dir / "packs" / "crystallized").exists()


def test_python_bridge_rejected_by_validator_and_sqlite(
    case_handle: CaseHandle,
) -> None:
    """`python_bridge` proposals are rejected by both DefaultProposalValidator and SQLite."""
    import sqlite3

    prop = _make_poisoned_proposal(
        case_handle.case.id,
        kind=ProposalKind.PYTHON_BRIDGE,
        name="py_plugin",
        content_yaml="print('pwn')",
        declared_risk_tier=RiskTier.LOCAL_SANDBOX,
    )
    report = DefaultProposalValidator().validate(prop)
    assert report.valid is False
    assert any(i.code == "python_bridge_reserved_v02" for i in report.issues)
    with pytest.raises(sqlite3.IntegrityError):
        case_handle.repo.create_proposal(prop)


def test_promoter_refuses_core_pack_target(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
) -> None:
    """Promoting into reserved built-in pack 'core' is hard-blocked."""
    content = yaml.safe_dump(
        {
            "name": "safe_hunt",
            "sql": "SELECT event_id FROM effective_events LIMIT 5",
        }
    )
    prop = TraceAnalyzer().stage_proposal(
        case_handle,
        kind=ProposalKind.SQL_HUNT,
        name="safe_hunt",
        description="safe",
        content_yaml=content,
        declared_risk_tier=RiskTier.LOCAL_READ,
    )
    with pytest.raises(CrystallizationError, match="core"):
        ProposalPromoter(tmp_config).promote(case_handle, prop.id, target_pack_name="core")


def test_trace_analyzer_promote_and_pack_loader_end_to_end(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
) -> None:
    """Analyze repeated SQL queries -> stage -> diff -> promote -> PackLoader loads cleanly."""
    repeated_sql = (
        f"SELECT event_id, summary FROM effective_events "
        f"WHERE case_id = '{case_handle.case.id}' ORDER BY effective_timestamp_utc LIMIT 20"
    )
    for _ in range(2):
        case_handle.audit.append(
            case_handle.case.id,
            "agent",
            "sql_hunt_executed",
            tool_name="core__query_events",
            risk_tier=RiskTier.LOCAL_READ,
            policy_decision=PolicyDecision.ALLOW,
            payload={"sql": repeated_sql},
        )

    analyzer = TraceAnalyzer()
    staged = analyzer.analyze(case_handle)
    assert len(staged) == 1
    prop = staged[0]
    assert prop.kind == ProposalKind.SQL_HUNT
    assert "$case_id" in prop.content_yaml
    assert prop.status == ProposalStatus.VALIDATED

    # Idempotent re-analysis produces zero duplicates
    assert analyzer.analyze(case_handle) == []

    promoter = ProposalPromoter(tmp_config)
    diff = promoter.diff(case_handle, prop.id, target_pack_name="crystallized")
    assert diff.validation_report.valid is True
    assert diff.unified_diff != ""

    promoted = promoter.promote(case_handle, prop.id, target_pack_name="crystallized")
    assert promoted.proposal.status == ProposalStatus.PROMOTED
    assert (promoted.pack_dir / "pack.yaml").is_file()

    # PackLoader verifies SHA-256 manifest and attributes source_pack accurately
    registry = PackLoader(tmp_config).load()
    assert prop.name in registry.hunts
    assert registry.hunt_sources[prop.name] == "crystallized"

    # Also test promoting a mapping_normalizer via CLI inspect attribution
    norm_yaml = yaml.safe_dump(
        {
            "name": "custom_norm",
            "input_format": "jsonl",
            "source_type": "custom_log",
            "timestamp": {"field": "ts"},
        }
    )
    norm_prop = analyzer.stage_proposal(
        case_handle,
        kind=ProposalKind.MAPPING_NORMALIZER,
        name="custom_norm",
        description="Custom JSONL log normalizer",
        content_yaml=norm_yaml,
        declared_risk_tier=RiskTier.LOCAL_READ,
    )
    cli = CliRunner()
    promote_cli = cli.invoke(
        app,
        [
            "proposals",
            "promote",
            case_handle.case.id,
            norm_prop.id,
            "--pack",
            "crystallized",
            "--cases-dir",
            str(tmp_config.cases_dir),
            "--json",
        ],
    )
    assert promote_cli.exit_code == 0, promote_cli.output
    inspect_res = cli.invoke(app, ["packs", "inspect", "crystallized", "--json"])
    assert inspect_res.exit_code == 0
    inspect_data = json.loads(inspect_res.output)
    assert prop.name in inspect_data["hunts"]
    assert "custom_norm" in inspect_data["normalizers"]


def test_validator_and_promoter_reject_raw_non_yaml_sql_hunt(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
) -> None:
    """Raw non-YAML SQL strings cannot pass validation or brick PackLoader on promotion."""
    raw_sql = "SELECT event_id FROM effective_events LIMIT 1"
    prop = _make_poisoned_proposal(
        case_handle.case.id,
        kind=ProposalKind.SQL_HUNT,
        name="raw_sql_hunt",
        content_yaml=raw_sql,
        declared_risk_tier=RiskTier.LOCAL_READ,
    )
    report = DefaultProposalValidator().validate(prop)
    assert report.valid is False
    assert any(i.code == "invalid_yaml_mapping" for i in report.issues)

    case_handle.repo.create_proposal(prop)
    with pytest.raises(CrystallizationError, match="invalid_yaml_mapping"):
        ProposalPromoter(tmp_config).promote(
            case_handle, prop.id, target_pack_name="crystallized"
        )
    assert not (tmp_config.config_dir / "packs" / "crystallized").exists()

