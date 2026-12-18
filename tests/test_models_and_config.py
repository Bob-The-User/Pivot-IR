"""Tests for canonical models, timestamp/ID helpers, and GlobalConfig loading."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from pivot_ir.core.config import ensure_private_dir, load_global_config
from pivot_ir.core.errors import PivotIRError, SecretStoreError
from pivot_ir.core.models import (
    Approval,
    Case,
    CaseManifest,
    Edge,
    Finding,
    RiskTier,
    SQLHuntParamSpec,
    TLPLevel,
    format_utc_iso,
    new_case_id,
    new_prefixed_id,
    parse_utc_iso,
)


def test_utc_timestamp_helpers() -> None:
    """All timestamps normalize to canonical UTC microsecond ISO-8601 (`Z`)."""
    plus_two = timezone(timedelta(hours=2))
    dt = datetime(2026, 5, 1, 14, 30, 0, 123, tzinfo=plus_two)
    iso = format_utc_iso(dt)
    assert iso == "2026-05-01T12:30:00.000123Z"
    parsed = parse_utc_iso(iso)
    assert parsed.tzinfo == UTC
    assert parsed == datetime(2026, 5, 1, 12, 30, 0, 123, tzinfo=UTC)


def test_id_builders() -> None:
    """Verify prefixed UUID hex IDs and portable slug-safe case IDs."""
    art_id = new_prefixed_id("art")
    assert art_id.startswith("art_")
    assert len(art_id) == 4 + 32

    cid = new_case_id("APT 29 / Lateral Movement!")
    assert cid.startswith("case_apt-29-lateral-movement_")
    assert len(cid.rsplit("_", 1)[1]) == 8


def test_model_validators() -> None:
    """Verify strict Pydantic validators on Edge, Approval, Finding, and extra='forbid'."""
    with pytest.raises(ValidationError):
        Edge(
            case_id="c1",
            source_entity_id="e1",
            relation_type="connected_to",
            target_entity_id="e2",
        )

    with pytest.raises(ValidationError):
        Approval(
            case_id="c1",
            agent_run_id="run_1",
            pipeline_run_id="pip_1",
            tool_name="triage",
            risk_tier=RiskTier.LOCAL_SANDBOX,
        )

    valid_approval = Approval(
        case_id="c1",
        pipeline_run_id="pip_1",
        tool_name="triage",
        risk_tier=RiskTier.LOCAL_SANDBOX,
    )
    assert valid_approval.pipeline_run_id == "pip_1"

    with pytest.raises(ValidationError):
        Finding(case_id="c1", title="Bad confidence", confidence=1.5)


def test_load_global_config_and_private_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `pivot.yaml`, env overrides, symlink rejection, and 0700 dir enforcement."""
    cfg_dir = tmp_path / "cfg"
    cfg_dir.mkdir(mode=0o700)
    yaml_path = cfg_dir / "pivot.yaml"
    yaml_path.write_text(
        "default_tlp: RED\ndefault_offline_only: true\nmax_artifact_bytes: 1024\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("PIVOT_CONFIG_DIR", str(cfg_dir))
    monkeypatch.setenv("PIVOT_CASES_DIR", str(tmp_path / "custom_cases"))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "xdg_rt"))

    cfg = load_global_config()
    assert cfg.default_tlp == TLPLevel.RED
    assert cfg.default_offline_only is True
    assert cfg.max_artifact_bytes == 1024
    assert cfg.cases_dir == tmp_path / "custom_cases"
    assert cfg.runtime_dir == tmp_path / "xdg_rt" / "pivot-ir"

    symlink_cfg = tmp_path / "link.yaml"
    symlink_cfg.symlink_to(yaml_path)
    with pytest.raises(PivotIRError):
        load_global_config(symlink_cfg)

    insecure_dir = tmp_path / "insecure_dir"
    insecure_dir.mkdir(mode=0o755)
    os.chmod(insecure_dir, 0o755)  # noqa: S103 - intentional insecure mode test
    with pytest.raises(SecretStoreError):
        ensure_private_dir(insecure_dir)


def test_case_id_and_hunt_param_validators() -> None:
    """Verify FIND-P1-04 strict case_id regex and SQLHuntParamSpec name validation."""
    now = datetime(2026, 1, 1, tzinfo=UTC)
    for bad_id in ("../../evil", "CASE_1", "-leading", "has space", ""):
        with pytest.raises(ValidationError):
            Case(id=bad_id, name="Evil")
        with pytest.raises(ValidationError):
            CaseManifest(
                case_id=bad_id,
                name="Evil",
                audit_head_hash="a" * 64,
                created_at=now,
                updated_at=now,
            )

    assert Case(id="case_ok-1", name="Valid").id == "case_ok-1"
    with pytest.raises(ValidationError):
        SQLHuntParamSpec(name="bad-param")
    assert SQLHuntParamSpec(name="action_1").name == "action_1"
