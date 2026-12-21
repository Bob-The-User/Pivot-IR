"""Tests for offline SHA-256-pinned MITRE ATT&CK STIX lookup and `core__mitre_lookup`."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from pivot_ir.core.case_manager import CaseManager
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import MitreDataError
from pivot_ir.core.models import AgentRun, RiskTier, TLPLevel
from pivot_ir.integrations.mitre import MitreAttackIndex
from pivot_ir.packs.loader import PackLoader
from pivot_ir.runtime.engine import AgentToolBus


def test_mitre_bundled_snapshot_lookup_and_tamper_detection(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    index = MitreAttackIndex.load(tmp_config)
    assert len(index) >= 70

    ps = index.get("T1059.001")
    assert ps is not None
    assert "powershell" in ps.name.lower()

    tac = index.get("TA0002")
    assert tac is not None
    assert tac.kind == "tactic"

    kw_hits = index.search("powershell", tactic="TA0002", platform="Windows")
    assert any(h.attack_id == "T1059.001" for h in kw_hits)

    # Tampered copy fails SHA-256 verification
    tampered = tmp_path / "tampered.stix.json"
    pin = tmp_path / "tampered.stix.sha256"
    shutil.copy2(index.source_path, tampered)
    pin.write_text(f"{index.sha256}\n", encoding="utf-8")
    raw = tampered.read_bytes()
    tampered.write_bytes(raw[:-1] + b" ")
    with pytest.raises(MitreDataError, match="SHA-256 mismatch"):
        MitreAttackIndex.load(stix_path=tampered)

    # Symlink rejected
    link = tmp_path / "link.stix.json"
    link.symlink_to(index.source_path)
    with pytest.raises(MitreDataError, match="Symlink"):
        MitreAttackIndex.load(stix_path=link, expected_sha256=index.sha256)


def test_core_mitre_lookup_tool_works_in_agent_tool_bus(tmp_config: GlobalConfig) -> None:
    registry = PackLoader(tmp_config).load()
    bus = AgentToolBus(tmp_config, registry)
    agent_def = registry.agents["timeline-hunter"]
    assert "core__mitre_lookup" in agent_def.allowed_tools

    mgr = CaseManager(tmp_config)
    with mgr.init_case("MITRE Tool", tlp_level=TLPLevel.RED, offline_only=True) as handle:
        run = handle.repo.create_agent_run(
            AgentRun(case_id=handle.case.id, role="timeline-hunter", prompt="mitre")
        )
        out = bus.dispatch(
            handle=handle,
            run=run,
            agent_def=agent_def,
            effective_max_risk_tier=RiskTier.LOCAL_READ,
            tool_name="core__mitre_lookup",
            args={"query": "T1059.001"},
            depth=0,
            max_subagent_depth=1,
            actor_id="agent",
        )
        assert out["ok"] is True
        assert out["count"] >= 1
        assert out["results"][0]["attack_id"] == "T1059.001"
