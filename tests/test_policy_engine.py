"""Exhaustive tests for PolicyEngine matrix, HITL state machine, and anti-replay guards."""

from __future__ import annotations

import json
from typing import Any

import pytest
from typer.testing import CliRunner

from pivot_ir.cli.main import app
from pivot_ir.core.case_manager import CaseHandle, CaseManager
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import ApprovalRequiredError, PolicyDeniedError
from pivot_ir.core.models import (
    AgentRun,
    ApprovalStatus,
    Case,
    PipelineRun,
    PolicyDecision,
    RiskTier,
    TLPLevel,
)
from pivot_ir.policy.engine import PolicyEngine, PolicyRequest

ALL_TIERS = (
    RiskTier.LOCAL_READ,
    RiskTier.LOCAL_SANDBOX,
    RiskTier.INTERNAL_QUERY,
    RiskTier.EXTERNAL_OSINT,
    RiskTier.ACTIVE_COLLECTION,
    RiskTier.CONTAINMENT,
)
ALL_TLPS = (
    TLPLevel.RED,
    TLPLevel.AMBER_STRICT,
    TLPLevel.AMBER,
    TLPLevel.GREEN,
    TLPLevel.CLEAR,
)


def _expected_standard_decision(
    tier: RiskTier,
    tlp: TLPLevel,
    offline_only: bool,
) -> PolicyDecision:
    if offline_only:
        if tier == RiskTier.LOCAL_READ:
            return PolicyDecision.ALLOW
        if tier == RiskTier.LOCAL_SANDBOX:
            return PolicyDecision.HITL_APPROVAL
        return PolicyDecision.DENY

    if tier == RiskTier.LOCAL_READ:
        return PolicyDecision.ALLOW
    if tier == RiskTier.LOCAL_SANDBOX:
        return PolicyDecision.HITL_APPROVAL
    if tier == RiskTier.INTERNAL_QUERY:
        return PolicyDecision.HITL_APPROVAL if tlp == TLPLevel.RED else PolicyDecision.ALLOW
    if tier == RiskTier.EXTERNAL_OSINT:
        if tlp in {TLPLevel.RED, TLPLevel.AMBER_STRICT}:
            return PolicyDecision.DENY
        if tlp in {TLPLevel.AMBER, TLPLevel.GREEN}:
            return PolicyDecision.HITL_APPROVAL
        return PolicyDecision.ALLOW
    return PolicyDecision.HITL_APPROVAL


@pytest.mark.parametrize("tier", ALL_TIERS)
@pytest.mark.parametrize("tlp", ALL_TLPS)
@pytest.mark.parametrize("offline_only", [False, True])
def test_policy_matrix_60_combinations(
    tier: RiskTier,
    tlp: TLPLevel,
    offline_only: bool,
) -> None:
    """Verify every `(6 risk_tier x 5 TLP x 2 offline_only)` cell matches Section 4.1."""
    engine = PolicyEngine()
    case = Case(id="case_matrix_1", name="Matrix", tlp_level=tlp, offline_only=offline_only)
    req = PolicyRequest(tool_name="test__tool", risk_tier=tier)
    ev = engine.evaluate(case, req)
    assert ev.decision == _expected_standard_decision(tier, tlp, offline_only)
    assert ev.effective_risk_tier == tier


@pytest.mark.parametrize("tlp", ALL_TLPS)
@pytest.mark.parametrize("offline_only", [False, True])
def test_policy_unclassified_upload_cloud_llm_and_overrides(
    tlp: TLPLevel,
    offline_only: bool,
) -> None:
    """Verify pre-gates: unclassified fail-closed, upload guard, cloud LLM, hash-only OSINT."""
    engine = PolicyEngine()

    # Unclassified risk_tier=None defaults to external_osint
    case_default = Case(id="case_pre_1", name="Pre", tlp_level=tlp, offline_only=offline_only)
    unclass = engine.evaluate(case_default, PolicyRequest(tool_name="mcp__unknown", risk_tier=None))
    assert unclass.effective_risk_tier == RiskTier.EXTERNAL_OSINT
    assert unclass.decision == _expected_standard_decision(
        RiskTier.EXTERNAL_OSINT, tlp, offline_only
    )

    # Raw artifact uploads hard-DENY by default
    upload_default = engine.evaluate(
        case_default,
        PolicyRequest(
            tool_name="osint__upload",
            risk_tier=RiskTier.EXTERNAL_OSINT,
            uploads_raw_artifact=True,
        ),
    )
    assert upload_default.decision == PolicyDecision.DENY

    # With allow_external_uploads=True: still DENY on offline/RED/AMBER+STRICT, HITL elsewhere
    case_upload_on = case_default.model_copy(
        update={"settings": {"allow_external_uploads": True}}
    )
    upload_on = engine.evaluate(
        case_upload_on,
        PolicyRequest(
            tool_name="osint__upload",
            risk_tier=RiskTier.EXTERNAL_OSINT,
            uploads_raw_artifact=True,
        ),
    )
    if offline_only or tlp in {TLPLevel.RED, TLPLevel.AMBER_STRICT}:
        assert upload_on.decision == PolicyDecision.DENY
    else:
        assert upload_on.decision == PolicyDecision.HITL_APPROVAL
        assert upload_on.matched_rule == "upload_override_hitl"

    # Cloud LLM gate
    llm_default = engine.evaluate(
        case_default, PolicyRequest(tool_name="llm__chat", is_cloud_llm=True)
    )
    if offline_only:
        assert llm_default.decision == PolicyDecision.DENY
        assert llm_default.matched_rule == "offline_only_cloud_llm_deny"
    elif tlp == TLPLevel.RED:
        assert llm_default.decision == PolicyDecision.DENY
        assert llm_default.matched_rule == "tlp_red_cloud_llm_deny"
    else:
        assert llm_default.decision == PolicyDecision.ALLOW

    # Hash-only OSINT override on RED / AMBER+STRICT
    case_hash_on = case_default.model_copy(update={"settings": {"allow_hash_only_osint": True}})
    hash_ev = engine.evaluate(
        case_hash_on,
        PolicyRequest(
            tool_name="osint__vt_hash",
            risk_tier=RiskTier.EXTERNAL_OSINT,
            is_hash_only_osint=True,
        ),
    )
    if offline_only:
        assert hash_ev.decision == PolicyDecision.DENY
    elif tlp in {TLPLevel.RED, TLPLevel.AMBER_STRICT, TLPLevel.AMBER, TLPLevel.GREEN}:
        assert hash_ev.decision == PolicyDecision.HITL_APPROVAL
    else:
        assert hash_ev.decision == PolicyDecision.ALLOW


def test_cloud_llm_tlp_red_requires_both_override_and_sanitization() -> None:
    """TLP:RED cloud LLM allows ONLY when both override and sanitization_enabled are True."""
    engine = PolicyEngine()
    no_san = Case(
        id="case_llm_1",
        name="NoSan",
        tlp_level=TLPLevel.RED,
        sanitization_enabled=False,
        settings={"allow_tlp_red_cloud_llm": True},
    )
    assert (
        engine.evaluate(no_san, PolicyRequest(tool_name="llm", is_cloud_llm=True)).decision
        == PolicyDecision.DENY
    )

    with_san = no_san.model_copy(update={"sanitization_enabled": True})
    res = engine.evaluate(with_san, PolicyRequest(tool_name="llm", is_cloud_llm=True))
    assert res.decision == PolicyDecision.ALLOW
    assert res.matched_rule == "tlp_red_cloud_llm_sanitized_override"

    # Strict bool enforcement: string "true" must fail closed to DENY
    str_bool = with_san.model_copy(update={"settings": {"allow_tlp_red_cloud_llm": "true"}})
    assert (
        engine.evaluate(str_bool, PolicyRequest(tool_name="llm", is_cloud_llm=True)).decision
        == PolicyDecision.DENY
    )


def test_pack_and_case_hitl_overrides_on_amber_strict_and_clear() -> None:
    """Pack and per-case HITL settings tighten AMBER+STRICT internal_query and CLEAR osint."""
    engine = PolicyEngine()
    amber_strict = Case(
        id="case_as_1",
        name="AS",
        tlp_level=TLPLevel.AMBER_STRICT,
        settings={"require_hitl_internal_query": True},
    )
    ev1 = engine.evaluate(
        amber_strict,
        PolicyRequest(tool_name="siem__query", risk_tier=RiskTier.INTERNAL_QUERY),
    )
    assert ev1.decision == PolicyDecision.HITL_APPROVAL
    assert ev1.matched_rule == "internal_query_hitl_override"

    clear_case = Case(id="case_cl_1", name="Clear", tlp_level=TLPLevel.CLEAR)
    ev2 = engine.evaluate(
        clear_case,
        PolicyRequest(
            tool_name="osint__lookup",
            risk_tier=RiskTier.EXTERNAL_OSINT,
            pack_requires_hitl=True,
        ),
    )
    assert ev2.decision == PolicyDecision.HITL_APPROVAL
    assert ev2.matched_rule == "external_osint_clear_hitl_override"


def test_hitl_single_use_anti_replay_and_origin_binding(case_handle: CaseHandle) -> None:
    """Approvals are single-use and strictly bound to originating run, tool, schema, and args."""
    engine = PolicyEngine()
    req = PolicyRequest(
        tool_name="cli__strings",
        risk_tier=RiskTier.LOCAL_SANDBOX,
        proposed_args={"artifact_id": "art_1", "min_length": 4},
        tool_schema_hash="a" * 64,
    )

    with pytest.raises(ApprovalRequiredError) as exc_info:
        engine.enforce(case_handle, req)
    approval_id = exc_info.value.approval_id

    # Still pending -> ApprovalRequiredError
    with pytest.raises(ApprovalRequiredError):
        engine.enforce(case_handle, req, approval_id=approval_id)

    # Approve once
    decided = engine.approve(case_handle, approval_id, decided_by="alice")
    assert decided.status == ApprovalStatus.APPROVED

    # Re-deciding an already-decided approval fails closed
    with pytest.raises(PolicyDeniedError, match="already been decided"):
        engine.approve(case_handle, approval_id, decided_by="bob")
    with pytest.raises(PolicyDeniedError, match="already been decided"):
        engine.deny(case_handle, approval_id, decided_by="bob")
    with pytest.raises(PolicyDeniedError, match="pending"):
        case_handle.repo.decide_approval(
            approval_id, status=ApprovalStatus.PENDING, decided_by="bob"
        )

    # First consumption succeeds
    ok_res = engine.enforce(case_handle, req, approval_id=approval_id)
    assert ok_res.effective_args == {"artifact_id": "art_1", "min_length": 4}

    # Second consumption (replay) MUST be denied
    with pytest.raises(PolicyDeniedError, match="already been consumed"):
        engine.enforce(case_handle, req, approval_id=approval_id)

    # Bidirectional run-origin binding: pipeline_run approval cannot be used standalone
    pip_run = case_handle.repo.create_pipeline_run(
        PipelineRun(case_id=case_handle.case.id, pipeline_name="p1")
    )
    pip_req = req.model_copy(update={"pipeline_run_id": pip_run.id})
    with pytest.raises(ApprovalRequiredError) as pip_exc:
        engine.enforce(case_handle, pip_req)
    pip_apr = pip_exc.value.approval_id
    engine.approve(case_handle, pip_apr)
    with pytest.raises(PolicyDeniedError, match="run-origin mismatch"):
        engine.enforce(case_handle, req, approval_id=pip_apr)

    # Agent-run origin binding too
    ag_run = case_handle.repo.create_agent_run(
        AgentRun(case_id=case_handle.case.id, role="hunter")
    )
    ag_req = req.model_copy(update={"agent_run_id": ag_run.id})
    with pytest.raises(ApprovalRequiredError) as ag_exc:
        engine.enforce(case_handle, ag_req)
    ag_apr = ag_exc.value.approval_id
    engine.approve(case_handle, ag_apr)
    with pytest.raises(PolicyDeniedError, match="run-origin mismatch"):
        engine.enforce(case_handle, req, approval_id=ag_apr)


def test_hitl_schema_hash_and_arg_binding(case_handle: CaseHandle) -> None:
    """Modified `tool_schema_hash` or `proposed_args` invalidates an approved request."""
    engine = PolicyEngine()
    base_req = PolicyRequest(
        tool_name="cli__yara",
        risk_tier=RiskTier.LOCAL_SANDBOX,
        proposed_args={"artifact_id": "art_1", "rules_path": "rules/a.yar"},
        tool_schema_hash="1" * 64,
    )
    with pytest.raises(ApprovalRequiredError) as exc_info:
        engine.enforce(case_handle, base_req)
    apr_id = exc_info.value.approval_id
    engine.approve(case_handle, apr_id)

    # Schema hash rug-pull
    with pytest.raises(PolicyDeniedError, match="tool_schema_hash mismatch"):
        engine.enforce(
            case_handle,
            base_req.model_copy(update={"tool_schema_hash": "2" * 64}),
            approval_id=apr_id,
        )

    # Argument tampering
    with pytest.raises(PolicyDeniedError, match="argument mismatch"):
        engine.enforce(
            case_handle,
            base_req.model_copy(
                update={"proposed_args": {"artifact_id": "art_1", "rules_path": "rules/evil.yar"}}
            ),
            approval_id=apr_id,
        )


def test_cli_case_policy_and_approvals_commands(
    tmp_config: GlobalConfig,
    case_manager: CaseManager,
) -> None:
    """CLI `case policy` and `approvals list|approve|deny` work end-to-end."""
    with case_manager.init_case("CLI Policy Case", tlp_level=TLPLevel.RED) as handle:
        case_id = handle.case.id
        with pytest.raises(ApprovalRequiredError) as exc_info:
            PolicyEngine().enforce(
                handle,
                PolicyRequest(
                    tool_name="cli__strings",
                    risk_tier=RiskTier.LOCAL_SANDBOX,
                    proposed_args={"artifact_id": "art_x"},
                    tool_schema_hash="c" * 64,
                ),
            )
        apr_id = exc_info.value.approval_id

    runner = CliRunner()
    pol_res = runner.invoke(
        app,
        [
            "case",
            "policy",
            case_id,
            "--allow-hash-only-osint",
            "--cases-dir",
            str(tmp_config.cases_dir),
            "--json",
        ],
    )
    assert pol_res.exit_code == 0
    pol_data: dict[str, Any] = json.loads(pol_res.output)
    assert pol_data["policy"]["allow_hash_only_osint"] is True
    assert pol_data["updated"] is True

    # Invalid --args-json rejected
    bad_apr = runner.invoke(
        app,
        [
            "approvals",
            "approve",
            case_id,
            apr_id,
            "--args-json",
            "[1, 2, 3]",
            "--cases-dir",
            str(tmp_config.cases_dir),
        ],
    )
    assert bad_apr.exit_code == 1

    list_res = runner.invoke(
        app,
        [
            "approvals",
            "list",
            case_id,
            "--status",
            "pending",
            "--cases-dir",
            str(tmp_config.cases_dir),
            "--json",
        ],
    )
    assert list_res.exit_code == 0
    assert json.loads(list_res.output)[0]["id"] == apr_id

    ok_apr = runner.invoke(
        app,
        [
            "approvals",
            "approve",
            case_id,
            apr_id,
            "--by",
            "lead",
            "--cases-dir",
            str(tmp_config.cases_dir),
            "--json",
        ],
    )
    assert ok_apr.exit_code == 0
    assert json.loads(ok_apr.output)["status"] == "approved"
