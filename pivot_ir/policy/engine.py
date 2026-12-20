"""Deterministic FIRST TLP 2.0 x Risk-Tier x offline_only policy engine and HITL machine."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from typing import Any

from pydantic import Field

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.canonicalize import canonical_json
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.errors import ApprovalRequiredError, PolicyDeniedError
from pivot_ir.core.models import (
    Approval,
    ApprovalStatus,
    Case,
    CasePolicySettings,
    PolicyDecision,
    RiskTier,
    RunStatus,
    StrictModel,
    TLPLevel,
    utc_now,
)


class PolicyRequest(StrictModel):
    """Structured request describing a proposed tool, hunt, wrapper, or LLM action."""

    tool_name: str
    risk_tier: RiskTier | None = None
    uploads_raw_artifact: bool = False
    is_hash_only_osint: bool = False
    is_cloud_llm: bool = False
    pack_requires_hitl: bool = False
    proposed_args: dict[str, Any] = Field(default_factory=dict)
    tool_schema_hash: str = ""
    agent_run_id: str | None = None
    pipeline_run_id: str | None = None
    actor_id: str = "analyst"


class PolicyEvaluation(StrictModel):
    """Deterministic decision outcome produced by `PolicyEngine.evaluate()`."""

    decision: PolicyDecision
    effective_risk_tier: RiskTier
    tlp_level: TLPLevel
    offline_only: bool
    reason: str
    matched_rule: str


class PolicyEnforcementResult(StrictModel):
    """Outcome of `PolicyEngine.enforce()` after policy and approval verification."""

    evaluation: PolicyEvaluation
    approval: Approval | None = None
    effective_args: dict[str, Any] = Field(default_factory=dict)


class PolicyEngine:
    """Evaluates FIRST TLP 2.0 x Risk-Tier policy and enforces single-use HITL approvals."""

    def evaluate(self, case: Case, request: PolicyRequest) -> PolicyEvaluation:
        """Deterministically evaluate a proposed action without side effects."""
        settings = CasePolicySettings.from_case_settings(case.settings)
        tlp = case.tlp_level
        offline = case.offline_only
        effective_tier = (
            request.risk_tier if request.risk_tier is not None else RiskTier.EXTERNAL_OSINT
        )

        def _result(
            decision: PolicyDecision,
            matched_rule: str,
            reason: str,
        ) -> PolicyEvaluation:
            return PolicyEvaluation(
                decision=decision,
                effective_risk_tier=effective_tier,
                tlp_level=tlp,
                offline_only=offline,
                reason=reason,
                matched_rule=matched_rule,
            )

        # Gate 1: Third-party raw artifact upload guard (evaluated before cloud LLM gate)
        if request.uploads_raw_artifact:
            if offline:
                return _result(
                    PolicyDecision.DENY,
                    "offline_only_deny",
                    "External raw artifact uploads are prohibited while offline_only=True.",
                )
            if tlp in {TLPLevel.RED, TLPLevel.AMBER_STRICT}:
                return _result(
                    PolicyDecision.DENY,
                    "tlp_upload_deny",
                    f"External raw artifact uploads are hard-denied under TLP:{tlp.value}.",
                )
            if settings.allow_external_uploads:
                return _result(
                    PolicyDecision.HITL_APPROVAL,
                    "upload_override_hitl",
                    "Raw artifact upload override is enabled; individual HITL approval required.",
                )
            return _result(
                PolicyDecision.DENY,
                "upload_guard_deny",
                "External raw artifact uploads are blocked by default "
                "(set allow_external_uploads=True to degrade to HITL).",
            )

        # Gate 2: Outbound Cloud LLM routing gate
        if request.is_cloud_llm:
            if offline:
                return _result(
                    PolicyDecision.DENY,
                    "offline_only_cloud_llm_deny",
                    "Cloud LLM providers are prohibited while case offline_only=True.",
                )
            if tlp == TLPLevel.RED:
                if settings.allow_tlp_red_cloud_llm and case.sanitization_enabled:
                    return _result(
                        PolicyDecision.ALLOW,
                        "tlp_red_cloud_llm_sanitized_override",
                        "Cloud LLM allowed under TLP:RED via explicit override with sanitization.",
                    )
                return _result(
                    PolicyDecision.DENY,
                    "tlp_red_cloud_llm_deny",
                    "Cloud LLM providers are denied under TLP:RED unless "
                    "allow_tlp_red_cloud_llm=True and sanitization_enabled=True.",
                )
            return _result(
                PolicyDecision.ALLOW,
                "cloud_llm_allow",
                f"Cloud LLM provider permitted under TLP:{tlp.value}.",
            )

        # Gate 3: Air-gapped offline_only gate
        if offline:
            if effective_tier == RiskTier.LOCAL_READ:
                return _result(
                    PolicyDecision.ALLOW,
                    "offline_local_read_allow",
                    "local_read action permitted under offline_only=True.",
                )
            if effective_tier == RiskTier.LOCAL_SANDBOX:
                return _result(
                    PolicyDecision.HITL_APPROVAL,
                    "offline_local_sandbox_hitl",
                    "local_sandbox action requires HITL approval under offline_only=True.",
                )
            return _result(
                PolicyDecision.DENY,
                "offline_only_deny",
                f"Risk tier {effective_tier.value!r} is denied while case offline_only=True.",
            )

        # Gate 4: Standard FIRST TLP 2.0 x Risk-Tier matrix (offline_only == False)
        if effective_tier == RiskTier.LOCAL_READ:
            return _result(
                PolicyDecision.ALLOW,
                "local_read_allow",
                "local_read action permitted.",
            )

        if effective_tier == RiskTier.LOCAL_SANDBOX:
            return _result(
                PolicyDecision.HITL_APPROVAL,
                "local_sandbox_hitl",
                "local_sandbox execution requires human-in-the-loop approval.",
            )

        if effective_tier == RiskTier.INTERNAL_QUERY:
            if tlp == TLPLevel.RED:
                return _result(
                    PolicyDecision.HITL_APPROVAL,
                    "internal_query_tlp_red_hitl",
                    "internal_query requires HITL approval under TLP:RED.",
                )
            if tlp == TLPLevel.AMBER_STRICT and (
                request.pack_requires_hitl or settings.require_hitl_internal_query
            ):
                return _result(
                    PolicyDecision.HITL_APPROVAL,
                    "internal_query_hitl_override",
                    "internal_query requires HITL approval under TLP:AMBER+STRICT "
                    "due to pack or case setting.",
                )
            return _result(
                PolicyDecision.ALLOW,
                "internal_query_allow",
                f"internal_query permitted under TLP:{tlp.value}.",
            )

        if effective_tier == RiskTier.EXTERNAL_OSINT:
            if tlp in {TLPLevel.RED, TLPLevel.AMBER_STRICT}:
                if (
                    request.risk_tier is not None
                    and request.is_hash_only_osint
                    and settings.allow_hash_only_osint
                ):
                    return _result(
                        PolicyDecision.HITL_APPROVAL,
                        "hash_only_osint_override_hitl",
                        f"Hash-only OSINT lookup degraded to HITL under TLP:{tlp.value} "
                        "via allow_hash_only_osint=True.",
                    )
                return _result(
                    PolicyDecision.DENY,
                    "external_osint_tlp_deny",
                    f"external_osint is denied under org-only TLP:{tlp.value}.",
                )
            if tlp in {TLPLevel.AMBER, TLPLevel.GREEN}:
                return _result(
                    PolicyDecision.HITL_APPROVAL,
                    "external_osint_hitl",
                    f"external_osint requires HITL approval under TLP:{tlp.value}.",
                )
            if request.pack_requires_hitl or settings.require_hitl_clear_osint:
                return _result(
                    PolicyDecision.HITL_APPROVAL,
                    "external_osint_clear_hitl_override",
                    "external_osint requires HITL approval under TLP:CLEAR "
                    "due to pack or case setting.",
                )
            return _result(
                PolicyDecision.ALLOW,
                "external_osint_clear_allow",
                "external_osint permitted under TLP:CLEAR.",
            )

        if effective_tier == RiskTier.ACTIVE_COLLECTION:
            return _result(
                PolicyDecision.HITL_APPROVAL,
                "active_collection_hitl",
                "active_collection always requires human-in-the-loop approval.",
            )

        return _result(
            PolicyDecision.HITL_APPROVAL,
            "containment_hitl",
            "containment action always requires human-in-the-loop approval.",
        )

    def enforce(
        self,
        handle: CaseHandle,
        request: PolicyRequest,
        *,
        approval_id: str | None = None,
        validate_effective_args: Callable[[dict[str, Any]], None] | None = None,
    ) -> PolicyEnforcementResult:
        """Evaluate policy, audit the decision, and enforce single-use HITL approvals."""
        evaluation = self.evaluate(handle.case, request)
        case_id = handle.case.id

        if evaluation.decision == PolicyDecision.DENY:
            handle.audit.append(
                case_id,
                request.actor_id,
                "policy_denied",
                tool_name=request.tool_name,
                risk_tier=evaluation.effective_risk_tier,
                policy_decision=PolicyDecision.DENY,
                payload={
                    "matched_rule": evaluation.matched_rule,
                    "reason": evaluation.reason,
                    "tlp_level": evaluation.tlp_level.value,
                    "offline_only": evaluation.offline_only,
                    "tool_schema_hash": request.tool_schema_hash,
                },
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            raise PolicyDeniedError(evaluation.reason)

        if evaluation.decision == PolicyDecision.ALLOW:
            handle.audit.append(
                case_id,
                request.actor_id,
                "policy_allowed",
                tool_name=request.tool_name,
                risk_tier=evaluation.effective_risk_tier,
                policy_decision=PolicyDecision.ALLOW,
                payload={
                    "matched_rule": evaluation.matched_rule,
                    "reason": evaluation.reason,
                    "tlp_level": evaluation.tlp_level.value,
                    "offline_only": evaluation.offline_only,
                    "tool_schema_hash": request.tool_schema_hash,
                },
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            return PolicyEnforcementResult(
                evaluation=evaluation,
                approval=None,
                effective_args=dict(request.proposed_args),
            )

        # HITL_APPROVAL path
        if approval_id is None:
            approval = Approval(
                case_id=case_id,
                agent_run_id=request.agent_run_id,
                pipeline_run_id=request.pipeline_run_id,
                tool_name=request.tool_name,
                tool_schema_hash=request.tool_schema_hash,
                risk_tier=evaluation.effective_risk_tier,
                proposed_args=dict(request.proposed_args),
                policy_reason=evaluation.reason,
                status=ApprovalStatus.PENDING,
            )
            approval = handle.repo.create_approval(approval)
            handle.audit.append(
                case_id,
                request.actor_id,
                "approval_requested",
                tool_name=request.tool_name,
                risk_tier=evaluation.effective_risk_tier,
                policy_decision=PolicyDecision.HITL_APPROVAL,
                payload={
                    "approval_id": approval.id,
                    "matched_rule": evaluation.matched_rule,
                    "reason": evaluation.reason,
                    "tool_schema_hash": request.tool_schema_hash,
                    "pipeline_run_id": request.pipeline_run_id,
                    "agent_run_id": request.agent_run_id,
                },
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            raise ApprovalRequiredError(
                f"HITL approval required for {request.tool_name!r} "
                f"(approval_id={approval.id}): {evaluation.reason}",
                approval_id=approval.id,
                approval=approval,
            )

        existing_approval = handle.repo.get_approval(approval_id)
        if existing_approval is None or existing_approval.case_id != case_id:
            raise PolicyDeniedError(f"Approval {approval_id!r} not found in case {case_id!r}.")
        approval = existing_approval

        if approval.status == ApprovalStatus.PENDING:
            raise ApprovalRequiredError(
                f"Approval {approval.id} is still pending analyst decision.",
                approval_id=approval.id,
                approval=approval,
            )

        if approval.status not in {ApprovalStatus.APPROVED, ApprovalStatus.EDITED}:
            raise PolicyDeniedError(
                f"Approval {approval.id} cannot authorize execution "
                f"(status={approval.status.value!r})."
            )

        if approval.tool_name != request.tool_name:
            raise PolicyDeniedError(
                f"Approval {approval.id} tool mismatch: expected {approval.tool_name!r}, "
                f"got {request.tool_name!r}."
            )

        if approval.risk_tier != evaluation.effective_risk_tier:
            raise PolicyDeniedError(
                f"Approval {approval.id} risk_tier mismatch: "
                f"expected {approval.risk_tier.value!r}, "
                f"got {evaluation.effective_risk_tier.value!r}."
            )

        if not secrets.compare_digest(approval.tool_schema_hash, request.tool_schema_hash):
            raise PolicyDeniedError(
                f"Approval {approval.id} tool_schema_hash mismatch "
                "(possible tool/wrapper rug-pull)."
            )

        if (
            approval.pipeline_run_id != request.pipeline_run_id
            or approval.agent_run_id != request.agent_run_id
        ):
            raise PolicyDeniedError(
                f"Approval {approval.id} run-origin mismatch "
                f"(expected pipeline_run_id={approval.pipeline_run_id!r}, "
                f"agent_run_id={approval.agent_run_id!r})."
            )

        proposed_canonical = canonical_json(request.proposed_args)
        approved_proposed_canonical = canonical_json(approval.proposed_args)

        if approval.status == ApprovalStatus.APPROVED:
            if proposed_canonical != approved_proposed_canonical:
                raise PolicyDeniedError(
                    f"Approval {approval.id} argument mismatch against approved proposed_args."
                )
            effective_args = dict(approval.proposed_args)
        else:
            if approval.edited_args is None:
                raise PolicyDeniedError(
                    f"Approval {approval.id} has status 'edited' but missing edited_args."
                )
            approved_edited_canonical = canonical_json(approval.edited_args)
            if proposed_canonical not in {approved_proposed_canonical, approved_edited_canonical}:
                raise PolicyDeniedError(
                    f"Approval {approval.id} argument mismatch against edited approval."
                )
            effective_args = dict(approval.edited_args)

        if validate_effective_args is not None:
            validate_effective_args(dict(effective_args))

        # Serialized single-use anti-replay check + insert inside one SQLite BEGIN IMMEDIATE tx.
        handle.audit.consume_approval_once(
            case_id,
            request.actor_id,
            approval.id,
            tool_name=request.tool_name,
            risk_tier=evaluation.effective_risk_tier,
            payload={
                "approval_id": approval.id,
                "status": approval.status.value,
                "tool_schema_hash": request.tool_schema_hash,
                "pipeline_run_id": request.pipeline_run_id,
                "agent_run_id": request.agent_run_id,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)
        return PolicyEnforcementResult(
            evaluation=evaluation,
            approval=approval,
            effective_args=effective_args,
        )

    def approve(
        self,
        handle: CaseHandle,
        approval_id: str,
        *,
        decided_by: str = "analyst",
        edited_args: dict[str, Any] | None = None,
    ) -> Approval:
        """Approve a pending HITL request (optionally replacing args with `edited_args`)."""
        existing = handle.repo.get_approval(approval_id)
        if existing is None or existing.case_id != handle.case.id:
            raise PolicyDeniedError(
                f"Approval {approval_id!r} not found in case {handle.case.id!r}."
            )
        new_status = ApprovalStatus.EDITED if edited_args is not None else ApprovalStatus.APPROVED
        decided = handle.repo.decide_approval(
            approval_id,
            status=new_status,
            decided_by=decided_by,
            edited_args=dict(edited_args) if edited_args is not None else None,
        )
        handle.audit.append(
            handle.case.id,
            decided_by,
            "approval_decided",
            tool_name=decided.tool_name,
            risk_tier=decided.risk_tier,
            policy_decision=PolicyDecision.ALLOW,
            payload={
                "approval_id": decided.id,
                "status": decided.status.value,
                "edited": edited_args is not None,
                "pipeline_run_id": decided.pipeline_run_id,
                "agent_run_id": decided.agent_run_id,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)
        return decided

    def deny(
        self,
        handle: CaseHandle,
        approval_id: str,
        *,
        decided_by: str = "analyst",
        reason: str = "",
    ) -> Approval:
        """Deny a pending HITL request and cancel any awaiting linked pipeline run."""
        existing = handle.repo.get_approval(approval_id)
        if existing is None or existing.case_id != handle.case.id:
            raise PolicyDeniedError(
                f"Approval {approval_id!r} not found in case {handle.case.id!r}."
            )
        decided = handle.repo.decide_approval(
            approval_id,
            status=ApprovalStatus.DENIED,
            decided_by=decided_by,
        )
        handle.audit.append(
            handle.case.id,
            decided_by,
            "approval_decided",
            tool_name=decided.tool_name,
            risk_tier=decided.risk_tier,
            policy_decision=PolicyDecision.DENY,
            payload={
                "approval_id": decided.id,
                "status": decided.status.value,
                "reason": reason,
                "pipeline_run_id": decided.pipeline_run_id,
                "agent_run_id": decided.agent_run_id,
            },
        )
        if decided.pipeline_run_id is not None:
            run = handle.repo.get_pipeline_run(decided.pipeline_run_id)
            if run is not None and run.status == RunStatus.AWAITING_APPROVAL:
                handle.repo.update_pipeline_run(
                    run.id,
                    status=RunStatus.CANCELLED,
                    ended_at=utc_now(),
                )
                handle.audit.append(
                    handle.case.id,
                    decided_by,
                    "pipeline_run_cancelled",
                    payload={
                        "pipeline_run_id": run.id,
                        "approval_id": decided.id,
                        "reason": reason or "linked_approval_denied",
                    },
                )
            for agent_run in handle.repo.list_agent_runs(
                handle.case.id,
                status=RunStatus.AWAITING_APPROVAL,
            ):
                checkpoint = agent_run.token_usage.get("checkpoint")
                if (
                    isinstance(checkpoint, dict)
                    and checkpoint.get("pending_pipeline_run_id") == decided.pipeline_run_id
                ):
                    handle.repo.update_agent_run(
                        agent_run.id,
                        status=RunStatus.CANCELLED,
                        ended_at=utc_now(),
                    )
                    handle.audit.append(
                        handle.case.id,
                        decided_by,
                        "agent_run_cancelled",
                        payload={
                            "agent_run_id": agent_run.id,
                            "pipeline_run_id": decided.pipeline_run_id,
                            "approval_id": decided.id,
                            "reason": reason or "linked_approval_denied",
                        },
                    )
        if decided.agent_run_id is not None:
            linked_agent_run = handle.repo.get_agent_run(decided.agent_run_id)
            if (
                linked_agent_run is not None
                and linked_agent_run.status == RunStatus.AWAITING_APPROVAL
            ):
                handle.repo.update_agent_run(
                    linked_agent_run.id,
                    status=RunStatus.CANCELLED,
                    ended_at=utc_now(),
                )
                handle.audit.append(
                    handle.case.id,
                    decided_by,
                    "agent_run_cancelled",
                    payload={
                        "agent_run_id": linked_agent_run.id,
                        "approval_id": decided.id,
                        "reason": reason or "linked_approval_denied",
                    },
                )
        handle.manifest = load_case_manifest(handle.case_dir)
        return decided
