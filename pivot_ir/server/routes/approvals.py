"""Persistent HITL approval queue listing, approve/edit, and deny routes."""

from __future__ import annotations

import anyio
from fastapi import APIRouter, Depends, Query

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.errors import CaseNotFoundError
from pivot_ir.core.models import Approval, ApprovalStatus
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import ServerState, get_state, require_actor
from pivot_ir.server.schemas import ApprovalDecisionRequest, ApprovalListResponse

router = APIRouter(prefix="/api/v1/cases/{case_id}/approvals", tags=["approvals"])


@router.get("", response_model=ApprovalListResponse)
async def list_approvals(
    case_id: str,
    status: ApprovalStatus | None = Query(default=None),  # noqa: B008
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> ApprovalListResponse:
    """List HITL approvals (with rehydrated real args ready for human review)."""
    state.permissions.authorize(actor, "approval:read", case_id=case_id)

    def _op() -> ApprovalListResponse:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            approvals = entry.handle.repo.list_approvals(entry.case_id, status=status)
        return ApprovalListResponse(case_id=entry.case_id, approvals=approvals)

    return await anyio.to_thread.run_sync(_op)


@router.post("/{approval_id}/approve", response_model=Approval)
async def approve_request(
    case_id: str,
    approval_id: str,
    payload: ApprovalDecisionRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> Approval:
    """Approve (or approve with `edited_args`) a pending HITL approval request."""
    state.permissions.authorize(actor, "approval:decide", case_id=case_id)
    decided_by = payload.decided_by or actor.actor_id

    def _op() -> Approval:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            existing = entry.handle.repo.get_approval(approval_id)
            if existing is None or existing.case_id != entry.case_id:
                raise CaseNotFoundError(
                    f"Approval {approval_id!r} not found in case {entry.case_id!r}."
                )
            new_status = (
                ApprovalStatus.EDITED
                if payload.edited_args is not None
                else ApprovalStatus.APPROVED
            )
            updated = entry.handle.repo.decide_approval(
                approval_id,
                status=new_status,
                decided_by=decided_by,
                edited_args=payload.edited_args,
            )
            entry.handle.audit.append(
                entry.case_id,
                decided_by,
                "approval_decided",
                tool_name=updated.tool_name,
                risk_tier=updated.risk_tier,
                payload={
                    "approval_id": updated.id,
                    "status": updated.status.value,
                    "edited": payload.edited_args is not None,
                },
            )
            entry.handle.manifest = load_case_manifest(entry.handle.case_dir)
        state.broker.publish(
            entry.case_id,
            "approval_updated",
            {
                "approval_id": updated.id,
                "status": updated.status.value,
                "decided_by": decided_by,
            },
        )
        return updated

    return await anyio.to_thread.run_sync(_op)


@router.post("/{approval_id}/deny", response_model=Approval)
async def deny_request(
    case_id: str,
    approval_id: str,
    payload: ApprovalDecisionRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> Approval:
    """Deny a pending HITL approval request and append an immutable audit entry."""
    state.permissions.authorize(actor, "approval:decide", case_id=case_id)
    decided_by = payload.decided_by or actor.actor_id

    def _op() -> Approval:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            existing = entry.handle.repo.get_approval(approval_id)
            if existing is None or existing.case_id != entry.case_id:
                raise CaseNotFoundError(
                    f"Approval {approval_id!r} not found in case {entry.case_id!r}."
                )
            updated = entry.handle.repo.decide_approval(
                approval_id,
                status=ApprovalStatus.DENIED,
                decided_by=decided_by,
            )
            entry.handle.audit.append(
                entry.case_id,
                decided_by,
                "approval_decided",
                tool_name=updated.tool_name,
                risk_tier=updated.risk_tier,
                payload={
                    "approval_id": updated.id,
                    "status": updated.status.value,
                },
            )
            entry.handle.manifest = load_case_manifest(entry.handle.case_dir)
        state.broker.publish(
            entry.case_id,
            "approval_updated",
            {
                "approval_id": updated.id,
                "status": updated.status.value,
                "decided_by": decided_by,
            },
        )
        return updated

    return await anyio.to_thread.run_sync(_op)
