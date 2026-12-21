"""Workflow crystallization proposal staging, diff, promotion, and rejection routes."""

from __future__ import annotations

import anyio
from fastapi import APIRouter, Depends, Query

from pivot_ir.core.models import Proposal, ProposalStatus
from pivot_ir.crystallize.analyzer import TraceAnalyzer
from pivot_ir.crystallize.promoter import PromotionResult, ProposalPromoter
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import ServerState, get_state, require_actor
from pivot_ir.server.schemas import (
    AnalyzeProposalsRequest,
    ProposalDecisionRequest,
    ProposalDiffResponse,
    ProposalListResponse,
)

router = APIRouter(prefix="/api/v1/cases/{case_id}/proposals", tags=["proposals"])


@router.get("", response_model=ProposalListResponse)
async def list_proposals(
    case_id: str,
    status: ProposalStatus | None = Query(default=None),  # noqa: B008
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> ProposalListResponse:
    """List quarantined workflow crystallization proposals for `case_id`."""
    state.permissions.authorize(actor, "proposal:read", case_id=case_id)

    def _op() -> ProposalListResponse:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            proposals = entry.handle.repo.list_proposals(entry.case_id, status=status)
        return ProposalListResponse(case_id=entry.case_id, proposals=proposals)

    return await anyio.to_thread.run_sync(_op)


@router.post("/analyze", response_model=ProposalListResponse)
async def analyze_proposals(
    case_id: str,
    payload: AnalyzeProposalsRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> ProposalListResponse:
    """Analyze repeated trace patterns and stage quarantined proposals."""
    state.permissions.authorize(actor, "proposal:analyze", case_id=case_id)

    def _op() -> ProposalListResponse:
        entry = state.pool.get_entry(case_id)
        analyzer = TraceAnalyzer()
        _ = payload.min_occurrences
        with entry.mutation_lock:
            created = analyzer.analyze(entry.handle, actor_id=actor.actor_id)
        state.broker.publish(
            entry.case_id,
            "proposals_analyzed",
            {"count": len(created)},
        )
        return ProposalListResponse(case_id=entry.case_id, proposals=created)

    return await anyio.to_thread.run_sync(_op)


@router.get("/{proposal_id}/diff", response_model=ProposalDiffResponse)
async def diff_proposal(
    case_id: str,
    proposal_id: str,
    target_pack: str = Query(default="crystallized"),
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> ProposalDiffResponse:
    """Compute a unified diff and fresh validation report for a proposal."""
    state.permissions.authorize(actor, "proposal:read", case_id=case_id)

    def _op() -> ProposalDiffResponse:
        entry = state.pool.get_entry(case_id)
        promoter = ProposalPromoter(state.config)
        with entry.mutation_lock:
            diff_obj = promoter.diff(
                entry.handle,
                proposal_id,
                target_pack_name=target_pack,
            )
            prop = entry.handle.repo.get_proposal(proposal_id)
        return ProposalDiffResponse(
            proposal_id=diff_obj.proposal_id,
            kind=prop.kind.value if prop is not None else "unknown",
            target_name=diff_obj.target_relpath,
            diff=diff_obj.unified_diff,
        )

    return await anyio.to_thread.run_sync(_op)


@router.post("/{proposal_id}/promote", response_model=PromotionResult)
async def promote_proposal(
    case_id: str,
    proposal_id: str,
    payload: ProposalDecisionRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> PromotionResult:
    """Freshly re-validate and promote a proposal, then live-reload `PackRegistry`."""
    state.permissions.authorize(actor, "proposal:promote", case_id=case_id)
    decided_by = payload.decided_by or actor.actor_id
    target_pack = payload.target_pack or "crystallized"

    def _op() -> PromotionResult:
        entry = state.pool.get_entry(case_id)
        promoter = ProposalPromoter(state.config)
        with entry.mutation_lock:
            res = promoter.promote(
                entry.handle,
                proposal_id,
                target_pack_name=target_pack,
                decided_by=decided_by,
            )
        state.reload_packs()
        state.broker.publish(
            entry.case_id,
            "proposal_promoted",
            {
                "proposal_id": proposal_id,
                "target_pack": target_pack,
                "relpath": res.written_relpath,
            },
        )
        return res

    return await anyio.to_thread.run_sync(_op)


@router.post("/{proposal_id}/reject", response_model=Proposal)
async def reject_proposal(
    case_id: str,
    proposal_id: str,
    payload: ProposalDecisionRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> Proposal:
    """Reject a quarantined proposal and append an immutable audit entry."""
    state.permissions.authorize(actor, "proposal:reject", case_id=case_id)
    decided_by = payload.decided_by or actor.actor_id

    def _op() -> Proposal:
        entry = state.pool.get_entry(case_id)
        promoter = ProposalPromoter(state.config)
        with entry.mutation_lock:
            updated = promoter.reject(
                entry.handle,
                proposal_id,
                decided_by=decided_by,
                reason=payload.reason,
            )
        state.broker.publish(
            entry.case_id,
            "proposal_rejected",
            {"proposal_id": updated.id, "status": updated.status.value},
        )
        return updated

    return await anyio.to_thread.run_sync(_op)
