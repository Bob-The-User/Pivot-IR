"""Paginated audit log inspection and cryptographic hash-chain verification routes."""

from __future__ import annotations

import anyio
from fastapi import APIRouter, Depends, Query

from pivot_ir.core.models import PolicyDecision
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import ServerState, get_state, require_actor
from pivot_ir.server.schemas import AuditPageResponse, AuditVerifyResponse

router = APIRouter(prefix="/api/v1/cases/{case_id}/audit", tags=["audit"])


@router.get("", response_model=AuditPageResponse)
async def list_audit(
    case_id: str,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    action_type: str | None = Query(default=None),
    actor_id: str | None = Query(default=None),
    policy_decision: PolicyDecision | None = Query(default=None),  # noqa: B008
    descending: bool = Query(default=True),
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> AuditPageResponse:
    """Return a filtered, paginated slice of `audit_log` entries."""
    state.permissions.authorize(actor, "audit:read", case_id=case_id)

    def _op() -> AuditPageResponse:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            rows, total = entry.handle.repo.list_audit_entries_page(
                entry.case_id,
                limit=limit,
                offset=offset,
                action_type=action_type,
                actor_id=actor_id,
                policy_decision=policy_decision,
                descending=descending,
            )
        return AuditPageResponse(
            case_id=entry.case_id,
            total=total,
            limit=limit,
            offset=offset,
            entries=rows,
        )

    return await anyio.to_thread.run_sync(_op)


@router.get("/verify", response_model=AuditVerifyResponse)
async def verify_audit(
    case_id: str,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> AuditVerifyResponse:
    """Verify the append-only SHA-256 `audit_log` hash chain and `case.json` head anchor."""
    state.permissions.authorize(actor, "audit:verify", case_id=case_id)

    def _op() -> AuditVerifyResponse:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            res = entry.handle.audit.verify_chain(entry.case_id)
        return AuditVerifyResponse(
            case_id=entry.case_id,
            valid=res.valid,
            entries_verified=res.entry_count,
            head_seq=res.head_seq,
            head_hash=res.head_hash,
            error=None,
        )

    return await anyio.to_thread.run_sync(_op)
