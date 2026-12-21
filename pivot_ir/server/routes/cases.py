"""Case listing, creation, inspection, validation, and policy settings routes."""

from __future__ import annotations

import anyio
from fastapi import APIRouter, Depends

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.models import ApprovalStatus, ValidationReport
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import ServerState, get_state, require_actor
from pivot_ir.server.schemas import (
    CaseDetailDTO,
    CasePolicyUpdateRequest,
    CaseSummaryDTO,
    CreateCaseRequest,
)

router = APIRouter(prefix="/api/v1/cases", tags=["cases"])


def _build_case_detail(state: ServerState, case_id: str) -> CaseDetailDTO:
    entry = state.pool.get_entry(case_id)
    handle = entry.handle
    with entry.mutation_lock:
        fresh_manifest = load_case_manifest(handle.case_dir)
        fresh_case = handle.repo.get_case(handle.case.id) or handle.case
        handle.case = fresh_case
        handle.manifest = fresh_manifest
        artifacts = handle.repo.list_artifacts(fresh_case.id)
        event_count = handle.timeline.count_events(fresh_case.id)
        entity_count = len(handle.repo.list_entities(fresh_case.id))
        finding_count = len(handle.repo.list_findings(fresh_case.id))
        pending_count = len(
            handle.repo.list_approvals(fresh_case.id, status=ApprovalStatus.PENDING)
        )
    return CaseDetailDTO(
        case=fresh_case,
        manifest=fresh_manifest,
        artifact_count=len(artifacts),
        event_count=event_count,
        entity_count=entity_count,
        finding_count=finding_count,
        pending_approval_count=pending_count,
    )


@router.get("", response_model=list[CaseSummaryDTO])
async def list_cases(
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> list[CaseSummaryDTO]:
    """List validated case manifests directly inside the daemon's `cases_dir`."""
    state.permissions.authorize(actor, "case:list")
    manifests = await anyio.to_thread.run_sync(state.pool.list_manifests)
    return [
        CaseSummaryDTO(
            case_id=m.case_id,
            name=m.name,
            tlp_level=m.tlp_level,
            offline_only=m.offline_only,
            sanitization_enabled=m.sanitization_enabled,
            schema_version=m.schema_version,
            audit_head_seq=m.audit_head_seq,
            audit_head_hash=m.audit_head_hash,
            updated_at=m.updated_at,
        )
        for m in manifests
    ]


@router.post("", response_model=CaseDetailDTO, status_code=201)
async def create_case(
    payload: CreateCaseRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> CaseDetailDTO:
    """Create a new portable case directory and register it inside `CasePool`."""
    state.permissions.authorize(actor, "case:create")

    def _op() -> CaseDetailDTO:
        entry = state.pool.create_case(
            payload.name,
            description=payload.description,
            tlp_level=payload.tlp_level,
            offline_only=payload.offline_only,
            sanitization_enabled=payload.sanitization_enabled,
            case_id=payload.case_id,
            actor_id=actor.actor_id,
        )
        state.broker.publish(
            entry.case_id,
            "case_created",
            {"case_id": entry.case_id, "name": entry.handle.case.name},
        )
        return _build_case_detail(state, entry.case_id)

    return await anyio.to_thread.run_sync(_op)


@router.get("/{case_id}", response_model=CaseDetailDTO)
async def get_case(
    case_id: str,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> CaseDetailDTO:
    """Return fresh case metadata, manifest anchor, and aggregate counts."""
    state.permissions.authorize(actor, "case:read", case_id=case_id)
    return await anyio.to_thread.run_sync(lambda: _build_case_detail(state, case_id))


@router.post("/{case_id}/validate", response_model=ValidationReport)
async def validate_case(
    case_id: str,
    reset_proposals: bool = True,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> ValidationReport:
    """Run 4-stage `CaseValidator` reusing the pooled DuckDB connection safely."""
    state.permissions.authorize(actor, "case:validate", case_id=case_id)

    def _op() -> ValidationReport:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            duck_conn = getattr(entry.handle.timeline, "_conn", None)
            return state.pool.case_manager._validator.validate(
                entry.handle.case_dir,
                reset_proposals=reset_proposals,
                duckdb_conn=duck_conn,
            )

    return await anyio.to_thread.run_sync(_op)


@router.patch("/{case_id}/policy", response_model=CaseDetailDTO)
async def update_case_policy(
    case_id: str,
    payload: CasePolicyUpdateRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> CaseDetailDTO:
    """Validate and atomically update per-case policy settings."""
    state.permissions.authorize(actor, "case:policy", case_id=case_id)

    def _op() -> CaseDetailDTO:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            state.pool.case_manager.update_case_settings(
                entry.handle,
                payload.settings,
                actor_id=actor.actor_id,
            )
        state.broker.publish(
            entry.case_id,
            "case_policy_updated",
            {"case_id": entry.case_id, "keys": sorted(payload.settings.keys())},
        )
        return _build_case_detail(state, entry.case_id)

    return await anyio.to_thread.run_sync(_op)
