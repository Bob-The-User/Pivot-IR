"""Skew-aware timeline search, clock-skew adjustment, and sandboxed SQL hunt routes."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

import anyio
from fastapi import APIRouter, Depends, Query

from pivot_ir.core.errors import SQLSandboxError
from pivot_ir.core.models import SkewUpdateResult, SQLHuntDefinition
from pivot_ir.core.sql_sandbox import run_sql_hunt
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import ServerState, get_state, require_actor
from pivot_ir.server.schemas import (
    HuntQueryRequest,
    HuntQueryResponse,
    SkewUpdateRequest,
    TimelinePageResponse,
)

router = APIRouter(prefix="/api/v1/cases/{case_id}/timeline", tags=["timeline"])


@router.get("", response_model=TimelinePageResponse)
async def get_timeline(
    case_id: str,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    artifact_id: str | None = Query(default=None),
    source_type: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    host: str | None = Query(default=None),
    user_name: str | None = Query(default=None),
    process_name: str | None = Query(default=None),
    entity_id: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=512),
    start_time: datetime | None = Query(default=None),  # noqa: B008
    end_time: datetime | None = Query(default=None),  # noqa: B008
    sort_dir: Literal["asc", "desc"] = Query(default="asc"),
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> TimelinePageResponse:
    """Query `effective_events` with bound filters, full-text ILIKE search, and facets."""
    state.permissions.authorize(actor, "timeline:read", case_id=case_id)

    def _op() -> TimelinePageResponse:
        entry = state.pool.get_entry(case_id)
        events, total, facets = entry.handle.timeline.search_effective_events(
            entry.case_id,
            limit=limit,
            offset=offset,
            artifact_id=artifact_id,
            source_type=source_type,
            severity=severity,
            host=host,
            user_name=user_name,
            process_name=process_name,
            entity_id=entity_id,
            search=search,
            start_time=start_time,
            end_time=end_time,
            sort_dir=sort_dir,
        )
        return TimelinePageResponse(
            case_id=entry.case_id,
            total=total,
            limit=limit,
            offset=offset,
            events=events,
            facets=facets,
        )

    return await anyio.to_thread.run_sync(_op)


@router.patch("/skew", response_model=SkewUpdateResult)
async def update_skew(
    case_id: str,
    payload: SkewUpdateRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> SkewUpdateResult:
    """Apply a non-destructive `clock_skew_ms` offset for an artifact."""
    state.permissions.authorize(actor, "timeline:skew", case_id=case_id)

    def _op() -> SkewUpdateResult:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            result = state.ingestion.set_artifact_skew(
                entry.handle,
                payload.artifact_id,
                payload.clock_skew_ms,
                actor_id=actor.actor_id,
            )
        state.broker.publish(
            entry.case_id,
            "artifact_skew_updated",
            {
                "artifact_id": result.artifact_id,
                "old_clock_skew_ms": result.old_clock_skew_ms,
                "new_clock_skew_ms": result.new_clock_skew_ms,
            },
        )
        return result

    return await anyio.to_thread.run_sync(_op)


@router.post("/hunt", response_model=HuntQueryResponse)
async def execute_hunt(
    case_id: str,
    payload: HuntQueryRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> HuntQueryResponse:
    """Execute a raw SQL string, named pack hunt, or inline `SQLHuntDefinition` safely."""
    state.permissions.authorize(actor, "timeline:hunt", case_id=case_id)
    modes = sum(
        1
        for opt in (payload.sql, payload.hunt_name, payload.hunt_definition)
        if opt is not None
    )
    if modes != 1:
        raise SQLSandboxError(
            "Specify exactly one of 'sql', 'hunt_name', or 'hunt_definition'."
        )

    def _op() -> HuntQueryResponse:
        entry = state.pool.get_entry(case_id)
        hunt_name: str | None = None
        if payload.hunt_definition is not None:
            hunt_def = payload.hunt_definition
            hunt_name = hunt_def.name
            res = run_sql_hunt(
                entry.handle.timeline,
                hunt_def,
                payload.params,
                case_id=entry.case_id,
                max_rows=payload.max_rows,
                timeout_seconds=payload.timeout_seconds,
            )
        elif payload.hunt_name is not None:
            hunt_def_opt = state.pack_registry.hunts.get(payload.hunt_name)
            if hunt_def_opt is None:
                raise SQLSandboxError(f"Unknown SQL hunt: {payload.hunt_name!r}")
            hunt_name = hunt_def_opt.name
            res = run_sql_hunt(
                entry.handle.timeline,
                hunt_def_opt,
                payload.params,
                case_id=entry.case_id,
                max_rows=payload.max_rows,
                timeout_seconds=payload.timeout_seconds,
            )
        else:
            raw_sql = payload.sql or ""
            ad_hoc = SQLHuntDefinition(
                name="ad_hoc_query",
                description="Ad-hoc sandboxed SQL query",
                sql=raw_sql,
                default_limit=payload.max_rows,
                timeout_seconds=payload.timeout_seconds,
            )
            res = run_sql_hunt(
                entry.handle.timeline,
                ad_hoc,
                payload.params or None,
                case_id=entry.case_id,
                max_rows=payload.max_rows,
                timeout_seconds=payload.timeout_seconds,
            )
        return HuntQueryResponse(case_id=entry.case_id, hunt_name=hunt_name, result=res)

    return await anyio.to_thread.run_sync(_op)
