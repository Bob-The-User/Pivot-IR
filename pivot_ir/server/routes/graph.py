"""Entity listing, bounded `k`-hop provenance graph pivot, and TLP-gated OSINT enrich routes."""

from __future__ import annotations

import anyio
from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse

from pivot_ir.core.errors import ApprovalRequiredError, CaseIntegrityError
from pivot_ir.core.models import Approval, Edge, Entity
from pivot_ir.integrations.osint import OSINTResult
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import ServerState, get_state, require_actor
from pivot_ir.server.schemas import (
    ApprovalPausedResponse,
    EnrichEntityRequest,
    GraphResponse,
)

router = APIRouter(prefix="/api/v1/cases/{case_id}", tags=["graph"])


@router.get("/entities", response_model=list[Entity])
async def list_entities(
    case_id: str,
    kind: str | None = Query(default=None),
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> list[Entity]:
    """List canonical entities extracted into `case_id`."""
    state.permissions.authorize(actor, "entity:read", case_id=case_id)

    def _op() -> list[Entity]:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            return entry.handle.repo.list_entities(entry.case_id, kind=kind)

    return await anyio.to_thread.run_sync(_op)


@router.get("/graph", response_model=GraphResponse)
async def get_graph(
    case_id: str,
    entity_id: str | None = Query(default=None),
    hops: int = Query(default=1, ge=1, le=3),
    max_nodes: int = Query(default=200, ge=1, le=1000),
    max_edges: int = Query(default=400, ge=1, le=2000),
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> GraphResponse:
    """Return a deterministic bounded `k`-hop provenance graph."""
    state.permissions.authorize(actor, "graph:read", case_id=case_id)

    def _op() -> GraphResponse:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            all_entities = {e.id: e for e in entry.handle.repo.list_entities(entry.case_id)}
            truncated = False

            if entity_id is None:
                all_edges = entry.handle.repo.list_edges(entry.case_id)
                if len(all_edges) > max_edges:
                    all_edges = all_edges[:max_edges]
                    truncated = True
                node_ids: set[str] = set()
                for edg in all_edges:
                    node_ids.add(edg.source_entity_id)
                    node_ids.add(edg.target_entity_id)
                if not node_ids:
                    nodes = list(all_entities.values())[:max_nodes]
                    if len(all_entities) > max_nodes:
                        truncated = True
                else:
                    sorted_ids = sorted(node_ids)
                    if len(sorted_ids) > max_nodes:
                        sorted_ids = sorted_ids[:max_nodes]
                        truncated = True
                    nodes = [all_entities[nid] for nid in sorted_ids if nid in all_entities]
                return GraphResponse(
                    case_id=entry.case_id,
                    root_entity_id=None,
                    hops=hops,
                    nodes=nodes,
                    edges=all_edges,
                    truncated=truncated,
                )

            frontier: set[str] = {entity_id}
            seen_nodes: set[str] = {entity_id} if entity_id in all_entities else set()
            visited_edges: dict[str, Edge] = {}

            for _ in range(hops):
                next_frontier: set[str] = set()
                for node_id in sorted(frontier):
                    for edge in entry.handle.repo.list_edges(entry.case_id, entity_id=node_id):
                        if edge.id in visited_edges:
                            continue
                        if len(visited_edges) >= max_edges:
                            truncated = True
                            break
                        visited_edges[edge.id] = edge
                        for endpoint in (edge.source_entity_id, edge.target_entity_id):
                            if endpoint not in seen_nodes:
                                if len(seen_nodes) >= max_nodes:
                                    truncated = True
                                else:
                                    seen_nodes.add(endpoint)
                                    next_frontier.add(endpoint)
                    if truncated and len(visited_edges) >= max_edges:
                        break
                frontier = next_frontier
                if not frontier or (truncated and len(visited_edges) >= max_edges):
                    break

            nodes = [all_entities[nid] for nid in sorted(seen_nodes) if nid in all_entities]
            return GraphResponse(
                case_id=entry.case_id,
                root_entity_id=entity_id,
                hops=hops,
                nodes=nodes,
                edges=list(visited_edges.values()),
                truncated=truncated,
            )

    return await anyio.to_thread.run_sync(_op)


@router.post("/entities/enrich", response_model=OSINTResult)
async def enrich_entity(
    case_id: str,
    payload: EnrichEntityRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> OSINTResult | JSONResponse:
    """Enrich an entity via TLP-gated, SSRF-guarded OSINT (returns `202` on HITL pause)."""
    state.permissions.authorize(actor, "entity:enrich", case_id=case_id)
    target = (payload.entity_id or payload.value or "").strip()
    if not target:
        raise CaseIntegrityError("Provide either 'entity_id' or 'value' to enrich.")

    def _op() -> OSINTResult | JSONResponse:
        entry = state.pool.get_entry(case_id)
        service = state.build_osint_service()
        try:
            with entry.mutation_lock:
                res = service.enrich(
                    entry.handle,
                    target,
                    provider_name=payload.provider,
                    approval_id=payload.approval_id,
                    actor_id=actor.actor_id,
                )
        except ApprovalRequiredError as exc:
            appr = exc.approval if isinstance(exc.approval, Approval) else None
            state.broker.publish(
                entry.case_id,
                "approval_updated",
                {"approval_id": exc.approval_id, "status": "pending"},
            )
            body = ApprovalPausedResponse(
                approval_id=exc.approval_id,
                detail=str(exc),
                approval=appr,
            )
            return JSONResponse(status_code=202, content=body.model_dump(mode="json"))

        state.broker.publish(
            entry.case_id,
            "entity_enriched",
            {
                "provider": res.provider,
                "entity_id": res.entity_id,
                "verdict": res.verdict.value,
            },
        )
        return res

    return await anyio.to_thread.run_sync(_op)
