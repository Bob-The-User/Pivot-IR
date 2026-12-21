"""Tools, deterministic YAML pipelines, and guardrailed multi-agent run routes."""

from __future__ import annotations

import threading
from typing import Any

import anyio
from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse

from pivot_ir.core.errors import (
    AgentRuntimeError,
    ApprovalRequiredError,
    CaseNotFoundError,
    PipelineError,
    ToolExecutionError,
)
from pivot_ir.core.models import (
    AgentRun,
    Approval,
    PipelineRun,
    RunStatus,
    ToolOutputPointer,
)
from pivot_ir.pipelines.runner import PipelineRunner
from pivot_ir.runtime.engine import AgentEvent
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import ServerState, get_state, require_actor
from pivot_ir.server.schemas import (
    AgentRunStartResponse,
    AgentRunSummaryDTO,
    ApprovalPausedResponse,
    PipelineRunResponse,
    ResumeAgentRunRequest,
    ResumePipelineRequest,
    RunPipelineRequest,
    RunToolRequest,
    StartAgentRunRequest,
    ToolRunResponse,
)

router = APIRouter(prefix="/api/v1/cases/{case_id}", tags=["runs"])


def _summarize_agent_run(run: AgentRun) -> AgentRunSummaryDTO:
    usage = run.token_usage if isinstance(run.token_usage, dict) else {}
    return AgentRunSummaryDTO(
        id=run.id,
        case_id=run.case_id,
        parent_run_id=run.parent_run_id,
        role=run.role,
        pack_name=run.pack_name,
        pack_hash=run.pack_hash,
        model_id=run.model_id,
        temperature=run.temperature if run.temperature is not None else 0.0,
        seed=run.seed,
        status=run.status,
        prompt=run.prompt,
        final_summary=str(usage.get("final_summary") or ""),
        prompt_tokens=int(usage.get("prompt_tokens") or 0),
        completion_tokens=int(usage.get("completion_tokens") or 0),
        total_tokens=int(usage.get("total_tokens") or 0),
        has_checkpoint=isinstance(usage.get("checkpoint"), dict),
        pending_approval_id=(
            str(usage["pending_approval_id"])
            if usage.get("pending_approval_id")
            else None
        ),
        error=str(usage["error"]) if usage.get("error") else None,
        started_at=run.started_at,
        ended_at=run.ended_at,
    )


@router.get("/pipelines", response_model=list[dict[str, Any]])
async def list_pipelines(
    case_id: str,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> list[dict[str, Any]]:
    """List loaded deterministic YAML pipelines available to the case."""
    state.permissions.authorize(actor, "pipeline:read", case_id=case_id)
    _ = state.pool.get_entry(case_id)
    return [
        {
            "name": p.name,
            "version": p.version,
            "description": p.description,
            "params": [spec.model_dump(mode="json") for spec in p.params],
            "step_count": len(p.steps),
            "sha256": p.content_sha256(),
        }
        for _k, p in sorted(state.pack_registry.pipelines.items())
    ]


@router.get("/pipelines/runs", response_model=list[PipelineRun])
async def list_pipeline_runs(
    case_id: str,
    status: RunStatus | None = Query(default=None),  # noqa: B008
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> list[PipelineRun]:
    """List persisted pipeline runs for `case_id`."""
    state.permissions.authorize(actor, "pipeline:read", case_id=case_id)

    def _op() -> list[PipelineRun]:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            return entry.handle.repo.list_pipeline_runs(entry.case_id, status=status)

    return await anyio.to_thread.run_sync(_op)


@router.post("/tools/run", response_model=ToolRunResponse)
async def run_tool(
    case_id: str,
    payload: RunToolRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> ToolRunResponse | JSONResponse:
    """Execute a sandboxed CLI wrapper or MCP tool (returns `202` on HITL pause)."""
    state.permissions.authorize(actor, "tool:run", case_id=case_id)

    def _op() -> ToolRunResponse | JSONResponse:
        entry = state.pool.get_entry(case_id)
        tool_name = payload.tool_name.strip()
        try:
            with entry.mutation_lock:
                pointer: ToolOutputPointer
                if tool_name.startswith("mcp__"):
                    pointer = state.build_mcp_manager().call_tool(
                        entry.handle,
                        tool_name,
                        payload.args,
                        approval_id=payload.approval_id,
                        actor_id=actor.actor_id,
                    )
                else:
                    wrapper_key = (
                        tool_name[len("cli__") :] if tool_name.startswith("cli__") else tool_name
                    )
                    wrapper = state.pack_registry.wrappers.get(wrapper_key)
                    if wrapper is None:
                        raise ToolExecutionError(f"Unknown CLI wrapper or MCP tool: {tool_name!r}")
                    pointer = state.build_cli_runner().run(
                        entry.handle,
                        wrapper,
                        payload.args,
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
            "tool_executed",
            {"tool_name": tool_name, "artifact_id": pointer.artifact_id},
        )
        return ToolRunResponse(tool_name=tool_name, pointer=pointer)

    return await anyio.to_thread.run_sync(_op)


@router.post("/pipelines/run", response_model=PipelineRunResponse)
async def run_pipeline(
    case_id: str,
    payload: RunPipelineRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> PipelineRunResponse | JSONResponse:
    """Run a deterministic YAML pipeline DAG (returns `202` when paused for HITL)."""
    state.permissions.authorize(actor, "pipeline:run", case_id=case_id)

    def _op() -> PipelineRunResponse | JSONResponse:
        entry = state.pool.get_entry(case_id)
        runner = PipelineRunner(
            state.config,
            state.pack_registry,
            policy_engine=state.policy,
            ingestion_service=state.ingestion,
            cli_runner=state.build_cli_runner(),
        )
        with entry.mutation_lock:
            res = runner.run(
                entry.handle,
                payload.pipeline_name,
                payload.inputs,
                actor_id=actor.actor_id,
            )
        state.broker.publish(
            entry.case_id,
            "pipeline_event",
            {
                "run_id": res.run.id,
                "pipeline_name": res.run.pipeline_name,
                "status": res.run.status.value,
                "pending_approval_id": res.pending_approval_id,
            },
        )
        if res.pending_approval_id:
            appr = entry.handle.repo.get_approval(res.pending_approval_id)
            state.broker.publish(
                entry.case_id,
                "approval_updated",
                {"approval_id": res.pending_approval_id, "status": "pending"},
            )
            body = ApprovalPausedResponse(
                approval_id=res.pending_approval_id,
                detail=f"Pipeline {res.run.pipeline_name!r} awaiting HITL approval.",
                approval=appr,
                run_id=res.run.id,
            )
            return JSONResponse(status_code=202, content=body.model_dump(mode="json"))
        if res.run.status == RunStatus.FAILED:
            raise PipelineError(f"Pipeline {res.run.pipeline_name!r} failed.")
        return PipelineRunResponse(
            pipeline_run=res.run,
            steps=[s.model_dump(mode="json") for s in res.steps],
        )

    return await anyio.to_thread.run_sync(_op)


@router.post("/pipelines/{run_id}/resume", response_model=PipelineRunResponse)
async def resume_pipeline(
    case_id: str,
    run_id: str,
    payload: ResumePipelineRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> PipelineRunResponse | JSONResponse:
    """Resume a paused deterministic pipeline run (guarded by `active_run_ids`)."""
    state.permissions.authorize(actor, "pipeline:run", case_id=case_id)

    def _op() -> PipelineRunResponse | JSONResponse:
        entry = state.pool.get_entry(case_id)
        entry.claim_run(run_id)
        try:
            runner = PipelineRunner(
                state.config,
                state.pack_registry,
                policy_engine=state.policy,
                ingestion_service=state.ingestion,
                cli_runner=state.build_cli_runner(),
            )
            with entry.mutation_lock:
                res = runner.resume(
                    entry.handle,
                    run_id,
                    approval_id=payload.approval_id,
                    actor_id=actor.actor_id,
                )
        finally:
            entry.release_run(run_id)

        state.broker.publish(
            entry.case_id,
            "pipeline_event",
            {
                "run_id": res.run.id,
                "pipeline_name": res.run.pipeline_name,
                "status": res.run.status.value,
                "pending_approval_id": res.pending_approval_id,
            },
        )
        if res.pending_approval_id:
            appr = entry.handle.repo.get_approval(res.pending_approval_id)
            state.broker.publish(
                entry.case_id,
                "approval_updated",
                {"approval_id": res.pending_approval_id, "status": "pending"},
            )
            body = ApprovalPausedResponse(
                approval_id=res.pending_approval_id,
                detail=f"Pipeline {res.run.pipeline_name!r} awaiting HITL approval.",
                approval=appr,
                run_id=res.run.id,
            )
            return JSONResponse(status_code=202, content=body.model_dump(mode="json"))
        return PipelineRunResponse(
            pipeline_run=res.run,
            steps=[s.model_dump(mode="json") for s in res.steps],
        )

    return await anyio.to_thread.run_sync(_op)


@router.get("/runs", response_model=list[AgentRunSummaryDTO])
async def list_agent_runs(
    case_id: str,
    status: RunStatus | None = Query(default=None),  # noqa: B008
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> list[AgentRunSummaryDTO]:
    """List agent runs with bulky `checkpoint.messages` stripped."""
    state.permissions.authorize(actor, "run:read", case_id=case_id)

    def _op() -> list[AgentRunSummaryDTO]:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            runs = entry.handle.repo.list_agent_runs(entry.case_id, status=status)
        return [_summarize_agent_run(r) for r in runs]

    return await anyio.to_thread.run_sync(_op)


@router.get("/runs/{run_id}", response_model=AgentRunSummaryDTO)
async def get_agent_run(
    case_id: str,
    run_id: str,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> AgentRunSummaryDTO:
    """Return bounded summary DTO for a single agent run."""
    state.permissions.authorize(actor, "run:read", case_id=case_id)

    def _op() -> AgentRunSummaryDTO:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            run = entry.handle.repo.get_agent_run(run_id)
        if run is None or run.case_id != entry.case_id:
            raise CaseNotFoundError(f"AgentRun {run_id!r} not found in case {entry.case_id!r}.")
        return _summarize_agent_run(run)

    return await anyio.to_thread.run_sync(_op)


def _normalize_agent_name(state: ServerState, raw_name: str) -> str:
    if raw_name in state.pack_registry.agents:
        return raw_name
    alt = raw_name.replace("_", "-")
    if alt in state.pack_registry.agents:
        return alt
    return raw_name


def _make_event_callback(state: ServerState, case_id: str) -> Any:
    def _cb(ev: AgentEvent) -> None:
        state.broker.publish(case_id, "agent_event", ev.model_dump(mode="json"))
        if ev.event_type == "approval_required":
            state.broker.publish(
                case_id,
                "approval_updated",
                {
                    "approval_id": ev.payload.get("approval_id"),
                    "run_id": ev.agent_run_id,
                    "status": "pending",
                },
            )

    return _cb


@router.post("/runs", response_model=AgentRunSummaryDTO)
async def start_agent_run(
    case_id: str,
    payload: StartAgentRunRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> AgentRunSummaryDTO | JSONResponse:
    """Start a guardrailed multi-agent run (async SSE mode by default; sync for CLI proxy)."""
    state.permissions.authorize(actor, "run:start", case_id=case_id)
    entry = await anyio.to_thread.run_sync(lambda: state.pool.get_entry(case_id))
    agent_name = _normalize_agent_name(state, payload.agent_name)
    if agent_name not in state.pack_registry.agents:
        raise AgentRuntimeError(f"Unknown agent definition: {payload.agent_name!r}")

    if payload.async_mode:
        # Run asynchronously without holding `entry.mutation_lock` across outbound LLM waits.
        started_event = threading.Event()
        holder: dict[str, str] = {}

        def _worker() -> None:
            def _cb(ev: AgentEvent) -> None:
                if "run_id" not in holder and ev.agent_run_id:
                    holder["run_id"] = ev.agent_run_id
                    started_event.set()
                state.broker.publish(entry.case_id, "agent_event", ev.model_dump(mode="json"))
                if ev.event_type == "approval_required":
                    state.broker.publish(
                        entry.case_id,
                        "approval_updated",
                        {
                            "approval_id": ev.payload.get("approval_id"),
                            "run_id": ev.agent_run_id,
                            "status": "pending",
                        },
                    )

            try:
                runtime = state.build_agent_runtime()
                res = runtime.run(
                    entry.handle,
                    payload.prompt,
                    agent_name=agent_name,
                    profile_override=payload.profile,
                    max_turns=payload.max_turns,
                    max_total_tokens=payload.max_total_tokens,
                    event_callback=_cb,
                    actor_id=actor.actor_id,
                )
                holder.setdefault("run_id", res.run.id)
                started_event.set()
            except Exception as exc:
                state.broker.publish(
                    entry.case_id,
                    "agent_event",
                    {"kind": "error", "content": str(exc)},
                )
                started_event.set()

        threading.Thread(target=_worker, daemon=True).start()
        await anyio.to_thread.run_sync(lambda: started_event.wait(timeout=5.0))
        run_id = holder.get("run_id", "")
        return JSONResponse(
            status_code=202,
            content=AgentRunStartResponse(run_id=run_id, case_id=entry.case_id).model_dump(
                mode="json"
            ),
        )

    def _sync_op() -> AgentRunSummaryDTO | JSONResponse:
        runtime = state.build_agent_runtime()
        # NEVER hold `entry.mutation_lock` across outbound LLM calls!
        res = runtime.run(
            entry.handle,
            payload.prompt,
            agent_name=agent_name,
            profile_override=payload.profile,
            max_turns=payload.max_turns,
            max_total_tokens=payload.max_total_tokens,
            event_callback=_make_event_callback(state, entry.case_id),
            actor_id=actor.actor_id,
        )
        if res.pending_approval_id:
            appr = entry.handle.repo.get_approval(res.pending_approval_id)
            body = ApprovalPausedResponse(
                approval_id=res.pending_approval_id,
                detail=f"Agent run {res.run.id} awaiting HITL approval.",
                approval=appr,
                run_id=res.run.id,
            )
            return JSONResponse(status_code=202, content=body.model_dump(mode="json"))
        return _summarize_agent_run(res.run)

    return await anyio.to_thread.run_sync(_sync_op)


@router.post("/runs/{run_id}/resume", response_model=AgentRunSummaryDTO)
async def resume_agent_run(
    case_id: str,
    run_id: str,
    payload: ResumeAgentRunRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> AgentRunSummaryDTO | JSONResponse:
    """Resume a paused agent run guarded by `active_run_ids` (`409` on duplicate resume)."""
    state.permissions.authorize(actor, "run:resume", case_id=case_id)
    entry = await anyio.to_thread.run_sync(lambda: state.pool.get_entry(case_id))

    # Reject concurrent double-resume immediately with `409 Conflict`.
    entry.claim_run(run_id)

    if payload.async_mode:
        def _worker() -> None:
            try:
                runtime = state.build_agent_runtime()
                runtime.resume(
                    entry.handle,
                    run_id,
                    approval_id=payload.approval_id,
                    event_callback=_make_event_callback(state, entry.case_id),
                    actor_id=actor.actor_id,
                )
            except Exception as exc:
                state.broker.publish(
                    entry.case_id,
                    "agent_event",
                    {"kind": "error", "run_id": run_id, "content": str(exc)},
                )
            finally:
                entry.release_run(run_id)

        threading.Thread(target=_worker, daemon=True).start()
        return JSONResponse(
            status_code=202,
            content=AgentRunStartResponse(run_id=run_id, case_id=entry.case_id).model_dump(
                mode="json"
            ),
        )

    def _sync_resume() -> AgentRunSummaryDTO | JSONResponse:
        try:
            runtime = state.build_agent_runtime()
            res = runtime.resume(
                entry.handle,
                run_id,
                approval_id=payload.approval_id,
                event_callback=_make_event_callback(state, entry.case_id),
                actor_id=actor.actor_id,
            )
        finally:
            entry.release_run(run_id)

        if res.pending_approval_id:
            appr = entry.handle.repo.get_approval(res.pending_approval_id)
            body = ApprovalPausedResponse(
                approval_id=res.pending_approval_id,
                detail=f"Agent run {res.run.id} awaiting HITL approval.",
                approval=appr,
                run_id=res.run.id,
            )
            return JSONResponse(status_code=202, content=body.model_dump(mode="json"))
        return _summarize_agent_run(res.run)

    return await anyio.to_thread.run_sync(_sync_resume)
