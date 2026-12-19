"""Stateful zero-LLM deterministic pipeline DAG runner with HITL pause/resume."""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from pydantic import Field

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import (
    ApprovalRequiredError,
    PipelineError,
    PivotIRError,
    PolicyDeniedError,
)
from pivot_ir.core.models import (
    ApprovalStatus,
    PipelineRun,
    RiskTier,
    RunStatus,
    StrictModel,
    utc_now,
)
from pivot_ir.core.sql_sandbox import run_sql_hunt
from pivot_ir.ingest.service import IngestionService
from pivot_ir.integrations.cli_wrapper import CLIWrapperRunner
from pivot_ir.pipelines.schema import (
    PipelineDefinition,
    PipelineStep,
    check_ingest_path_not_protected,
    resolve_step_value,
    validate_pipeline_params,
)
from pivot_ir.policy.engine import PolicyEngine, PolicyRequest

if TYPE_CHECKING:
    from pivot_ir.packs.loader import PackRegistry


class PipelineStepResult(StrictModel):
    """Execution summary and structured outputs for one pipeline step."""

    step_id: str
    kind: Literal["ingest", "sql_hunt", "cli_wrapper"]
    status: Literal["succeeded", "awaiting_approval", "failed", "skipped"]
    approval_id: str | None = None
    outputs: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class PipelineRunResult(StrictModel):
    """Aggregated outcome returned by `PipelineRunner.run()` or `resume()`."""

    run: PipelineRun
    steps: list[PipelineStepResult] = Field(default_factory=list)
    pending_approval_id: str | None = None
    step_outputs: dict[str, dict[str, Any]] = Field(default_factory=dict)


class PipelineRunner:
    """Executes deterministic DAG pipelines with persistent HITL pause/resume integrity."""

    def __init__(
        self,
        config: GlobalConfig,
        registry: PackRegistry,
        *,
        policy_engine: PolicyEngine | None = None,
        ingestion_service: IngestionService | None = None,
        cli_runner: CLIWrapperRunner | None = None,
    ) -> None:
        self._config = config
        self._registry = registry
        self._policy = policy_engine or PolicyEngine()
        self._ingestion = ingestion_service or IngestionService()
        self._cli_runner = cli_runner or CLIWrapperRunner(
            config,
            policy_engine=self._policy,
            ingestion_service=self._ingestion,
        )

    def _collect_input_artifact_hashes(
        self,
        handle: CaseHandle,
        pipeline: PipelineDefinition,
        bound_params: Mapping[str, Any],
    ) -> list[str]:
        hashes: set[str] = set()
        for spec in pipeline.params:
            if spec.type == "artifact_id" and bound_params.get(spec.name):
                art = handle.repo.get_artifact(str(bound_params[spec.name]))
                if art is not None and art.case_id == handle.case.id:
                    hashes.add(art.sha256)
        return sorted(hashes)

    def run(
        self,
        handle: CaseHandle,
        pipeline_name: str,
        params: Mapping[str, Any] | None = None,
        *,
        actor_id: str = "analyst",
    ) -> PipelineRunResult:
        """Start and execute a deterministic pipeline DAG from the first step."""
        pipeline = self._registry.pipelines.get(pipeline_name)
        if pipeline is None:
            raise PipelineError(f"Unknown pipeline: {pipeline_name!r}")

        bound_params = validate_pipeline_params(pipeline, params)
        input_hashes = self._collect_input_artifact_hashes(handle, pipeline, bound_params)

        # Persist PipelineRun BEFORE policy evaluation so approvals.pipeline_run_id FK succeeds.
        run = PipelineRun(
            case_id=handle.case.id,
            pipeline_name=pipeline.name,
            pipeline_sha256=pipeline.content_sha256(),
            params=bound_params,
            input_artifact_hashes=input_hashes,
            status=RunStatus.RUNNING,
            steps_summary=[],
            actor_id=actor_id,
        )
        run = handle.repo.create_pipeline_run(run)
        handle.audit.append(
            handle.case.id,
            actor_id,
            "pipeline_run_started",
            payload={
                "pipeline_run_id": run.id,
                "pipeline_name": pipeline.name,
                "pipeline_sha256": run.pipeline_sha256,
                "params": bound_params,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)

        return self._execute_steps(
            handle=handle,
            pipeline=pipeline,
            run=run,
            bound_params=bound_params,
            prior_steps=[],
            step_outputs={},
            start_index=0,
            paused_approval_id=None,
            actor_id=actor_id,
        )

    def resume(
        self,
        handle: CaseHandle,
        run_id: str,
        *,
        approval_id: str | None = None,
        actor_id: str = "analyst",
    ) -> PipelineRunResult:
        """Resume a paused `AWAITING_APPROVAL` pipeline run after integrity verification."""
        run = handle.repo.get_pipeline_run(run_id)
        if run is None or run.case_id != handle.case.id:
            raise PipelineError(
                f"PipelineRun {run_id!r} not found in case {handle.case.id!r}."
            )
        if run.status != RunStatus.AWAITING_APPROVAL:
            raise PipelineError(
                f"PipelineRun {run.id} cannot be resumed from status {run.status.value!r}."
            )

        pipeline = self._registry.pipelines.get(run.pipeline_name)
        if pipeline is None:
            raise PipelineError(f"Pipeline definition {run.pipeline_name!r} no longer loaded.")

        current_sha = pipeline.content_sha256()
        if not secrets.compare_digest(current_sha, run.pipeline_sha256):
            raise PipelineError(
                f"Pipeline {pipeline.name!r} SHA-256 changed since pause; refusing resume."
            )

        # Restore prior succeeded step outputs and locate paused step index.
        prior_steps: list[PipelineStepResult] = []
        step_outputs: dict[str, dict[str, Any]] = {}
        paused_step: PipelineStepResult | None = None
        for entry in run.steps_summary:
            sr = PipelineStepResult.model_validate(entry)
            if sr.status == "succeeded":
                prior_steps.append(sr)
                step_outputs[sr.step_id] = dict(sr.outputs)
            elif sr.status == "awaiting_approval":
                paused_step = sr
                break

        if paused_step is None:
            raise PipelineError(f"PipelineRun {run.id} has no paused awaiting_approval step.")

        resolved_approval_id = approval_id or paused_step.approval_id
        if not resolved_approval_id:
            raise PipelineError(f"PipelineRun {run.id} is missing linked approval_id.")

        approval = handle.repo.get_approval(resolved_approval_id)
        if approval is None or approval.case_id != handle.case.id:
            raise PolicyDeniedError(
                f"Approval {resolved_approval_id!r} not found in case {handle.case.id!r}."
            )
        if approval.pipeline_run_id != run.id:
            raise PolicyDeniedError(
                f"Approval {approval.id} does not belong to PipelineRun {run.id}."
            )
        if approval.status == ApprovalStatus.PENDING:
            raise ApprovalRequiredError(
                f"Approval {approval.id} is still pending analyst decision.",
                approval_id=approval.id,
                approval=approval,
            )
        if approval.status not in {ApprovalStatus.APPROVED, ApprovalStatus.EDITED}:
            handle.repo.update_pipeline_run(
                run.id,
                status=RunStatus.CANCELLED,
                ended_at=utc_now(),
            )
            handle.audit.append(
                handle.case.id,
                actor_id,
                "pipeline_run_cancelled",
                payload={
                    "pipeline_run_id": run.id,
                    "approval_id": approval.id,
                    "reason": f"approval_{approval.status.value}",
                },
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            raise PolicyDeniedError(
                f"Cannot resume PipelineRun {run.id}: approval {approval.id} "
                f"status is {approval.status.value!r}."
            )

        ordered = pipeline.execution_order()
        start_index = next(
            (idx for idx, s in enumerate(ordered) if s.id == paused_step.step_id),
            None,
        )
        if start_index is None:
            raise PipelineError(
                f"Paused step {paused_step.step_id!r} missing from pipeline {pipeline.name!r}."
            )

        run = handle.repo.update_pipeline_run(run.id, status=RunStatus.RUNNING)
        handle.audit.append(
            handle.case.id,
            actor_id,
            "pipeline_run_resumed",
            payload={
                "pipeline_run_id": run.id,
                "pipeline_name": pipeline.name,
                "step_id": paused_step.step_id,
                "approval_id": approval.id,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)

        return self._execute_steps(
            handle=handle,
            pipeline=pipeline,
            run=run,
            bound_params=dict(run.params),
            prior_steps=prior_steps,
            step_outputs=step_outputs,
            start_index=start_index,
            paused_approval_id=approval.id,
            actor_id=actor_id,
        )

    def _execute_steps(
        self,
        *,
        handle: CaseHandle,
        pipeline: PipelineDefinition,
        run: PipelineRun,
        bound_params: Mapping[str, Any],
        prior_steps: list[PipelineStepResult],
        step_outputs: dict[str, dict[str, Any]],
        start_index: int,
        paused_approval_id: str | None,
        actor_id: str,
    ) -> PipelineRunResult:
        ordered = pipeline.execution_order()
        completed_steps = list(prior_steps)

        for idx in range(start_index, len(ordered)):
            step = ordered[idx]
            step_approval_id = paused_approval_id if idx == start_index else None
            try:
                outputs = self._run_single_step(
                    handle=handle,
                    step=step,
                    run_id=run.id,
                    bound_params=bound_params,
                    step_outputs=step_outputs,
                    approval_id=step_approval_id,
                    actor_id=actor_id,
                )
            except ApprovalRequiredError as exc:
                paused_result = PipelineStepResult(
                    step_id=step.id,
                    kind=step.kind,
                    status="awaiting_approval",
                    approval_id=exc.approval_id,
                    outputs={},
                    error=str(exc),
                )
                completed_steps.append(paused_result)
                run = handle.repo.update_pipeline_run(
                    run.id,
                    status=RunStatus.AWAITING_APPROVAL,
                    steps_summary=[s.model_dump(mode="json") for s in completed_steps],
                )
                handle.audit.append(
                    handle.case.id,
                    actor_id,
                    "pipeline_run_paused",
                    payload={
                        "pipeline_run_id": run.id,
                        "pipeline_name": pipeline.name,
                        "step_id": step.id,
                        "approval_id": exc.approval_id,
                    },
                )
                handle.manifest = load_case_manifest(handle.case_dir)
                return PipelineRunResult(
                    run=run,
                    steps=completed_steps,
                    pending_approval_id=exc.approval_id,
                    step_outputs=step_outputs,
                )
            except PivotIRError as exc:
                failed_result = PipelineStepResult(
                    step_id=step.id,
                    kind=step.kind,
                    status="failed",
                    outputs={},
                    error=str(exc),
                )
                completed_steps.append(failed_result)
                handle.repo.update_pipeline_run(
                    run.id,
                    status=RunStatus.FAILED,
                    steps_summary=[s.model_dump(mode="json") for s in completed_steps],
                    ended_at=utc_now(),
                )
                handle.audit.append(
                    handle.case.id,
                    actor_id,
                    "pipeline_run_failed",
                    payload={
                        "pipeline_run_id": run.id,
                        "pipeline_name": pipeline.name,
                        "step_id": step.id,
                        "error": str(exc),
                    },
                )
                handle.manifest = load_case_manifest(handle.case_dir)
                raise

            step_outputs[step.id] = outputs
            completed_steps.append(
                PipelineStepResult(
                    step_id=step.id,
                    kind=step.kind,
                    status="succeeded",
                    approval_id=step_approval_id,
                    outputs=outputs,
                )
            )

        run = handle.repo.update_pipeline_run(
            run.id,
            status=RunStatus.SUCCEEDED,
            steps_summary=[s.model_dump(mode="json") for s in completed_steps],
            ended_at=utc_now(),
        )
        handle.audit.append(
            handle.case.id,
            actor_id,
            "pipeline_run_completed",
            payload={
                "pipeline_run_id": run.id,
                "pipeline_name": pipeline.name,
                "steps_count": len(completed_steps),
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)
        return PipelineRunResult(
            run=run,
            steps=completed_steps,
            pending_approval_id=None,
            step_outputs=step_outputs,
        )

    def _run_single_step(
        self,
        *,
        handle: CaseHandle,
        step: PipelineStep,
        run_id: str,
        bound_params: Mapping[str, Any],
        step_outputs: Mapping[str, Mapping[str, Any]],
        approval_id: str | None,
        actor_id: str,
    ) -> dict[str, Any]:
        if step.kind == "ingest":
            if step.source_path is None:
                raise PipelineError(f"Ingest step {step.id!r} missing 'source_path'.")
            resolved_src = Path(
                str(
                    resolve_step_value(
                        step.source_path,
                        params=bound_params,
                        step_outputs=step_outputs,
                    )
                )
            )
            check_ingest_path_not_protected(resolved_src, self._config)

            fmt_val = (
                resolve_step_value(
                    step.format_name,
                    params=bound_params,
                    step_outputs=step_outputs,
                )
                if step.format_name is not None
                else None
            )
            resolved_fmt = str(fmt_val) if fmt_val is not None and str(fmt_val) != "" else None
            resolved_map: Path | None = None
            if step.mapping_path is not None:
                map_val = resolve_step_value(
                    step.mapping_path,
                    params=bound_params,
                    step_outputs=step_outputs,
                )
                if map_val is not None and str(map_val) != "":
                    resolved_map = Path(str(map_val))
                    check_ingest_path_not_protected(resolved_map, self._config)

            tz_val = resolve_step_value(
                step.assumed_tz,
                params=bound_params,
                step_outputs=step_outputs,
            )
            resolved_tz = str(tz_val) if tz_val is not None and str(tz_val) != "" else "UTC"
            raw_skew = resolve_step_value(
                step.clock_skew_ms,
                params=bound_params,
                step_outputs=step_outputs,
            )
            try:
                resolved_skew = int(raw_skew) if raw_skew is not None else 0
            except (ValueError, TypeError) as exc:
                raise PipelineError(
                    f"Invalid clock_skew_ms {raw_skew!r} on step {step.id!r}."
                ) from exc

            self._policy.enforce(
                handle,
                PolicyRequest(
                    tool_name="core__ingest",
                    risk_tier=RiskTier.LOCAL_READ,
                    proposed_args={"source_path": str(resolved_src)},
                    pipeline_run_id=run_id,
                    actor_id=actor_id,
                ),
                approval_id=approval_id,
            )
            res = self._ingestion.ingest_file(
                handle,
                resolved_src,
                format_name=resolved_fmt,
                mapping_path=resolved_map,
                assumed_tz=resolved_tz,
                clock_skew_ms=resolved_skew,
                force=step.force,
                actor_id=actor_id,
            )
            return {
                "artifact_id": res.artifact.id,
                "artifact_sha256": res.artifact.sha256,
                "events_inserted": res.events_inserted,
                "entities_extracted": res.entities_extracted,
                "edges_created": res.edges_created,
            }

        if step.kind == "sql_hunt":
            if step.hunt is None:
                raise PipelineError(f"SQL hunt step {step.id!r} missing 'hunt'.")
            hunt_name = str(
                resolve_step_value(step.hunt, params=bound_params, step_outputs=step_outputs)
            )
            hunt_def = self._registry.hunts.get(hunt_name)
            if hunt_def is None:
                raise PipelineError(f"Unknown SQL hunt {hunt_name!r} in step {step.id!r}.")
            resolved_params = resolve_step_value(
                step.params,
                params=bound_params,
                step_outputs=step_outputs,
            )
            self._policy.enforce(
                handle,
                PolicyRequest(
                    tool_name=f"hunt__{hunt_def.name}",
                    risk_tier=RiskTier.LOCAL_READ,
                    proposed_args={"hunt": hunt_def.name, "params": resolved_params},
                    pipeline_run_id=run_id,
                    actor_id=actor_id,
                ),
                approval_id=approval_id,
            )
            qres = run_sql_hunt(
                handle.timeline,
                hunt_def,
                resolved_params,
                case_id=handle.case.id,
                max_rows=step.max_rows,
                timeout_seconds=step.timeout_seconds,
            )
            return {
                "row_count": qres.row_count,
                "columns": qres.columns,
                "rows": qres.rows,
                "truncated": qres.truncated,
            }

        # cli_wrapper
        if step.wrapper is None:
            raise PipelineError(f"CLI wrapper step {step.id!r} missing 'wrapper'.")
        wrapper_name = str(
            resolve_step_value(step.wrapper, params=bound_params, step_outputs=step_outputs)
        )
        wrapper_def = self._registry.wrappers.get(wrapper_name)
        if wrapper_def is None:
            raise PipelineError(f"Unknown CLI wrapper {wrapper_name!r} in step {step.id!r}.")
        resolved_params = resolve_step_value(
            step.params,
            params=bound_params,
            step_outputs=step_outputs,
        )
        ptr = self._cli_runner.run(
            handle,
            wrapper_def,
            resolved_params,
            approval_id=approval_id,
            pipeline_run_id=run_id,
            actor_id=actor_id,
        )
        return {
            "artifact_id": ptr.artifact_id,
            "artifact_sha256": ptr.artifact_sha256,
            "events_inserted": ptr.events_inserted,
            "entities_extracted": ptr.entities_extracted,
            "row_count": ptr.row_count,
            "size_bytes": ptr.size_bytes,
            "output_truncated": ptr.output_truncated,
        }
