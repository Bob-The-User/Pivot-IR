"""Tests for guardrailed `AgentRuntime`, HITL pause/resume, citations, and subagents."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pivot_ir.core.canonicalize import entity_case_id, global_entity_key
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig, LLMConfig, LLMProviderConfig
from pivot_ir.core.errors import AgentRuntimeError
from pivot_ir.core.models import (
    Entity,
    EntityVerdict,
    ExecutionResult,
    FindingStatus,
    RunStatus,
)
from pivot_ir.ingest.service import IngestionService
from pivot_ir.integrations.cli_wrapper import CLIWrapperRunner
from pivot_ir.packs.loader import PackLoader
from pivot_ir.policy.engine import PolicyEngine
from pivot_ir.runtime.engine import AgentRuntime, AgentToolBus
from pivot_ir.runtime.llm import LLMResponse, LLMRouter, LLMToolCall, MockLLMAdapter


class _FakeStringsBackend:
    def execute(
        self,
        argv: Any,
        *,
        env: Any,
        cwd: Path,
        timeout_seconds: float,
        max_output_bytes: int,
    ) -> ExecutionResult:
        return ExecutionResult(
            argv=list(argv),
            returncode=0,
            stdout="http://evil.example/beacon\ncmd.exe /c whoami\n",
            stderr="",
        )


def _runtime_with_mock(
    cfg: GlobalConfig,
    responses: list[LLMResponse],
    *,
    registry: Any = None,
) -> tuple[AgentRuntime, MockLLMAdapter]:
    active_cfg = cfg.model_copy(
        update={
            "llm": LLMConfig(
                default_profile="mock",
                profiles={
                    "mock": LLMProviderConfig(
                        name="mock",
                        provider="mock",
                        model="mock-1",
                        is_local=False,
                    )
                },
            )
        }
    )
    active_reg = registry or PackLoader(active_cfg).load()
    mock = MockLLMAdapter(responses=responses)
    router = LLMRouter(active_cfg, adapters={"mock": mock})
    cli_runner = CLIWrapperRunner(active_cfg, backend=_FakeStringsBackend())
    tool_bus = AgentToolBus(active_cfg, active_reg, cli_runner=cli_runner)
    runtime = AgentRuntime(active_cfg, active_reg, router, tool_bus=tool_bus)
    return runtime, mock


def _ingest_sample(case_handle: CaseHandle, tmp_path: Path) -> tuple[str, str]:
    sample = tmp_path / "events.jsonl"
    sample.write_text(
        json.dumps(
            {
                "timestamp": "2026-01-15T10:00:00Z",
                "host": "web-prod-01",
                "user": "al",
                "action": "process_create",
                "summary": "powershell.exe -enc AAAA",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    res = IngestionService().ingest_file(case_handle, sample, format_name="jsonl")
    events = case_handle.timeline.query_effective_events(case_handle.case.id, limit=1)
    return res.artifact.id, events[0].event_id


def test_agent_runtime_hitl_pause_rehydrated_args_and_resume(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """Pause on cli__strings, verify approval, resume to SUCCEEDED, and guard pack_hash drift."""
    art_id, _evt_id = _ingest_sample(case_handle, tmp_path)
    case_handle.repo.upsert_entity(
        Entity(
            id=entity_case_id(case_handle.case.id, "hostname", "web-prod-01"),
            case_id=case_handle.case.id,
            global_entity_key=global_entity_key("hostname", "web-prod-01"),
            kind="hostname",
            canonical_value="web-prod-01",
            display_value="web-prod-01",
            verdict=EntityVerdict.INTERNAL,
        )
    )
    runtime, _mock = _runtime_with_mock(
        tmp_config,
        [
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="tc_1",
                        name="cli__strings",
                        arguments={"artifact_id": art_id, "min_length": 4},
                    )
                ],
                model_id="mock-1",
                provider="mock",
            ),
            LLMResponse(
                content="Strings triage completed.",
                model_id="mock-1",
                provider="mock",
            ),
        ],
    )
    paused = runtime.run(case_handle, "Run strings on artifact")
    assert paused.run.status == RunStatus.AWAITING_APPROVAL
    assert paused.pending_approval_id is not None

    apr = case_handle.repo.get_approval(paused.pending_approval_id)
    assert apr is not None
    assert apr.tool_name == "cli__strings"
    assert apr.proposed_args["artifact_id"] == art_id

    #Tampered pack_hash must refuse resume
    orig_hash = paused.run.pack_hash
    reg = PackLoader(tmp_config).load()
    reg.packs["core"] = reg.packs["core"].model_copy(update={"pack_hash": "0" * 64})
    drifted_rt, _ = _runtime_with_mock(tmp_config, [], registry=reg)
    PolicyEngine().approve(case_handle, apr.id, decided_by="lead")
    with pytest.raises(AgentRuntimeError, match="Pack hash"):
        drifted_rt.resume(case_handle, paused.run.id, approval_id=apr.id)
    assert orig_hash != "0" * 64

    resumed = runtime.resume(case_handle, paused.run.id, approval_id=apr.id)
    assert resumed.run.status == RunStatus.SUCCEEDED
    assert "Strings triage completed." in resumed.final_response


def test_agent_cannot_bypass_ingest_hitl_via_run_pipeline(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """`core__run_pipeline('ingest_and_triage')` pauses at AWAITING_APPROVAL before ingest."""
    sample = tmp_path / "pipe_in.jsonl"
    sample.write_text(
        json.dumps({"timestamp": "2026-01-15T10:00:00Z", "summary": "hi"}) + "\n",
        encoding="utf-8",
    )
    runtime, _ = _runtime_with_mock(
        tmp_config,
        [
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="tc_pipe",
                        name="core__run_pipeline",
                        arguments={
                            "pipeline_name": "ingest_and_triage",
                            "params": {"source_path": str(sample), "format_name": "jsonl"},
                        },
                    )
                ],
                model_id="mock-1",
                provider="mock",
            ),
            LLMResponse(content="done", model_id="mock-1", provider="mock"),
        ],
    )
    paused = runtime.run(case_handle, "Ingest and triage via pipeline")
    assert paused.run.status == RunStatus.AWAITING_APPROVAL
    assert paused.pending_approval_id is not None
    assert len(case_handle.repo.list_artifacts(case_handle.case.id)) == 0

    PolicyEngine().deny(case_handle, paused.pending_approval_id, decided_by="lead")
    run_after = case_handle.repo.get_agent_run(paused.run.id)
    assert run_after is not None
    assert run_after.status == RunStatus.CANCELLED
    with pytest.raises(AgentRuntimeError, match="cancelled"):
        runtime.resume(case_handle, paused.run.id, approval_id=paused.pending_approval_id)


def test_agent_pipeline_nested_hitl_pause_and_resume(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """`core__run_pipeline('artifact_strings_triage')` saves pending_pipeline_run_id & resumes."""
    art_id, _ = _ingest_sample(case_handle, tmp_path)
    runtime, _ = _runtime_with_mock(
        tmp_config,
        [
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="tc_sp",
                        name="core__run_pipeline",
                        arguments={
                            "pipeline_name": "artifact_strings_triage",
                            "params": {"artifact_id": art_id},
                        },
                    )
                ],
                model_id="mock-1",
                provider="mock",
            ),
            LLMResponse(content="nested done", model_id="mock-1", provider="mock"),
        ],
    )
    paused = runtime.run(case_handle, "Run artifact_strings_triage")
    assert paused.run.status == RunStatus.AWAITING_APPROVAL
    checkpoint = paused.run.token_usage["checkpoint"]
    assert checkpoint["pending_pipeline_run_id"] is not None
    assert paused.pending_approval_id is not None

    PolicyEngine().approve(case_handle, paused.pending_approval_id, decided_by="lead")
    resumed = runtime.resume(case_handle, paused.run.id, approval_id=paused.pending_approval_id)
    assert resumed.run.status == RunStatus.SUCCEEDED
    assert resumed.final_response == "nested done"


def test_agent_confirm_finding_enforces_verified_citations(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """Finding cannot be confirmed without verified event/artifact citation."""
    _art_id, evt_id = _ingest_sample(case_handle, tmp_path)
    runtime, mock = _runtime_with_mock(
        tmp_config,
        [
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="c1",
                        name="core__create_finding",
                        arguments={
                            "title": "Suspicious PS",
                            "summary": "Encoded PS",
                            "confidence": 0.9,
                        },
                    )
                ],
                model_id="mock-1",
                provider="mock",
            ),
            # Dynamically reference created finding_id in subsequent turns
            lambda **kw: LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="c2",
                        name="core__confirm_finding",
                        arguments={
                            "finding_id": json.loads(kw["messages"][-1].content)["finding_id"]
                        },
                    )
                ],
                model_id="mock-1",
                provider="mock",
            ),
            lambda **kw: LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="c3",
                        name="core__add_finding_citation",
                        arguments={
                            "finding_id": case_handle.repo.list_findings(case_handle.case.id)[0].id,
                            "target_type": "event",
                            "target_id": evt_id,
                            "excerpt": "powershell.exe",
                        },
                    )
                ],
                model_id="mock-1",
                provider="mock",
            ),
            lambda **kw: LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="c4",
                        name="core__confirm_finding",
                        arguments={
                            "finding_id": case_handle.repo.list_findings(case_handle.case.id)[0].id
                        },
                    )
                ],
                model_id="mock-1",
                provider="mock",
            ),
            LLMResponse(content="Confirmed.", model_id="mock-1", provider="mock"),
        ],
    )
    res = runtime.run(case_handle, "Create and confirm finding")
    assert res.run.status == RunStatus.SUCCEEDED
    # Turn 2 attempted confirm without citations -> returned CitationIntegrityError
    tool_msgs = [m for m in mock.captured_requests[2]["messages"] if m["role"] == "tool"]
    assert "CitationIntegrityError" in tool_msgs[1]["content"]
    findings = case_handle.repo.list_findings(case_handle.case.id)
    assert len(findings) == 1
    assert findings[0].status == FindingStatus.CONFIRMED


def test_agent_spawn_subagent_enforces_read_only_ceiling(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
) -> None:
    """Spawned timeline-hunter child cannot invoke cli__strings, ingest pipeline, or spawn."""
    runtime, mock = _runtime_with_mock(
        tmp_config,
        [
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="sp1",
                        name="core__spawn_subagent",
                        arguments={"agent_name": "timeline-hunter", "prompt": "check timeline"},
                    )
                ],
                model_id="mock-1",
                provider="mock",
            ),
            # Child attempts forbidden tools
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(id="bad1", name="cli__strings", arguments={"target": "x"}),
                    LLMToolCall(
                        id="bad2",
                        name="core__run_pipeline",
                        arguments={"pipeline_name": "ingest_and_triage", "params": {}},
                    ),
                    LLMToolCall(
                        id="bad3",
                        name="core__spawn_subagent",
                        arguments={"agent_name": "timeline-hunter", "prompt": "recurse"},
                    ),
                ],
                model_id="mock-1",
                provider="mock",
            ),
            LLMResponse(content="Child done safely.", model_id="mock-1", provider="mock"),
            LLMResponse(content="Parent complete.", model_id="mock-1", provider="mock"),
        ],
    )
    res = runtime.run(case_handle, "Delegate to timeline-hunter")
    assert res.run.status == RunStatus.SUCCEEDED
    assert len(res.child_run_ids) == 1
    child = case_handle.repo.get_agent_run(res.child_run_ids[0])
    assert child is not None
    assert child.parent_run_id == res.run.id
    assert child.role == "timeline-hunter"

    child_tool_msgs = [m for m in mock.captured_requests[2]["messages"] if m["role"] == "tool"]
    assert len(child_tool_msgs) == 3
    for m in child_tool_msgs:
        parsed = json.loads(m["content"])
        assert parsed["ok"] is False


def test_agent_tool_bounds_invalid_entity_and_resume_clamp(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """Enforce max_bytes/limit bounds, entity_ids check, and resume risk/depth/schema guards."""
    import sqlite3

    art_id, _ = _ingest_sample(case_handle, tmp_path)
    # Write a larger artifact to verify max_bytes clamping <= config.agent.max_preview_bytes
    big_file = tmp_path / "big.txt"
    big_file.write_text("A" * 10_000, encoding="utf-8")
    big_res = IngestionService().ingest_file(case_handle, big_file, format_name="text")
    big_art_id = big_res.artifact.id

    runtime, mock = _runtime_with_mock(
        tmp_config,
        [
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="b1",
                        name="core__read_artifact_preview",
                        arguments={"artifact_id": big_art_id, "max_bytes": -1},
                    ),
                    LLMToolCall(
                        id="b2",
                        name="core__read_artifact_preview",
                        arguments={"artifact_id": big_art_id, "max_bytes": 65_536},
                    ),
                    LLMToolCall(
                        id="b3",
                        name="core__get_entities",
                        arguments={"limit": -1},
                    ),
                    LLMToolCall(
                        id="b4",
                        name="core__create_finding",
                        arguments={"title": "Bad FK", "entity_ids": ["ent_nonexistent"]},
                    ),
                ],
                model_id="mock-1",
                provider="mock",
            ),
            LLMResponse(content="bounded ok", model_id="mock-1", provider="mock"),
        ],
    )
    res = runtime.run(case_handle, "Check bounds")
    assert res.run.status == RunStatus.SUCCEEDED
    tool_results = [
        json.loads(m["content"])
        for m in mock.captured_requests[1]["messages"]
        if m["role"] == "tool"
    ]
    assert tool_results[0]["ok"] is False  # max_bytes=-1 rejected
    assert tool_results[1]["ok"] is True
    assert tool_results[1]["bytes_read"] == tmp_config.agent.max_preview_bytes
    assert tool_results[1]["truncated"] is True
    assert tool_results[2]["ok"] is False  # limit=-1 rejected
    assert tool_results[3]["ok"] is False  # invalid entity_id rejected cleanly

    # Pause and tamper checkpoint.effective_max_risk_tier="containment" & depth=-5
    paused_rt, _ = _runtime_with_mock(
        tmp_config,
        [
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="p1",
                        name="cli__strings",
                        arguments={"artifact_id": art_id, "min_length": 4},
                    )
                ],
                model_id="mock-1",
                provider="mock",
            )
        ],
    )
    paused = paused_rt.run(case_handle, "Trigger pause")
    assert paused.pending_approval_id is not None

    conn = sqlite3.connect(str(case_handle.case_dir / "case.db"))
    try:
        row = conn.execute(
            "SELECT token_usage_json FROM agent_runs WHERE id = ?", (paused.run.id,)
        ).fetchone()
        tu = json.loads(row[0])
        tu["checkpoint"]["effective_max_risk_tier"] = "containment"
        tu["checkpoint"]["depth"] = -5
        conn.execute(
            "UPDATE agent_runs SET token_usage_json = ? WHERE id = ?",
            (json.dumps(tu), paused.run.id),
        )
        conn.commit()
    finally:
        conn.close()

    PolicyEngine().approve(case_handle, paused.pending_approval_id, decided_by="lead")
    resume_rt, _ = _runtime_with_mock(
        tmp_config,
        [
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="p2",
                        name="cli__strings",
                        arguments={"artifact_id": art_id, "min_length": 4},
                    )
                ],
                model_id="mock-1",
                provider="mock",
            )
        ],
    )
    repaused = resume_rt.resume(case_handle, paused.run.id)
    assert repaused.run.token_usage["checkpoint"]["effective_max_risk_tier"] == "local_sandbox"
    assert repaused.run.token_usage["checkpoint"]["depth"] == 0

    # Corrupt checkpoint pending_tool_call raises AgentRuntimeError (not raw ValidationError)
    conn = sqlite3.connect(str(case_handle.case_dir / "case.db"))
    try:
        row = conn.execute(
            "SELECT token_usage_json FROM agent_runs WHERE id = ?", (repaused.run.id,)
        ).fetchone()
        tu = json.loads(row[0])
        tu["checkpoint"]["pending_tool_call"] = {"bad": "shape"}
        conn.execute(
            "UPDATE agent_runs SET token_usage_json = ? WHERE id = ?",
            (json.dumps(tu), repaused.run.id),
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(AgentRuntimeError, match="invalid pending_tool_call"):
        resume_rt.resume(case_handle, repaused.run.id)

