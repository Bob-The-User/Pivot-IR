"""Regression tests for Phase 4 carryover fixes (`FIND-P4-01`–`06`, `FIND-P4-09`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest
from typer.testing import CliRunner

from pivot_ir.cli.main import app
from pivot_ir.core.canonicalize import entity_case_id, global_entity_key
from pivot_ir.core.case_manager import CaseManager
from pivot_ir.core.config import GlobalConfig, LLMConfig, LLMProviderConfig
from pivot_ir.core.errors import AgentRuntimeError, LLMError
from pivot_ir.core.models import (
    ApprovalStatus,
    Entity,
    EntityKind,
    PipelineRun,
    RiskTier,
    RunStatus,
    TLPLevel,
)
from pivot_ir.packs.loader import PackLoader
from pivot_ir.runtime.engine import AgentRuntime, AgentToolBus
from pivot_ir.runtime.llm import LLMMessage, LLMResponse, LLMRouter, LLMToolCall, MockLLMAdapter
from pivot_ir.runtime.sanitizer import ReversibleSanitizer


class _InMemorySecrets:
    def __init__(self, data: dict[str, str] | None = None) -> None:
        self._data = dict(data or {})

    @property
    def backend_name(self) -> str:
        return "memory"

    def set_secret(self, name: str, value: str) -> None:
        self._data[name] = value

    def get_secret(self, name: str) -> str | None:
        return self._data.get(name)

    def delete_secret(self, name: str) -> bool:
        return self._data.pop(name, None) is not None

    def list_secrets(self) -> list[str]:
        return sorted(self._data.keys())


def test_find_p4_01_edited_ingest_and_pipeline_reject_vault_before_consume(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    mgr = CaseManager(tmp_config)
    registry = PackLoader(tmp_config).load()
    vault_file = tmp_config.resolved_vault_path()
    vault_file.write_bytes(b"secret-vault")
    good_file = tmp_path / "events.jsonl"
    good_file.write_text('{"timestamp":"2026-01-01T00:00:00Z","message":"ok"}\n', encoding="utf-8")

    # 1. core__ingest EDITED approval pointing to vault.enc
    llm_ingest = MockLLMAdapter(
        responses=[
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(id="tc1", name="core__ingest", arguments={"path": str(good_file)})
                ],
                provider="mock",
                model_id="m",
            ),
            LLMResponse(content="done", provider="mock", model_id="m"),
        ]
    )
    cfg = tmp_config.model_copy(
        update={
            "llm": LLMConfig(
                default_profile="mock",
                profiles={"mock": LLMProviderConfig(name="mock", provider="mock", model="m")},
            )
        }
    )
    router = LLMRouter(cfg, adapters={"mock": llm_ingest})
    runtime = AgentRuntime(cfg, registry, router)

    with mgr.init_case("Carryover Ingest", tlp_level=TLPLevel.AMBER) as handle:
        paused = runtime.run(handle, "ingest file")
        assert paused.pending_approval_id is not None
        handle.repo.decide_approval(
            paused.pending_approval_id,
            status=ApprovalStatus.EDITED,
            decided_by="analyst",
            edited_args={"path": str(vault_file)},
        )
        res = runtime.resume(handle, paused.run.id, approval_id=paused.pending_approval_id)
        assert res.run.status == RunStatus.SUCCEEDED
        consumed = [
            e
            for e in handle.repo.list_audit_entries(handle.case.id)
            if e.action_type == "approval_consumed"
        ]
        assert len(consumed) == 0

    # 2. core__run_pipeline (ingest_and_triage) EDITED approval pointing to vault.enc
    llm_pipe = MockLLMAdapter(
        responses=[
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="tc2",
                        name="core__run_pipeline",
                        arguments={
                            "pipeline_name": "ingest_and_triage",
                            "params": {"source_path": str(good_file)},
                        },
                    )
                ],
                provider="mock",
                model_id="m",
            ),
            LLMResponse(content="done", provider="mock", model_id="m"),
        ]
    )
    router2 = LLMRouter(cfg, adapters={"mock": llm_pipe})
    runtime2 = AgentRuntime(cfg, registry, router2)
    with mgr.init_case("Carryover Pipeline", tlp_level=TLPLevel.AMBER) as handle:
        paused = runtime2.run(handle, "run pipeline")
        assert paused.pending_approval_id is not None
        handle.repo.decide_approval(
            paused.pending_approval_id,
            status=ApprovalStatus.EDITED,
            decided_by="analyst",
            edited_args={
                "pipeline_name": "ingest_and_triage",
                "params": {"source_path": str(vault_file)},
            },
        )
        res = runtime2.resume(handle, paused.run.id, approval_id=paused.pending_approval_id)
        assert res.run.status == RunStatus.SUCCEEDED
        consumed = [
            e
            for e in handle.repo.list_audit_entries(handle.case.id)
            if e.action_type == "approval_consumed"
        ]
        assert len(consumed) == 0


def test_find_p4_02_llm_router_uses_custom_resolver_in_preflight(
    tmp_config: GlobalConfig,
) -> None:
    calls: list[tuple[str, int]] = []

    def custom_resolver(host: str, port: int) -> list[str]:
        calls.append((host, port))
        return ["169.254.169.254"]

    cfg = tmp_config.model_copy(
        update={
            "llm": LLMConfig(
                default_profile="cloud",
                profiles={
                    "cloud": LLMProviderConfig(
                        name="cloud",
                        provider="openai_compatible",
                        base_url="https://api.example.invalid/v1",
                        model="gpt-test",
                        api_key_secret="k",
                        is_local=False,
                    )
                },
            )
        }
    )
    router = LLMRouter(
        cfg,
        secret_store=_InMemorySecrets({"k": "sk-test"}),
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})),
        resolver=custom_resolver,
    )
    mgr = CaseManager(tmp_config)
    with mgr.init_case("Carryover Resolver", tlp_level=TLPLevel.CLEAR) as handle:
        with pytest.raises(LLMError, match="169.254.169.254"):
            router.complete(
                handle,
                [LLMMessage(role="user", content="hi")],
                role="lead-investigator",
            )
    assert ("api.example.invalid", 443) in calls


def test_find_p4_03_max_total_tokens_marks_run_failed_and_audits(
    tmp_config: GlobalConfig,
) -> None:
    registry = PackLoader(tmp_config).load()
    cfg = tmp_config.model_copy(
        update={
            "llm": LLMConfig(
                default_profile="mock",
                profiles={"mock": LLMProviderConfig(name="mock", provider="mock", model="m")},
            )
        }
    )
    llm = MockLLMAdapter(
        responses=[
            LLMResponse(
                content="",
                tool_calls=[LLMToolCall(id="t1", name="core__list_hunts", arguments={})],
                prompt_tokens=60,
                completion_tokens=60,
                total_tokens=120,
                provider="mock",
                model_id="m",
            ),
            LLMResponse(content="unreachable", provider="mock", model_id="m"),
        ]
    )
    runtime = AgentRuntime(cfg, registry, LLMRouter(cfg, adapters={"mock": llm}))
    mgr = CaseManager(tmp_config)
    with mgr.init_case("Carryover Budget", tlp_level=TLPLevel.AMBER) as handle:
        with pytest.raises(AgentRuntimeError, match="exceeded token budget"):
            runtime.run(handle, "hunt", max_total_tokens=100)
        runs = handle.repo.list_agent_runs(handle.case.id)
        assert len(runs) == 1
        assert runs[0].status == RunStatus.FAILED
        assert runs[0].ended_at is not None
        failed_events = [
            e
            for e in handle.repo.list_audit_entries(handle.case.id)
            if e.action_type == "agent_run_failed"
        ]
        assert len(failed_events) == 1


def test_find_p4_04_resume_reuses_tool_bus_pipeline_runner(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    registry = PackLoader(tmp_config).load()
    cfg = tmp_config.model_copy(
        update={
            "llm": LLMConfig(
                default_profile="mock",
                profiles={"mock": LLMProviderConfig(name="mock", provider="mock", model="m")},
            )
        }
    )
    mock_runner = MagicMock()
    dummy_pipe_run = PipelineRun(
        case_id="placeholder",
        pipeline_name="ingest_and_triage",
        status=RunStatus.SUCCEEDED,
    )
    mock_res = MagicMock()
    mock_res.pending_approval_id = None
    mock_res.step_outputs = {"step1": {"ok": True}}
    mock_res.run = dummy_pipe_run
    mock_res.steps = []
    mock_runner.resume.return_value = mock_res

    tool_bus = AgentToolBus(cfg, registry, pipeline_runner=mock_runner)
    assert tool_bus.pipeline_runner is mock_runner

    llm = MockLLMAdapter(
        responses=[LLMResponse(content="resumed ok", provider="mock", model_id="m")]
    )
    runtime = AgentRuntime(cfg, registry, LLMRouter(cfg, adapters={"mock": llm}), tool_bus=tool_bus)
    mgr = CaseManager(tmp_config)
    with mgr.init_case("Carryover Runner Reuse", tlp_level=TLPLevel.AMBER) as handle:
        # Stage a paused agent run + linked pipeline run + approved approval
        pipe_run = handle.repo.create_pipeline_run(
            PipelineRun(
                case_id=handle.case.id,
                pipeline_name="ingest_and_triage",
                status=RunStatus.AWAITING_APPROVAL,
            )
        )
        from pivot_ir.core.models import Approval
        from pivot_ir.packs.loader import BUILTIN_CORE_PACK_DIR
        _ = BUILTIN_CORE_PACK_DIR

        appr = handle.repo.create_approval(
            Approval(
                case_id=handle.case.id,
                pipeline_run_id=pipe_run.id,
                tool_name="core__ingest",
                risk_tier=RiskTier.LOCAL_SANDBOX,
                proposed_args={"path": str(tmp_path / "x.jsonl")},
                status=ApprovalStatus.PENDING,
            )
        )
        handle.repo.decide_approval(appr.id, status=ApprovalStatus.APPROVED, decided_by="analyst")

        from pivot_ir.core.models import AgentRun
        pack_hash = registry.packs["core"].pack_hash
        run = handle.repo.create_agent_run(
            AgentRun(
                case_id=handle.case.id,
                role="lead-investigator",
                pack_name="core",
                pack_hash=pack_hash,
                status=RunStatus.AWAITING_APPROVAL,
                prompt="go",
                token_usage={
                    "total_tokens": 0,
                    "checkpoint": {
                        "agent_name": "lead-investigator",
                        "effective_max_risk_tier": "local_sandbox",
                        "pending_approval_id": appr.id,
                        "pending_pipeline_run_id": pipe_run.id,
                        "pending_tool_call": {
                            "id": "tc1",
                            "name": "core__run_pipeline",
                            "arguments": {"pipeline_name": "ingest_and_triage"},
                        },
                        "remaining_tool_calls": [],
                        "messages": [{"role": "user", "content": "go"}],
                        "turns_completed": 1,
                        "max_turns": 5,
                        "max_total_tokens": 10000,
                    },
                },
            )
        )
        res = runtime.resume(handle, run.id, approval_id=appr.id)
        assert res.run.status == RunStatus.SUCCEEDED
        mock_runner.resume.assert_called_once()


def test_find_p4_05_hunt_resume_command_strips_ansi(
    tmp_config: GlobalConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import yaml

    cfg_path = tmp_config.config_dir / "pivot.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "llm": {
                    "default_profile": "mock",
                    "profiles": {
                        "mock": {"name": "mock", "provider": "mock", "model": "m"}
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    mgr = CaseManager(tmp_config)
    handle = mgr.init_case("ANSI Resume", tlp_level=TLPLevel.AMBER)
    case_dir = handle.case_dir
    handle.close()

    good_file = tmp_path / "ev.jsonl"
    good_file.write_text('{"timestamp":"2026-01-01T00:00:00Z","message":"ok"}\n', encoding="utf-8")

    class _PausingMock(MockLLMAdapter):
        def __init__(self) -> None:
            super().__init__(
                responses=[
                    LLMResponse(
                        content="",
                        tool_calls=[
                            LLMToolCall(
                                id="t1",
                                name="core__ingest",
                                arguments={"path": str(good_file)},
                            )
                        ],
                        provider="mock",
                        model_id="m",
                    )
                ]
            )

    orig_init = LLMRouter.__init__

    def _patched_init(self: LLMRouter, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("adapters", {"mock": _PausingMock()})
        orig_init(self, *args, **kwargs)

    monkeypatch.setattr(LLMRouter, "__init__", _patched_init)

    runner = CliRunner()
    dirty_case = f"{case_dir}\x1b[31mPWN\x1b[0m"
    # Even if open_case looks up by path, mock open_case to return our real case dir
    orig_open = CaseManager.open_case

    def _patched_open(self: CaseManager, ref: str, *, cases_dir: Path | None = None) -> Any:
        return orig_open(self, str(case_dir), cases_dir=cases_dir)

    monkeypatch.setattr(CaseManager, "open_case", _patched_open)

    result = runner.invoke(app, ["hunt", dirty_case, "ingest now"])
    assert result.exit_code == 2
    assert "\x1b[" not in result.output


def test_find_p4_09_sanitizer_refreshes_entities_after_mid_loop_tool(
    tmp_config: GlobalConfig,
) -> None:
    registry = PackLoader(tmp_config).load()
    cfg = tmp_config.model_copy(
        update={
            "llm": LLMConfig(
                default_profile="cloud",
                profiles={
                    "cloud": LLMProviderConfig(
                        name="cloud",
                        provider="mock",
                        model="m",
                        is_local=False,
                    )
                },
            )
        }
    )

    seen_turn_2_content: list[str] = []

    class _CapturingAdapter:
        def __init__(self) -> None:
            self.calls = 0

        def complete(
            self,
            profile: LLMProviderConfig,
            messages: Any,
            *,
            tools: Any = (),
            api_key: str | None = None,
            on_text_delta: Any = None,
            stream: bool = False,
        ) -> LLMResponse:
            self.calls += 1
            if self.calls == 1:
                return LLMResponse(
                    content="",
                    tool_calls=[LLMToolCall(id="tc1", name="core__list_hunts", arguments={})],
                    provider="mock",
                    model_id="m",
                )
            for msg in messages:
                seen_turn_2_content.append(msg.content)
            return LLMResponse(content="done", provider="mock", model_id="m")

    mgr = CaseManager(tmp_config)
    with mgr.init_case(
        "Carryover Sanitizer", tlp_level=TLPLevel.AMBER, sanitization_enabled=True
    ) as handle:
        # Wrap AgentToolBus.dispatch to insert a brand-new sensitive entity during turn 1
        bus = AgentToolBus(cfg, registry)
        orig_dispatch = bus.dispatch

        def _inserting_dispatch(**kwargs: Any) -> dict[str, Any]:
            out = orig_dispatch(**kwargs)
            eid = entity_case_id(handle.case.id, EntityKind.HOSTNAME.value, "dc01.corp.internal")
            handle.repo.upsert_entity(
                Entity(
                    id=eid,
                    case_id=handle.case.id,
                    global_entity_key=global_entity_key(
                        EntityKind.HOSTNAME.value, "dc01.corp.internal"
                    ),
                    kind=EntityKind.HOSTNAME.value,
                    canonical_value="dc01.corp.internal",
                    display_value="dc01.corp.internal",
                )
            )
            out["discovered_host"] = "dc01.corp.internal"
            return out

        bus.dispatch = _inserting_dispatch  # type: ignore[method-assign]

        adapter = _CapturingAdapter()
        router = LLMRouter(cfg, adapters={"mock": adapter})
        sanitizer = ReversibleSanitizer()
        runtime = AgentRuntime(cfg, registry, router, tool_bus=bus, sanitizer=sanitizer)
        res = runtime.run(handle, "find hosts")
        assert res.run.status == RunStatus.SUCCEEDED
        joined = "\n".join(seen_turn_2_content)
        assert "dc01.corp.internal" not in joined
        assert "[[PIVOT_ALIAS:HOST_" in joined
