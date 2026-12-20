"""Regression and adversarial tests for Phase 3 carryover fixes (FIND-P3-01 to FIND-P3-09)."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from pivot_ir.cli.main import _sanitize_terminal_text, app
from pivot_ir.core.case_manager import CaseHandle, CaseManager
from pivot_ir.core.case_validator import CaseValidator
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import (
    ApprovalRequiredError,
    CaseIntegrityError,
    PackError,
    PolicyDeniedError,
    ToolExecutionError,
)
from pivot_ir.core.models import (
    AgentRun,
    ExecutionResult,
    PolicyDecision,
    RiskTier,
    RunStatus,
    TLPLevel,
)
from pivot_ir.integrations.cli_wrapper import (
    CLIWrapperArgSpec,
    CLIWrapperDefinition,
    CLIWrapperParamSpec,
    CLIWrapperRunner,
)
from pivot_ir.packs.loader import PackLoader, compute_pack_files_manifest
from pivot_ir.policy.engine import PolicyEngine, PolicyRequest


class _NoopBackend:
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
            stdout="ok\n",
            stderr="",
        )


def test_find_p3_08_upload_guard_evaluated_before_cloud_llm(case_manager: CaseManager) -> None:
    """Gate 1 (`uploads_raw_artifact`) must fire before cloud LLM Gate 2 even on TLP:CLEAR."""
    engine = PolicyEngine()
    with case_manager.init_case("Clear Case", tlp_level=TLPLevel.CLEAR, offline_only=False) as h:
        ev = engine.evaluate(
            h.case,
            PolicyRequest(
                tool_name="llm__openai__upload",
                is_cloud_llm=True,
                uploads_raw_artifact=True,
            ),
        )
        assert ev.decision == PolicyDecision.DENY
        assert ev.matched_rule == "upload_guard_deny"


def test_find_p3_09a_concurrent_approval_consumption_atomic(case_handle: CaseHandle) -> None:
    """Two concurrent threads enforcing the same approved ID yield exactly 1 success."""
    engine = PolicyEngine()
    req = PolicyRequest(
        tool_name="cli__strings",
        risk_tier=RiskTier.LOCAL_SANDBOX,
        proposed_args={"target": "art_1"},
    )
    with pytest.raises(ApprovalRequiredError) as exc_info:
        engine.enforce(case_handle, req)
    apr_id = exc_info.value.approval_id
    engine.approve(case_handle, apr_id, decided_by="lead")

    barrier = threading.Barrier(2)
    successes: list[str] = []
    denials: list[str] = []
    lock = threading.Lock()

    def _worker() -> None:
        barrier.wait()
        try:
            engine.enforce(case_handle, req, approval_id=apr_id)
            with lock:
                successes.append("ok")
        except PolicyDeniedError as exc:
            with lock:
                denials.append(str(exc))

    t1 = threading.Thread(target=_worker)
    t2 = threading.Thread(target=_worker)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    assert len(successes) == 1
    assert len(denials) == 1
    assert "already been consumed" in denials[0]

    consumed = [
        e
        for e in case_handle.repo.list_audit_entries(case_handle.case.id)
        if e.action_type == "approval_consumed"
    ]
    assert len(consumed) == 1


def test_find_p3_09a_deny_cancels_linked_agent_run(case_handle: CaseHandle) -> None:
    """Denying an approval linked to an AWAITING_APPROVAL AgentRun cancels that run."""
    engine = PolicyEngine()
    run = case_handle.repo.create_agent_run(
        AgentRun(
            case_id=case_handle.case.id,
            role="lead-investigator",
            pack_name="core",
            pack_hash="a" * 64,
            status=RunStatus.AWAITING_APPROVAL,
            prompt="investigate",
        )
    )
    with pytest.raises(ApprovalRequiredError) as exc_info:
        engine.enforce(
            case_handle,
            PolicyRequest(
                tool_name="cli__strings",
                risk_tier=RiskTier.LOCAL_SANDBOX,
                proposed_args={"target": "art_1"},
                agent_run_id=run.id,
            ),
        )
    engine.deny(case_handle, exc_info.value.approval_id, decided_by="lead", reason="unsafe")
    updated = case_handle.repo.get_agent_run(run.id)
    assert updated is not None
    assert updated.status == RunStatus.CANCELLED
    assert any(
        e.action_type == "agent_run_cancelled"
        for e in case_handle.repo.list_audit_entries(case_handle.case.id)
    )


def test_find_p3_09b_pack_loader_blocks_nested_case_ancestor(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    """Pack directory nested under an ancestor containing `case.json` outside cases_dir fails."""
    fake_case = tmp_path / "external_case"
    fake_case.mkdir()
    (fake_case / "case.json").write_text("{}", encoding="utf-8")

    nested_pack = fake_case / "subdir" / "evil_pack"
    (nested_pack / "hunts").mkdir(parents=True)
    (nested_pack / "hunts" / "ok.sql").write_text(
        "SELECT event_id FROM effective_events LIMIT 1",
        encoding="utf-8",
    )
    files = compute_pack_files_manifest(nested_pack)
    (nested_pack / "pack.yaml").write_text(
        yaml.safe_dump(
            {
                "name": "evil_pack",
                "version": "0.1.0",
                "files": files,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(PackError, match="case.json"):
        PackLoader(tmp_config, extra_trusted_packs=[nested_pack]).load()


def test_find_p3_04_and_07_corrupt_sqlite_and_bool_int_drift(case_handle: CaseHandle) -> None:
    """Settings drift `True` vs `1` and corrupt SQLite trigger DDL raise `CaseIntegrityError`."""
    case_dir = case_handle.case_dir
    case_id = case_handle.case.id
    case_handle.close()

    # 1. Settings drift True (case.json) vs 1 (case.db)
    case_json_path = case_dir / "case.json"
    manifest_raw = json.loads(case_json_path.read_text(encoding="utf-8"))
    manifest_raw["settings"] = {"allow_hash_only_osint": True}
    case_json_path.write_text(json.dumps(manifest_raw, indent=2), encoding="utf-8")

    conn = sqlite3.connect(str(case_dir / "case.db"))
    try:
        conn.execute(
            "UPDATE cases SET settings_json = ? WHERE id = ?",
            (json.dumps({"allow_hash_only_osint": 1}), case_id),
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(CaseIntegrityError, match="settings mismatch"):
        CaseValidator().validate(case_dir)

    # 2. Corrupt SQLite file raises CaseIntegrityError (never raw sqlite3.DatabaseError)
    (case_dir / "case.db").write_bytes(b"NOT A SQLITE DATABASE" * 100)
    with pytest.raises(CaseIntegrityError):
        CaseValidator().validate(case_dir)


def test_find_p3_05_edited_invalid_args_rejected_before_consume(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
) -> None:
    """Invalid EDITED args (`-e`) log `cli_wrapper_rejected` without consuming approval."""
    wrapper = CLIWrapperDefinition(
        name="echo_test",
        binary="echo",
        risk_tier=RiskTier.LOCAL_SANDBOX,
        params=[CLIWrapperParamSpec(name="needle", type="ioc_string", required=True)],
        args=[CLIWrapperArgSpec(kind="param", param="needle")],
    )
    runner = CLIWrapperRunner(tmp_config, backend=_NoopBackend())
    with pytest.raises(ApprovalRequiredError) as exc_info:
        runner.run(case_handle, wrapper, {"needle": "evil.example"})
    apr_id = exc_info.value.approval_id

    PolicyEngine().approve(
        case_handle,
        apr_id,
        decided_by="analyst",
        edited_args={"needle": "-e"},
    )
    with pytest.raises(ToolExecutionError, match="Leading-dash"):
        runner.run(
            case_handle,
            wrapper,
            {"needle": "evil.example"},
            approval_id=apr_id,
        )

    entries = case_handle.repo.list_audit_entries(case_handle.case.id)
    assert any(e.action_type == "cli_wrapper_rejected" for e in entries)
    assert not any(
        e.action_type == "approval_consumed" and e.payload.get("approval_id") == apr_id
        for e in entries
    )


def test_find_p3_01_02_06_09c_cli_hardening(tmp_config: GlobalConfig) -> None:
    """Check newline preservation, pack source attribution, binary status, and `_fail` hygiene."""
    raw = "line1\x1b[31mRED\x1b[0m\r\nline2\x07\nline3"
    assert _sanitize_terminal_text(raw, preserve_newlines=True) == "line1RED\nline2\nline3"
    assert "\n" not in _sanitize_terminal_text(raw, preserve_newlines=False)

    # Create a custom user pack with its own hunt and verify packs inspect filters by pack_name.
    user_pack = tmp_config.config_dir / "packs" / "custompack"
    (user_pack / "hunts").mkdir(parents=True)
    (user_pack / "hunts" / "custom_hunt.sql").write_text(
        "SELECT event_id FROM effective_events LIMIT 5",
        encoding="utf-8",
    )
    (user_pack / "pack.yaml").write_text(
        yaml.safe_dump(
            {
                "name": "custompack",
                "version": "0.1.0",
                "files": compute_pack_files_manifest(user_pack),
            }
        ),
        encoding="utf-8",
    )

    cli = CliRunner()
    inspect_core = cli.invoke(app, ["packs", "inspect", "core", "--json"])
    assert inspect_core.exit_code == 0
    core_data = json.loads(inspect_core.output)
    assert "custom_hunt" not in core_data["hunts"]
    assert "timeline_overview" in core_data["hunts"]

    inspect_custom = cli.invoke(app, ["packs", "inspect", "custompack", "--json"])
    assert inspect_custom.exit_code == 0
    custom_data = json.loads(inspect_custom.output)
    assert custom_data["hunts"] == ["custom_hunt"]

    tools_res = cli.invoke(app, ["tools", "list", "--json"])
    assert tools_res.exit_code == 0
    tools_data = json.loads(tools_res.output)
    assert all("binary_available" in item and "binary_source" in item for item in tools_data)

    # Unknown pack name with ANSI sequence is stripped by _fail()
    fail_res = cli.invoke(app, ["packs", "inspect", "bad\x1b]0;PWN\x07pack"])
    assert fail_res.exit_code == 1
    assert "\x1b" not in fail_res.output
    assert "\x07" not in fail_res.output
