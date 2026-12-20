"""Determinism, DAG validation, and HITL pause/resume tests for PipelineRunner."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import textwrap
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from pivot_ir.cli.main import app
from pivot_ir.core.case_manager import CaseHandle, CaseManager
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import PipelineError, PolicyDeniedError
from pivot_ir.core.models import RunStatus
from pivot_ir.ingest.service import IngestionService
from pivot_ir.packs.loader import PackLoader
from pivot_ir.pipelines.runner import PipelineRunner
from pivot_ir.pipelines.schema import PipelineDefinition
from pivot_ir.policy.engine import PolicyEngine

SAMPLE_JSONL = Path(__file__).resolve().parent / "fixtures" / "sample.jsonl"


def _install_fake_strings_binary(config: GlobalConfig) -> Path:
    bin_dir = config.data_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "strings"
    script.write_text(
        f"#!{sys.executable}\n"
        + textwrap.dedent(
            """
            import sys
            min_len = 4
            args = sys.argv[1:]
            idx = 0
            target = None
            while idx < len(args):
                if args[idx] == "-n":
                    min_len = int(args[idx + 1])
                    idx += 2
                elif args[idx] == "--":
                    target = args[idx + 1]
                    break
                else:
                    target = args[idx]
                    idx += 1
            data = open(target, "r", encoding="utf-8", errors="ignore").read()
            print(f"MIN_LEN={min_len}")
            for word in data.split():
                if len(word) >= min_len:
                    print(word)
            """
        ),
        encoding="utf-8",
    )
    os.chmod(script, 0o700)
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    checksum_file = bin_dir / "checksums.sha256"
    checksum_file.write_text(f"{digest}  strings\n", encoding="utf-8")
    os.chmod(checksum_file, 0o644)
    return script


def test_ingest_and_triage_is_deterministic(
    tmp_config: GlobalConfig,
    case_manager: CaseManager,
) -> None:
    """Running `ingest_and_triage` twice yields identical IDs, hashes, and SQL hunt rows."""
    registry = PackLoader(tmp_config).load()
    runner = PipelineRunner(tmp_config, registry)

    with case_manager.init_case("Det Case 1") as h1, case_manager.init_case("Det Case 2") as h2:
        r1 = runner.run(h1, "ingest_and_triage", {"source_path": str(SAMPLE_JSONL.resolve())})
        r2 = runner.run(h2, "ingest_and_triage", {"source_path": str(SAMPLE_JSONL.resolve())})

        assert r1.run.status == RunStatus.SUCCEEDED
        assert r2.run.status == RunStatus.SUCCEEDED
        assert r1.step_outputs["ingest_evidence"]["artifact_sha256"] == (
            r2.step_outputs["ingest_evidence"]["artifact_sha256"]
        )
        assert r1.step_outputs["overview"]["rows"] == r2.step_outputs["overview"]["rows"]
        assert r1.step_outputs["top_network"]["rows"] == r2.step_outputs["top_network"]["rows"]
        # Cross-case: event_id/artifact_id include case_id by design; compare all other columns
        sp1 = [[r[0], *r[3:]] for r in r1.step_outputs["suspicious_processes"]["rows"]]
        sp2 = [[r[0], *r[3:]] for r in r2.step_outputs["suspicious_processes"]["rows"]]
        assert sp1 == sp2 and len(sp1) > 0

        # Global entity keys must be identical across independent cases
        keys1 = {e.global_entity_key for e in h1.repo.list_entities(h1.case.id)}
        keys2 = {e.global_entity_key for e in h2.repo.list_entities(h2.case.id)}
        assert keys1 == keys2 and len(keys1) > 0

        # Running a second time inside the same case keeps exact Entity/Edge IDs and full rows
        ents_before = {e.id for e in h1.repo.list_entities(h1.case.id)}
        edges_before = {e.id for e in h1.repo.list_edges(h1.case.id)}
        r1_again = runner.run(h1, "ingest_and_triage", {"source_path": str(SAMPLE_JSONL.resolve())})
        assert r1_again.run.status == RunStatus.SUCCEEDED
        assert (
            r1_again.step_outputs["suspicious_processes"]["rows"]
            == r1.step_outputs["suspicious_processes"]["rows"]
        )
        assert {e.id for e in h1.repo.list_entities(h1.case.id)} == ents_before
        assert {e.id for e in h1.repo.list_edges(h1.case.id)} == edges_before


def test_pipeline_pause_tamper_edit_resume_and_deny(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
) -> None:
    """`artifact_strings_triage` pauses, blocks tampered resume, supports edited_args, and deny."""
    _install_fake_strings_binary(tmp_config)
    ingest_res = IngestionService().ingest_file(case_handle, SAMPLE_JSONL)
    art_id = ingest_res.artifact.id

    registry = PackLoader(tmp_config).load()
    runner = PipelineRunner(tmp_config, registry)
    policy = PolicyEngine()

    # 1. Pause at AWAITING_APPROVAL
    paused = runner.run(case_handle, "artifact_strings_triage", {"artifact_id": art_id})
    assert paused.run.status == RunStatus.AWAITING_APPROVAL
    assert paused.pending_approval_id is not None
    apr = case_handle.repo.get_approval(paused.pending_approval_id)
    assert apr is not None and apr.pipeline_run_id == paused.run.id

    # 2. Tampering pipeline_sha256 in memory blocks resume()
    orig_pipeline = registry.pipelines["artifact_strings_triage"]
    registry.pipelines["artifact_strings_triage"] = orig_pipeline.model_copy(
        update={"description": "TAMPERED DESCRIPTION"}
    )
    policy.approve(
        case_handle,
        paused.pending_approval_id,
        edited_args={"artifact_id": art_id, "min_length": 8},
    )
    with pytest.raises(PipelineError, match="SHA-256 changed"):
        runner.resume(case_handle, paused.run.id)

    # Restore exact pipeline and resume with edited_args -> SUCCEEDED
    registry.pipelines["artifact_strings_triage"] = orig_pipeline
    resumed = runner.resume(case_handle, paused.run.id)
    assert resumed.run.status == RunStatus.SUCCEEDED
    out_art_id = resumed.step_outputs["extract_strings"]["artifact_id"]
    out_art = case_handle.repo.get_artifact(out_art_id)
    assert out_art is not None
    out_text = (case_handle.case_dir / out_art.stored_relpath).read_text(encoding="utf-8")
    assert "MIN_LEN=8" in out_text

    # 3. Second paused run denied -> automatically marks pipeline run CANCELLED
    paused2 = runner.run(case_handle, "artifact_strings_triage", {"artifact_id": art_id})
    assert paused2.pending_approval_id is not None
    policy.deny(case_handle, paused2.pending_approval_id, reason="not needed")
    cancelled_run = case_handle.repo.get_pipeline_run(paused2.run.id)
    assert cancelled_run is not None and cancelled_run.status == RunStatus.CANCELLED
    with pytest.raises((PipelineError, PolicyDeniedError)):
        runner.resume(case_handle, paused2.run.id)


def test_cyclic_pipeline_and_dunder_template_rejected(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
) -> None:
    """Cycles, self-deps, dunder templates, and protected ingest paths fail closed."""
    with pytest.raises(ValidationError, match="Cycle detected"):
        PipelineDefinition.model_validate(
            {
                "name": "cyclic",
                "steps": [
                    {
                        "id": "a",
                        "kind": "sql_hunt",
                        "hunt": "timeline_overview",
                        "depends_on": ["b"],
                    },
                    {
                        "id": "b",
                        "kind": "sql_hunt",
                        "hunt": "timeline_overview",
                        "depends_on": ["a"],
                    },
                ],
            }
        )

    with pytest.raises(ValidationError, match="cannot depend on itself"):
        PipelineDefinition.model_validate(
            {
                "name": "self_dep",
                "steps": [
                    {
                        "id": "a",
                        "kind": "sql_hunt",
                        "hunt": "timeline_overview",
                        "depends_on": ["a"],
                    },
                ],
            }
        )

    with pytest.raises(ValidationError, match="Dunder|Unsupported template"):
        PipelineDefinition.model_validate(
            {
                "name": "dunder",
                "params": [{"name": "p", "type": "string"}],
                "steps": [
                    {
                        "id": "a",
                        "kind": "sql_hunt",
                        "hunt": "timeline_overview",
                        "params": {"keyword": "${params.__class__}"},
                    }
                ],
            }
        )

    with pytest.raises(ValidationError, match="Unclosed template"):
        PipelineDefinition.model_validate(
            {
                "name": "unclosed",
                "steps": [
                    {
                        "id": "a",
                        "kind": "sql_hunt",
                        "hunt": "timeline_overview",
                        "params": {"keyword": "${params.foo"},
                    }
                ],
            }
        )

    # Protected vault.enc path blocked on ingest step
    vault = tmp_config.resolved_vault_path()
    vault.write_bytes(b"secret")
    registry = PackLoader(tmp_config).load()
    with pytest.raises(PipelineError, match="vault"):
        PipelineRunner(tmp_config, registry).run(
            case_handle, "ingest_and_triage", {"source_path": str(vault)}
        )


def test_cli_pipeline_list_and_pause_resume_flow(
    tmp_config: GlobalConfig,
    case_manager: CaseManager,
) -> None:
    """CLI `pipeline list` and `pipeline run` (exit 2 -> approve -> --resume) work end-to-end."""
    _install_fake_strings_binary(tmp_config)
    with case_manager.init_case("CLI Pipe Case") as handle:
        case_id = handle.case.id
        art_id = IngestionService().ingest_file(handle, SAMPLE_JSONL).artifact.id

    runner = CliRunner()
    list_res = runner.invoke(app, ["pipeline", "list", "--json"])
    assert list_res.exit_code == 0
    names = [p["name"] for p in json.loads(list_res.output)]
    assert "ingest_and_triage" in names
    assert "artifact_strings_triage" in names

    pause_res = runner.invoke(
        app,
        [
            "pipeline",
            "run",
            case_id,
            "artifact_strings_triage",
            "-p",
            f"artifact_id={art_id}",
            "--cases-dir",
            str(tmp_config.cases_dir),
            "--json",
        ],
    )
    assert pause_res.exit_code == 2
    paused_data = json.loads(pause_res.output)
    run_id = paused_data["run"]["id"]
    apr_id = paused_data["pending_approval_id"]

    apr_res = runner.invoke(
        app,
        [
            "approvals",
            "approve",
            case_id,
            apr_id,
            "--cases-dir",
            str(tmp_config.cases_dir),
        ],
    )
    assert apr_res.exit_code == 0

    resume_res = runner.invoke(
        app,
        [
            "pipeline",
            "run",
            case_id,
            "--resume",
            run_id,
            "--cases-dir",
            str(tmp_config.cases_dir),
            "--json",
        ],
    )
    assert resume_res.exit_code == 0
    assert json.loads(resume_res.output)["run"]["status"] == "succeeded"
