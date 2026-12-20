"""Regression and adversarial tests for all 6 Phase 1/2 carryover fixes."""

from __future__ import annotations

import ast
import importlib
import json
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pivot_ir.cli.main import app
from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.case_manager import CaseHandle, CaseManager
from pivot_ir.core.case_validator import CaseValidator
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import (
    CaseIntegrityError,
    IngestionError,
    PolicyDeniedError,
    SQLSandboxError,
)
from pivot_ir.core.models import EntityKind
from pivot_ir.core.sql_sandbox import validate_hunt_sql
from pivot_ir.core.sqlite_store import verify_audit_trigger_ddl
from pivot_ir.ingest.base import ParseContext
from pivot_ir.ingest.ioc import IOCExtractor
from pivot_ir.ingest.normalizers.evtx import EvtxNormalizer


def test_find_p1_03_settings_split_brain_and_non_bool_rejected(
    case_handle: CaseHandle,
) -> None:
    """Out-of-band mutation of `cases.settings_json` or non-bool policy flags fails validation."""
    case_dir = case_handle.case_dir
    case_id = case_handle.case.id
    case_handle.close()

    conn = sqlite3.connect(str(case_dir / "case.db"))
    try:
        conn.execute(
            "UPDATE cases SET settings_json = ? WHERE id = ?",
            (json.dumps({"allow_hash_only_osint": True}), case_id),
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(CaseIntegrityError, match="settings mismatch"):
        CaseValidator().validate(case_dir)

    # Also verify non-bool policy flag fails even if both stores match.
    manifest = load_case_manifest(case_dir)
    bad_settings = {"allow_hash_only_osint": "true"}
    (case_dir / "case.json").write_text(
        json.dumps(
            {
                **json.loads((case_dir / "case.json").read_text(encoding="utf-8")),
                "settings": bad_settings,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    conn = sqlite3.connect(str(case_dir / "case.db"))
    try:
        conn.execute(
            "UPDATE cases SET settings_json = ? WHERE id = ?",
            (json.dumps(bad_settings), manifest.case_id),
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(CaseIntegrityError, match="must be a JSON boolean"):
        CaseValidator().validate(case_dir)


def test_find_p1_03_update_case_settings_dual_write_and_audit(
    case_manager: CaseManager,
    case_handle: CaseHandle,
) -> None:
    """`update_case_settings` dual-writes SQLite, `case.json`, and hash-chained `audit_log`."""
    with pytest.raises(PolicyDeniedError, match="strict boolean"):
        case_manager.update_case_settings(case_handle, {"allow_hash_only_osint": "true"})
    with pytest.raises(PolicyDeniedError, match="strict boolean"):
        case_manager.update_case_settings(case_handle, {"allow_external_uploads": 1})

    updated = case_manager.update_case_settings(case_handle, {"allow_hash_only_osint": True})
    assert updated.settings["allow_hash_only_osint"] is True
    assert case_handle.manifest.settings["allow_hash_only_osint"] is True

    entries = case_handle.repo.list_audit_entries(case_handle.case.id)
    assert any(e.action_type == "case_settings_updated" for e in entries)

    case_dir = case_handle.case_dir
    case_handle.close()
    assert CaseValidator().validate(case_dir).valid is True
    assert case_manager.verify_audit(case_dir).valid is True


def test_find_p2_01_evtx_no_runtime_stdlib_etree_import(tmp_path: Path) -> None:
    """`evtx.py` has zero runtime imports from `xml.etree.ElementTree`."""
    evtx_mod = importlib.import_module("pivot_ir.ingest.normalizers.evtx")
    evtx_py = Path(str(evtx_mod.__file__))
    tree = ast.parse(evtx_py.read_text(encoding="utf-8"))

    type_checking_nodes: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Name)
            and node.test.id == "TYPE_CHECKING"
        ):
            for child in ast.walk(node):
                type_checking_nodes.add(id(child))

    runtime_etree_imports: list[str] = []
    for node in ast.walk(tree):
        if id(node) in type_checking_nodes:
            continue
        if isinstance(node, ast.ImportFrom) and node.module and "xml.etree" in node.module:
            runtime_etree_imports.append(node.module)
        if isinstance(node, ast.Import):
            for alias in node.names:
                if "xml.etree" in alias.name:
                    runtime_etree_imports.append(alias.name)

    assert runtime_etree_imports == []

    bad_xml = tmp_path / "malformed.xml"
    bad_xml.write_text("<Events><Event><Broken></Events>", encoding="utf-8")
    ctx = ParseContext(
        case_id="case_test_1",
        artifact_id="art_1",
        artifact_sha256="0" * 64,
        original_name="malformed.xml",
    )
    with pytest.raises(IngestionError):
        list(EvtxNormalizer().parse(bad_xml, context=ctx))


def test_find_p2_02_ioc_extractor_masks_iso_timestamps_and_digit_tlds() -> None:
    """ISO-8601 timestamps and digit-leading TLDs must not emit bogus domain IOCs."""
    extractor = IOCExtractor()
    sample = "2026-01-15T10:00:00.000000Z connected to c2.evil.example and saw 00[.]000000z"
    observables = extractor.extract_text_observables(sample)
    domains = [val.lower() for kind, val in observables if kind == EntityKind.DOMAIN]
    assert "c2.evil.example" in domains
    assert not any("000000z" in d for d in domains)


def test_find_p2_03_trigger_comments_and_spaced_virtual_table_rejected(
    case_handle: CaseHandle,
) -> None:
    """Comment-smuggled trigger DDL and multi-space `VIRTUAL TABLE` are rejected."""
    sneaky_ddl = (
        "CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log "
        "/* -- */ WHEN 0 /*\n*/ BEGIN SELECT RAISE(ABORT, 'nope'); END"
    )
    assert verify_audit_trigger_ddl("audit_log_no_update", "audit_log", sneaky_ddl) is False
    assert (
        verify_audit_trigger_ddl(
            "audit_log_no_update",
            "audit_log",
            "CREATE TRIGGER audit_log_no_update -- comment\n"
            "BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'nope'); END",
        )
        is False
    )

    case_dir = case_handle.case_dir
    case_handle.close()

    conn = sqlite3.connect(str(case_dir / "case.db"))
    try:
        conn.execute("CREATE   VIRTUAL   TABLE  evil_fts USING fts5(content)")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(CaseIntegrityError, match="VIRTUAL TABLE"):
        CaseValidator().validate(case_dir)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT sleep_ms(10) FROM events",
        "SELECT write_log('x') FROM events",
        "SELECT current_catalog() FROM events",
        "SELECT current_schemas(true) FROM events",
    ],
)
def test_find_p2_04_forbidden_duckdb_functions_blocked(sql: str) -> None:
    """Newly blocked DuckDB introspection/side-effect functions raise `SQLSandboxError`."""
    with pytest.raises(SQLSandboxError):
        validate_hunt_sql(sql)


def test_find_p2_05_cli_case_info_and_list_sanitize_ansi_osc(
    tmp_config: GlobalConfig,
    case_manager: CaseManager,
) -> None:
    """ANSI/OSC escape sequences in case names are stripped from human CLI output."""
    evil_name = "Incident\x1b]0;PWN\x07\x1b[31mRED\x1b[0m"
    with case_manager.init_case(evil_name) as handle:
        case_id = handle.case.id

    runner = CliRunner()
    list_res = runner.invoke(
        app,
        ["case", "list", "--cases-dir", str(tmp_config.cases_dir)],
    )
    assert list_res.exit_code == 0
    assert "\x1b" not in list_res.output
    assert "\x07" not in list_res.output

    info_res = runner.invoke(
        app,
        ["case", "info", case_id, "--cases-dir", str(tmp_config.cases_dir)],
    )
    assert info_res.exit_code == 0
    assert "\x1b" not in info_res.output
    assert "\x07" not in info_res.output
