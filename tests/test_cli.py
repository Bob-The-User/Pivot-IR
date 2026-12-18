"""End-to-end CLI tests via Typer CliRunner."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pivot_ir.cli.main import app
from pivot_ir.core.config import GlobalConfig
from tests.conftest import make_pipe_fd

runner = CliRunner()


def test_cli_full_case_and_secret_lifecycle(
    tmp_config: GlobalConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test init, case list/info/validate, secret set/list/delete, and audit verify."""
    cases_dir = tmp_config.cases_dir
    secret_val = "super-sensitive-api-key-98765"

    # --version
    ver_res = runner.invoke(app, ["--version"])
    assert ver_res.exit_code == 0
    assert "pivot-ir 0.1.0" in ver_res.output

    # pivot init --json
    init_res = runner.invoke(
        app,
        [
            "init",
            "Phishing Investigation",
            "--cases-dir",
            str(cases_dir),
            "--tlp",
            "RED",
            "--offline-only",
            "--json",
        ],
    )
    assert init_res.exit_code == 0, init_res.output
    init_data = json.loads(init_res.output)
    case_id = init_data["case_id"]
    case_dir = Path(init_data["case_dir"])
    assert init_data["tlp_level"] == "RED"
    assert init_data["offline_only"] is True

    # pivot case list --json
    list_res = runner.invoke(app, ["case", "list", "--cases-dir", str(cases_dir), "--json"])
    assert list_res.exit_code == 0
    listed = json.loads(list_res.output)
    assert len(listed) == 1
    assert listed[0]["case_id"] == case_id

    # pivot case info --json
    info_res = runner.invoke(
        app,
        ["case", "info", case_id, "--cases-dir", str(cases_dir), "--json"],
    )
    assert info_res.exit_code == 0
    info_data = json.loads(info_res.output)
    assert info_data["case_id"] == case_id
    assert info_data["audit_head_seq"] == 1

    # pivot case validate --json
    val_res = runner.invoke(
        app,
        ["case", "validate", case_id, "--cases-dir", str(cases_dir), "--json"],
    )
    assert val_res.exit_code == 0
    assert json.loads(val_res.output)["valid"] is True

    # pivot secret set --vault-only --value-fd (using single-use os.pipe FDs)
    pass_fd1 = make_pipe_fd(b"cli-vault-pass\n")
    val_fd = make_pipe_fd(secret_val.encode("utf-8") + b"\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(pass_fd1))
    try:
        set_res = runner.invoke(
            app,
            ["secret", "set", "VT_API_KEY", "--vault-only", "--value-fd", str(val_fd)],
        )
    finally:
        os.close(pass_fd1)
        os.close(val_fd)
    assert set_res.exit_code == 0, set_res.output
    assert secret_val not in set_res.output

    # pivot secret list --vault-only --json
    pass_fd2 = make_pipe_fd(b"cli-vault-pass\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(pass_fd2))
    try:
        slist_res = runner.invoke(app, ["secret", "list", "--vault-only", "--json"])
    finally:
        os.close(pass_fd2)
    assert slist_res.exit_code == 0, slist_res.output
    assert secret_val not in slist_res.output
    assert json.loads(slist_res.output)["secrets"] == ["VT_API_KEY"]

    # Ensure zero secret leakage anywhere inside cases/<case-id>/
    for file_path in case_dir.rglob("*"):
        if file_path.is_file():
            assert secret_val.encode("utf-8") not in file_path.read_bytes()

    # pivot secret delete --vault-only
    pass_fd3 = make_pipe_fd(b"cli-vault-pass\n")
    monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(pass_fd3))
    try:
        del_res = runner.invoke(app, ["secret", "delete", "VT_API_KEY", "--vault-only"])
    finally:
        os.close(pass_fd3)
    assert del_res.exit_code == 0

    # pivot audit verify --json
    aud_res = runner.invoke(
        app,
        ["audit", "verify", case_id, "--cases-dir", str(cases_dir), "--json"],
    )
    assert aud_res.exit_code == 0
    assert json.loads(aud_res.output)["valid"] is True

    # Out-of-band tamper causes pivot audit verify to exit non-zero
    conn = sqlite3.connect(str(case_dir / "case.db"))
    conn.execute("DROP TRIGGER audit_log_no_delete")
    conn.execute("DELETE FROM audit_log WHERE seq = 1")
    conn.commit()
    conn.close()

    tamper_res = runner.invoke(
        app,
        ["audit", "verify", case_id, "--cases-dir", str(cases_dir)],
    )
    assert tamper_res.exit_code != 0


def test_cli_ingest_reindex_skew_query_and_entities_e2e(tmp_config: GlobalConfig) -> None:
    """End-to-end CLI flow for ingest, reindex, negative skew, query, entities, and audit."""
    cases_dir = tmp_config.cases_dir
    fixtures_dir = Path(__file__).parent / "fixtures"

    init_res = runner.invoke(
        app,
        ["init", "CLI Hunt", "--cases-dir", str(cases_dir), "--json"],
    )
    assert init_res.exit_code == 0, init_res.output
    case_id = json.loads(init_res.output)["case_id"]

    # pivot ingest --json
    ing_res = runner.invoke(
        app,
        [
            "ingest",
            case_id,
            str(fixtures_dir / "sample.jsonl"),
            "--cases-dir",
            str(cases_dir),
            "--json",
        ],
    )
    assert ing_res.exit_code == 0, ing_res.output
    ing_data = json.loads(ing_res.output)
    assert ing_data["events_inserted"] == 3
    art_id = ing_data["artifact"]["id"]

    # pivot reindex --json
    re_res = runner.invoke(
        app,
        ["reindex", case_id, "--cases-dir", str(cases_dir), "--json"],
    )
    assert re_res.exit_code == 0, re_res.output
    re_data = json.loads(re_res.output)
    assert re_data["artifacts_processed"] == 1
    assert re_data["events_inserted"] == 3

    # pivot skew -- -5000 --json
    skew_res = runner.invoke(
        app,
        ["skew", case_id, art_id, "--cases-dir", str(cases_dir), "--json", "--", "-5000"],
    )
    assert skew_res.exit_code == 0, skew_res.output
    skew_data = json.loads(skew_res.output)
    assert skew_data["new_clock_skew_ms"] == -5000

    # pivot query inline SQL --json
    q_res = runner.invoke(
        app,
        [
            "query",
            case_id,
            "SELECT action, clock_skew_ms FROM effective_events ORDER BY effective_timestamp_utc",
            "--cases-dir",
            str(cases_dir),
            "--json",
        ],
    )
    assert q_res.exit_code == 0, q_res.output
    q_data = json.loads(q_res.output)
    assert q_data["row_count"] == 3
    assert q_data["rows"][0][1] == -5000

    # pivot query --hunt ... -p action=network_connect --json
    hunt_res = runner.invoke(
        app,
        [
            "query",
            case_id,
            "--hunt",
            str(fixtures_dir / "sample_hunt.sql"),
            "-p",
            "action=network_connect",
            "--cases-dir",
            str(cases_dir),
            "--json",
        ],
    )
    assert hunt_res.exit_code == 0, hunt_res.output
    hunt_data = json.loads(hunt_res.output)
    assert hunt_data["row_count"] == 1
    assert hunt_data["rows"][0][1] == "network_connect"

    # pivot entities --defang --json
    ent_res = runner.invoke(
        app,
        ["entities", case_id, "--defang", "--cases-dir", str(cases_dir), "--json"],
    )
    assert ent_res.exit_code == 0, ent_res.output
    ents = json.loads(ent_res.output)
    assert any("evil[.]example" in e["value"] for e in ents)

    # Terminal escape sanitization on human-readable query output
    esc_q = runner.invoke(
        app,
        [
            "query",
            case_id,
            "SELECT chr(27) || ']52;c;cHJlZmFudA==' || chr(7) || 'safe' AS col",
            "--cases-dir",
            str(cases_dir),
        ],
    )
    assert esc_q.exit_code == 0, esc_q.output
    assert "\x1b" not in esc_q.output
    assert "\x07" not in esc_q.output
    assert "safe" in esc_q.output

    # Audit chain verifies cleanly after all Phase 2 CLI mutations
    aud_res = runner.invoke(
        app,
        ["audit", "verify", case_id, "--cases-dir", str(cases_dir), "--json"],
    )
    assert aud_res.exit_code == 0, aud_res.output
    assert json.loads(aud_res.output)["valid"] is True
