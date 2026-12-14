"""Thin Typer CLI delegating case operations to `CaseManager` and secrets to `SecretStore`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer

from pivot_ir import __version__
from pivot_ir.core.case_manager import CaseManager
from pivot_ir.core.config import load_global_config
from pivot_ir.core.errors import PivotIRError
from pivot_ir.core.models import TLPLevel, format_utc_iso
from pivot_ir.core.secrets import get_secret_store, read_secret_value

app = typer.Typer(
    name="pivot",
    help="Pivot-IR: Local-first DFIR & Threat Hunting workbench.",
    no_args_is_help=True,
)
case_app = typer.Typer(help="Inspect and validate portable case directories.", no_args_is_help=True)
secret_app = typer.Typer(
    help="Manage isolated credentials in Keyring or local vault.",
    no_args_is_help=True,
)
audit_app = typer.Typer(help="Verify tamper-evident case audit chains.", no_args_is_help=True)

app.add_typer(case_app, name="case")
app.add_typer(secret_app, name="secret")
app.add_typer(audit_app, name="audit")


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"pivot-ir {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show Pivot-IR version and exit.",
        ),
    ] = False,
) -> None:
    """Pivot-IR command-line interface."""
    _ = version


def _fail(exc: PivotIRError) -> None:
    typer.echo(f"Error: {exc}", err=True)
    raise typer.Exit(code=1) from exc


def _manager() -> CaseManager:
    config = load_global_config()
    return CaseManager(config)


def _emit_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, ensure_ascii=False))


@app.command("init")
def init_case(
    name: Annotated[str, typer.Argument(help="Human-readable name for the new case.")],
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    tlp: Annotated[
        TLPLevel | None,
        typer.Option(
            "--tlp",
            help="TLP 2.0 classification (RED, AMBER+STRICT, AMBER, GREEN, CLEAR).",
        ),
    ] = None,
    offline_only: Annotated[
        bool | None,
        typer.Option(
            "--offline-only/--online-allowed",
            help="Enforce strict air-gapped offline_only policy.",
        ),
    ] = None,
    sanitization: Annotated[
        bool,
        typer.Option(
            "--sanitization/--no-sanitization",
            help="Enable reversible entity alias sanitization for outbound LLM calls.",
        ),
    ] = False,
    description: Annotated[
        str,
        typer.Option("--description", help="Optional case description."),
    ] = "",
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Initialize a new portable case directory."""
    try:
        mgr = _manager()
        with mgr.init_case(
            name,
            cases_dir=cases_dir,
            tlp_level=tlp,
            offline_only=offline_only,
            sanitization_enabled=sanitization,
            description=description,
        ) as handle:
            payload = {
                "case_id": handle.case.id,
                "name": handle.case.name,
                "case_dir": str(handle.case_dir.resolve()),
                "tlp_level": handle.case.tlp_level.value,
                "offline_only": handle.case.offline_only,
                "sanitization_enabled": handle.case.sanitization_enabled,
                "schema_version": handle.manifest.schema_version,
                "audit_head_seq": handle.manifest.audit_head_seq,
                "audit_head_hash": handle.manifest.audit_head_hash,
                "created_at": format_utc_iso(handle.case.created_at),
            }
        if as_json:
            _emit_json(payload)
        else:
            typer.echo(f"Initialized case {payload['case_id']} at {payload['case_dir']}")
    except PivotIRError as exc:
        _fail(exc)


@case_app.command("list")
def case_list(
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """List portable cases in the configured cases directory."""
    try:
        mgr = _manager()
        manifests = mgr.list_cases(cases_dir=cases_dir)
        items = [
            {
                "case_id": m.case_id,
                "name": m.name,
                "tlp_level": m.tlp_level.value,
                "offline_only": m.offline_only,
                "schema_version": m.schema_version,
                "audit_head_seq": m.audit_head_seq,
                "created_at": format_utc_iso(m.created_at),
            }
            for m in manifests
        ]
        if as_json:
            _emit_json(items)
        else:
            if not items:
                typer.echo("No cases found.")
                return
            for item in items:
                typer.echo(
                    f"{item['case_id']}  name={item['name']!r}  "
                    f"tlp={item['tlp_level']}  offline={item['offline_only']}"
                )
    except PivotIRError as exc:
        _fail(exc)


@case_app.command("info")
def case_info(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Validate and inspect metadata and counts for a case."""
    try:
        mgr = _manager()
        info = mgr.get_case_info(case, cases_dir=cases_dir)
        if as_json:
            _emit_json(info)
        else:
            typer.echo(f"Case ID: {info['case_id']}")
            typer.echo(f"Name: {info['name']}")
            typer.echo(f"Directory: {info['case_dir']}")
            typer.echo(f"TLP: {info['tlp_level']}  Offline Only: {info['offline_only']}")
            typer.echo(
                f"Artifacts: {info['artifact_count']}  Events: {info['event_count']}  "
                f"Entities: {info['entity_count']}  Findings: {info['finding_count']}"
            )
            typer.echo(f"Audit Head: seq={info['audit_head_seq']} hash={info['audit_head_hash']}")
            for warning in info["warnings"]:
                typer.echo(f"Warning: {warning}", err=True)
    except PivotIRError as exc:
        _fail(exc)


@case_app.command("validate")
def case_validate(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    no_reset_proposals: Annotated[
        bool,
        typer.Option(
            "--no-reset-proposals",
            help="Inspect proposals without resetting imported 'validated' rows to 'staged'.",
        ),
    ] = False,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Run fail-closed 4-stage integrity validation on a portable case directory."""
    try:
        mgr = _manager()
        report = mgr.validate_case(
            case,
            cases_dir=cases_dir,
            reset_proposals=not no_reset_proposals,
        )
        payload = {
            "case_id": report.case_id,
            "case_dir": str(report.case_dir.resolve()),
            "valid": report.valid,
            "schema_version": report.schema_version,
            "proposals_reset": report.proposals_reset,
            "warnings": report.warnings,
        }
        if as_json:
            _emit_json(payload)
        else:
            typer.echo(
                f"VALID: {report.case_id} (schema v{report.schema_version}, "
                f"proposals_reset={report.proposals_reset})"
            )
            for warning in report.warnings:
                typer.echo(f"Warning: {warning}", err=True)
    except PivotIRError as exc:
        _fail(exc)


@secret_app.command("set")
def secret_set(
    name: Annotated[str, typer.Argument(help="Secret identifier (e.g., VIRUSTOTAL_API_KEY).")],
    vault_only: Annotated[
        bool,
        typer.Option("--vault-only", help="Use encrypted local vault.enc instead of OS keyring."),
    ] = False,
    value_fd: Annotated[
        int | None,
        typer.Option("--value-fd", help="Read secret value from an open file descriptor."),
    ] = None,
) -> None:
    """Store a secret securely via TTY prompt, piped stdin, or `--value-fd`."""
    try:
        config = load_global_config()
        store = get_secret_store(config, vault_only=vault_only)
        secret_value = read_secret_value(value_fd=value_fd, prompt=f"Secret value for {name}: ")
        store.set_secret(name, secret_value)
        typer.echo(f"Stored secret {name!r} in {store.backend_name} store.")
    except PivotIRError as exc:
        _fail(exc)


@secret_app.command("list")
def secret_list(
    vault_only: Annotated[
        bool,
        typer.Option("--vault-only", help="Use encrypted local vault.enc instead of OS keyring."),
    ] = False,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """List stored secret names (values are never printed)."""
    try:
        config = load_global_config()
        store = get_secret_store(config, vault_only=vault_only)
        names = store.list_secrets()
        if as_json:
            _emit_json({"backend": store.backend_name, "secrets": names})
        else:
            if not names:
                typer.echo(f"No secrets stored in {store.backend_name} store.")
                return
            for secret_name in names:
                typer.echo(secret_name)
    except PivotIRError as exc:
        _fail(exc)


@secret_app.command("delete")
def secret_delete(
    name: Annotated[str, typer.Argument(help="Secret identifier to delete.")],
    vault_only: Annotated[
        bool,
        typer.Option("--vault-only", help="Use encrypted local vault.enc instead of OS keyring."),
    ] = False,
) -> None:
    """Delete a stored secret by name."""
    try:
        config = load_global_config()
        store = get_secret_store(config, vault_only=vault_only)
        removed = store.delete_secret(name)
        if not removed:
            typer.echo(f"Secret {name!r} not found in {store.backend_name} store.", err=True)
            raise typer.Exit(code=1)
        typer.echo(f"Deleted secret {name!r} from {store.backend_name} store.")
    except PivotIRError as exc:
        _fail(exc)


@audit_app.command("verify")
def audit_verify(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Verify the cryptographic `audit_log` hash chain and `case.json` head anchor."""
    try:
        mgr = _manager()
        result = mgr.verify_audit(case, cases_dir=cases_dir)
        payload = {
            "case_id": result.case_id,
            "valid": result.valid,
            "entry_count": result.entry_count,
            "head_seq": result.head_seq,
            "head_hash": result.head_hash,
            "verified_at": format_utc_iso(result.verified_at),
        }
        if as_json:
            _emit_json(payload)
        else:
            typer.echo(
                f"AUDIT OK: {result.case_id} ({result.entry_count} entries, "
                f"head_seq={result.head_seq})"
            )
    except PivotIRError as exc:
        _fail(exc)
