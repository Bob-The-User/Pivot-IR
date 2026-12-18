"""Thin Typer CLI delegating case operations to `CaseManager` and secrets to `SecretStore`."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Annotated, Any

import typer

from pivot_ir import __version__
from pivot_ir.core.canonicalize import defang
from pivot_ir.core.case_manager import CaseManager
from pivot_ir.core.config import load_global_config
from pivot_ir.core.errors import CanonicalizationError, PivotIRError, SQLSandboxError
from pivot_ir.core.models import EntityKind, TLPLevel, format_utc_iso
from pivot_ir.core.secrets import get_secret_store, read_secret_value
from pivot_ir.core.sql_sandbox import parse_sql_hunt_file, run_sql_hunt
from pivot_ir.ingest.service import IngestionService

_ANSI_OSC_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b\[[0-?]*[ -/]*[@-~]"
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _sanitize_terminal_text(value: Any) -> str:
    """Strip ANSI/OSC escape sequences and C0/C1 control characters from terminal output."""
    text = "" if value is None else str(value)
    text = text.replace("\t", " ")
    text = _ANSI_OSC_RE.sub("", text)
    return _CTRL_CHARS_RE.sub("", text)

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


@app.command("ingest")
def ingest_artifact(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    path: Annotated[Path, typer.Argument(help="Path to the evidence file to ingest.")],
    format_name: Annotated[
        str | None,
        typer.Option("--format", help="Explicit normalizer name (e.g., evtx, jsonl, csv)."),
    ] = None,
    mapping: Annotated[
        Path | None,
        typer.Option("--mapping", help="Path to a declarative YAML mapping normalizer."),
    ] = None,
    tz: Annotated[
        str,
        typer.Option("--tz", help="Assumed IANA timezone for naive timestamps."),
    ] = "UTC",
    skew_ms: Annotated[
        int,
        typer.Option("--skew-ms", help="Initial clock-skew offset in milliseconds."),
    ] = 0,
    tlp: Annotated[
        TLPLevel | None,
        typer.Option("--tlp", help="TLP 2.0 classification override for this artifact."),
    ] = None,
    source_tool: Annotated[
        str,
        typer.Option("--source-tool", help="Name of the collection tool or sensor."),
    ] = "",
    force: Annotated[
        bool,
        typer.Option("--force", help="Re-ingest even if SHA-256 is already normalized."),
    ] = False,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Seal, normalize, and index an evidence artifact into a case."""
    try:
        mgr = _manager()
        svc = IngestionService()
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            result = svc.ingest_file(
                handle,
                path,
                format_name=format_name,
                mapping_path=mapping,
                assumed_tz=tz,
                clock_skew_ms=skew_ms,
                tlp_level=tlp,
                source_tool=source_tool,
                force=force,
            )
        if as_json:
            _emit_json(result.model_dump(mode="json"))
        else:
            status_word = "DEDUPLICATED" if result.deduplicated else "INGESTED"
            typer.echo(
                f"{status_word}: {result.artifact.id} ({result.normalizer_version}) "
                f"events={result.events_inserted} entities={result.entities_extracted} "
                f"edges={result.edges_created}"
            )
    except PivotIRError as exc:
        _fail(exc)


@app.command("reindex")
def reindex_artifacts(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    artifact: Annotated[
        str | None,
        typer.Option("--artifact", help="Optional single artifact ID to reindex."),
    ] = None,
    format_name: Annotated[
        str | None,
        typer.Option("--format", help="Override normalizer name for reindexing."),
    ] = None,
    mapping: Annotated[
        Path | None,
        typer.Option("--mapping", help="Override with declarative YAML mapping normalizer."),
    ] = None,
    tz: Annotated[
        str,
        typer.Option("--tz", help="Assumed IANA timezone for naive timestamps."),
    ] = "UTC",
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Deterministically reindex sealed artifacts from `artifacts/` without duplicating IDs."""
    try:
        mgr = _manager()
        svc = IngestionService()
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            result = svc.reindex(
                handle,
                artifact_id=artifact,
                format_name=format_name,
                mapping_path=mapping,
                assumed_tz=tz,
            )
        if as_json:
            _emit_json(result.model_dump(mode="json"))
        else:
            typer.echo(
                f"REINDEXED: processed={result.artifacts_processed} "
                f"failed={result.artifacts_failed} events={result.events_inserted} "
                f"entities={result.entities_extracted} edges={result.edges_created}"
            )
    except PivotIRError as exc:
        _fail(exc)


@app.command("skew")
def set_skew(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    artifact_id: Annotated[str, typer.Argument(help="Target artifact ID.")],
    clock_skew_ms: Annotated[
        int,
        typer.Argument(help="Clock-skew offset in milliseconds (use `-- -5000` for negative)."),
    ],
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Adjust non-destructive artifact clock skew (`effective_events` view only)."""
    try:
        mgr = _manager()
        svc = IngestionService()
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            result = svc.set_artifact_skew(handle, artifact_id, clock_skew_ms)
        if as_json:
            _emit_json(result.model_dump(mode="json"))
        else:
            typer.echo(
                f"SKEW UPDATED: {result.artifact_id} "
                f"{result.old_clock_skew_ms}ms -> {result.new_clock_skew_ms}ms"
            )
    except PivotIRError as exc:
        _fail(exc)


def _parse_kv_params(raw_params: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_params:
        if "=" not in item:
            raise SQLSandboxError(f"Invalid --param value {item!r}; expected KEY=VALUE.")
        key, val = item.split("=", 1)
        clean_key = key.strip()
        if not clean_key:
            raise SQLSandboxError(f"Empty parameter key in {item!r}.")
        parsed[clean_key] = val
    return parsed


@app.command("query")
def query_timeline(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    sql: Annotated[
        str | None,
        typer.Argument(help="Inline read-only DuckDB SELECT query."),
    ] = None,
    hunt: Annotated[
        Path | None,
        typer.Option("--hunt", help="Path to a parameterized .sql or .yaml hunt file."),
    ] = None,
    param: Annotated[
        list[str] | None,
        typer.Option("-p", "--param", help="Hunt parameter binding KEY=VALUE."),
    ] = None,
    limit: Annotated[
        int | None,
        typer.Option("--limit", min=1, help="Maximum rows to return."),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option("--timeout", help="Query timeout in seconds."),
    ] = None,
    max_bytes: Annotated[
        int,
        typer.Option("--max-bytes", min=1024, help="Maximum serialized result bytes."),
    ] = 2 * 1024 * 1024,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Execute an AST-sandboxed DuckDB SQL query or parameterized hunt file."""
    try:
        if (sql is None and hunt is None) or (sql is not None and hunt is not None):
            raise SQLSandboxError("Specify exactly one of inline SQL or --hunt <path>.")
        bound_params = _parse_kv_params(param or [])
        mgr = _manager()
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            if hunt is not None:
                hunt_def = parse_sql_hunt_file(hunt)
                result = run_sql_hunt(
                    handle.timeline,
                    hunt_def,
                    bound_params,
                    case_id=handle.case.id,
                    max_rows=limit,
                    max_bytes=max_bytes,
                    timeout_seconds=timeout,
                )
            elif sql is not None:
                result = handle.timeline.execute_sandboxed_query(
                    sql,
                    params=bound_params or None,
                    timeout_seconds=timeout if timeout is not None else 15.0,
                    max_rows=limit if limit is not None else 1000,
                    max_bytes=max_bytes,
                )

        if as_json:
            _emit_json(result.model_dump(mode="json"))
        else:
            if result.columns:
                typer.echo(" | ".join(_sanitize_terminal_text(c) for c in result.columns))
            for row in result.rows:
                typer.echo(" | ".join(_sanitize_terminal_text(cell) for cell in row))
            trunc = f" (truncated: {result.truncated_reason})" if result.truncated else ""
            typer.echo(f"-- {result.row_count} row(s) in {result.duration_ms}ms{trunc}")
    except PivotIRError as exc:
        _fail(exc)


@app.command("entities")
def list_case_entities(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    kind: Annotated[
        EntityKind | None,
        typer.Option("--kind", help="Filter entities by canonical kind."),
    ] = None,
    defang_iocs: Annotated[
        bool,
        typer.Option(
            "--defang/--raw",
            help="Safely defang network/email observables (default: --defang).",
        ),
    ] = True,
    limit: Annotated[
        int,
        typer.Option("--limit", min=1, help="Maximum entities to return."),
    ] = 100,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """List extracted entities and IOCs in a case."""
    try:
        mgr = _manager()
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            entities = handle.repo.list_entities(
                handle.case.id,
                kind=kind.value if kind is not None else None,
            )[:limit]

        items: list[dict[str, Any]] = []
        for ent in entities:
            if defang_iocs:
                try:
                    rendered = defang(ent.kind, ent.canonical_value)
                except CanonicalizationError:
                    rendered = ent.canonical_value
            else:
                rendered = ent.canonical_value
            items.append(
                {
                    "id": ent.id,
                    "kind": ent.kind,
                    "value": rendered,
                    "canonical_value": ent.canonical_value,
                    "display_value": ent.display_value,
                    "alias_token": ent.alias_token,
                    "verdict": ent.verdict.value,
                    "first_seen": format_utc_iso(ent.first_seen) if ent.first_seen else None,
                    "last_seen": format_utc_iso(ent.last_seen) if ent.last_seen else None,
                }
            )

        if as_json:
            _emit_json(items)
        else:
            if not items:
                typer.echo("No entities found.")
                return
            for item in items:
                typer.echo(
                    f"{_sanitize_terminal_text(item['kind']):14s} "
                    f"{_sanitize_terminal_text(item['value'])}  "
                    f"verdict={_sanitize_terminal_text(item['verdict'])}"
                )
    except PivotIRError as exc:
        _fail(exc)
