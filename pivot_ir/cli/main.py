"""Thin Typer CLI delegating case operations to `CaseManager` and secrets to `SecretStore`."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Annotated, Any, Literal

import typer

from pivot_ir import __version__
from pivot_ir.cli.proxy import DaemonProxyClient
from pivot_ir.core.canonicalize import defang
from pivot_ir.core.case_manager import CaseManager
from pivot_ir.core.config import load_global_config
from pivot_ir.core.errors import (
    AgentRuntimeError,
    ApprovalRequiredError,
    CanonicalizationError,
    PackError,
    PipelineError,
    PivotIRError,
    PolicyDeniedError,
    SQLSandboxError,
    ToolExecutionError,
)
from pivot_ir.core.models import (
    ApprovalStatus,
    CasePolicySettings,
    EntityKind,
    ProposalStatus,
    RunStatus,
    TLPLevel,
    format_utc_iso,
)
from pivot_ir.core.secrets import get_secret_store, read_secret_value
from pivot_ir.core.sql_sandbox import parse_sql_hunt_file, run_sql_hunt
from pivot_ir.crystallize.analyzer import TraceAnalyzer
from pivot_ir.crystallize.promoter import ProposalPromoter
from pivot_ir.ingest.service import IngestionService
from pivot_ir.integrations.cli_wrapper import CLIWrapperRunner, resolve_wrapper_binary
from pivot_ir.integrations.exporters.report import export_report
from pivot_ir.integrations.exporters.stix import export_stix_bundle, import_stix_bundle
from pivot_ir.integrations.exporters.timesketch import export_timesketch, import_timesketch
from pivot_ir.integrations.mcp_client import MCPClientManager
from pivot_ir.integrations.mitre import MitreAttackIndex, sync_mitre_snapshot
from pivot_ir.integrations.osint import OSINTEnrichmentService
from pivot_ir.packs.loader import PackLoader
from pivot_ir.pipelines.runner import PipelineRunner
from pivot_ir.policy.engine import PolicyEngine
from pivot_ir.runtime.engine import AgentRuntime
from pivot_ir.runtime.llm import LLMRouter

_ANSI_OSC_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b\[[0-?]*[ -/]*[@-~]"
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CTRL_CHARS_KEEP_NL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")


def _sanitize_terminal_text(value: Any, *, preserve_newlines: bool = False) -> str:
    """Strip ANSI/OSC escape sequences and C0/C1 control characters from terminal output."""
    text = "" if value is None else str(value)
    text = text.replace("\t", " ")
    text = _ANSI_OSC_RE.sub("", text)
    if preserve_newlines:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        return _CTRL_CHARS_KEEP_NL_RE.sub("", text)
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
tools_app = typer.Typer(
    help="List and run sandboxed declarative CLI wrappers.",
    no_args_is_help=True,
)
packs_app = typer.Typer(
    help="List and inspect SHA-256-pinned Packs and lazy skills.",
    no_args_is_help=True,
)
pipeline_app = typer.Typer(
    help="List and execute zero-LLM deterministic YAML pipelines.",
    no_args_is_help=True,
)
approvals_app = typer.Typer(
    help="Review, approve, or deny persistent HITL approval requests.",
    no_args_is_help=True,
)
proposals_app = typer.Typer(
    help="Analyze traces and manage quarantined workflow crystallization proposals.",
    no_args_is_help=True,
)
mcp_app = typer.Typer(
    help="Inspect and test configured namespaced MCP servers.",
    no_args_is_help=True,
)
mitre_app = typer.Typer(
    help="Query the offline SHA-256-pinned MITRE ATT&CK Enterprise index.",
    no_args_is_help=True,
)
data_app = typer.Typer(
    help="Manage offline SHA-256-pinned reference datasets.",
    no_args_is_help=True,
)

app.add_typer(case_app, name="case")
app.add_typer(secret_app, name="secret")
app.add_typer(audit_app, name="audit")
app.add_typer(tools_app, name="tools")
app.add_typer(packs_app, name="packs")
app.add_typer(pipeline_app, name="pipeline")
app.add_typer(approvals_app, name="approvals")
app.add_typer(proposals_app, name="proposals")
app.add_typer(mcp_app, name="mcp")
app.add_typer(mitre_app, name="mitre")
app.add_typer(data_app, name="data")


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
    typer.echo(f"Error: {_sanitize_terminal_text(str(exc))}", err=True)
    raise typer.Exit(code=1) from exc


def _manager() -> CaseManager:
    config = load_global_config()
    return CaseManager(config)


def _emit_json(data: Any) -> None:
    typer.echo(json.dumps(data, indent=2, ensure_ascii=False))


def _detect_proxy(
    cases_dir: Path | None = None,
    *,
    case_ref: str | None = None,
) -> DaemonProxyClient | None:
    config = load_global_config()
    return DaemonProxyClient.detect(config, cases_dir=cases_dir, case_ref=case_ref)


def _emit_proxy_approval_pause(
    *,
    data: dict[str, Any],
    case_ref: str,
    as_json: bool,
    kind: str,
    provider: str | None = None,
) -> None:
    appr_id = str(data.get("approval_id") or "")
    detail = str(data.get("detail") or "Action requires HITL approval.")
    run_id = data.get("run_id")
    appr = data.get("approval") if isinstance(data.get("approval"), dict) else None
    safe_case = _sanitize_terminal_text(case_ref)

    if kind == "hunt" and run_id:
        pause_payload: dict[str, Any] = {
            "status": RunStatus.AWAITING_APPROVAL.value,
            "agent_run_id": run_id,
            "approval_id": appr_id,
            "tool_name": appr.get("tool_name") if appr else None,
            "proposed_args": appr.get("proposed_args", {}) if appr else {},
            "resume_command": f"pivot hunt {safe_case} --resume {run_id} --approval-id {appr_id}",
        }
    elif kind == "enrich" and provider:
        pause_payload = {
            "status": RunStatus.AWAITING_APPROVAL.value,
            "approval_id": appr_id,
            "message": detail,
            "resume_command": (
                f"pivot enrich {safe_case} --provider {_sanitize_terminal_text(provider)} "
                f"--approval-id {appr_id}"
            ),
        }
    else:
        pause_payload = {
            "status": RunStatus.AWAITING_APPROVAL.value,
            "approval_id": appr_id,
            "run_id": run_id,
            "message": detail,
        }

    if as_json:
        _emit_json(pause_payload)
    else:
        if kind == "hunt" and run_id:
            typer.echo(
                f"APPROVAL REQUIRED: agent_run_id={run_id} approval_id={appr_id}",
                err=True,
            )
            if appr is not None:
                typer.echo(
                    f"  Tool: {_sanitize_terminal_text(appr.get('tool_name'))}",
                    err=True,
                )
                typer.echo(
                    "  Proposed Args: "
                    + _sanitize_terminal_text(
                        json.dumps(appr.get("proposed_args", {}), ensure_ascii=False)
                    ),
                    err=True,
                )
            typer.echo(
                f"  Resume: {_sanitize_terminal_text(str(pause_payload['resume_command']))}",
                err=True,
            )
        else:
            typer.echo(
                f"APPROVAL REQUIRED: {appr_id}  {_sanitize_terminal_text(detail)}",
                err=True,
            )
    raise typer.Exit(code=2)


@app.command("serve")
def serve_daemon(
    host: Annotated[
        str | None,
        typer.Option("--host", help="Bind host (default: 127.0.0.1 loopback only)."),
    ] = None,
    port: Annotated[
        int | None,
        typer.Option("--port", min=0, max=65535, help="Bind port (0 for ephemeral port)."),
    ] = None,
    open_browser: Annotated[
        bool,
        typer.Option("--open", help="Open Web UI via single-use 30s #bootstrap fragment."),
    ] = False,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Root directory containing portable case folders."),
    ] = None,
    allowed_origin: Annotated[
        list[str] | None,
        typer.Option("--allowed-origin", help="Additional allowed Origin URL (repeatable)."),
    ] = None,
    export_openapi: Annotated[
        Path | None,
        typer.Option(
            "--export-openapi",
            help="Write FastAPI OpenAPI JSON schema to this path and exit.",
        ),
    ] = None,
) -> None:
    """Start the local-first Pivot-IR FastAPI daemon API with single-writer DuckDB discipline."""
    import asyncio
    import os
    import signal
    import socket
    import webbrowser

    import uvicorn

    from pivot_ir.core.models import utc_now
    from pivot_ir.integrations.exporters import atomic_write_bytes
    from pivot_ir.server.app import create_app
    from pivot_ir.server.auth import AuthManager
    from pivot_ir.server.runtime_descriptor import DaemonDescriptor, DaemonRuntimeLock

    try:
        config = load_global_config()
        bind_host = (host if host is not None else config.server.host).strip()
        bind_port = port if port is not None else config.server.port
        resolved_cases_dir = (cases_dir or config.cases_dir).expanduser().resolve()

        if export_openapi is not None:
            schema_app = create_app(
                config,
                cases_dir=resolved_cases_dir,
                bind_host=bind_host,
                bound_port=bind_port or 8765,
                extra_origins=allowed_origin or (),
            )
            schema_bytes = (
                json.dumps(schema_app.openapi(), indent=2, ensure_ascii=False) + "\n"
            ).encode("utf-8")
            atomic_write_bytes(export_openapi.expanduser(), schema_bytes)
            typer.echo(f"Exported OpenAPI schema to {export_openapi}")
            return

        if bind_host.lower() not in {"127.0.0.1", "localhost", "::1"}:
            typer.echo(
                "SECURITY WARNING: Binding Pivot-IR daemon to a non-loopback address "
                f"({bind_host!r}) exposes the API beyond localhost.\n"
                "Prefer SSH port forwarding instead: "
                f"ssh -L {bind_port or 8765}:127.0.0.1:{bind_port or 8765} <user>@<host>",
                err=True,
            )

        runtime_lock = DaemonRuntimeLock(config.runtime_dir)
        runtime_lock.acquire()
        sock: socket.socket | None = None
        prev_sigterm = signal.getsignal(signal.SIGTERM)

        def _on_sigterm(_signum: int, _frame: Any) -> None:
            runtime_lock.release()
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            signal.raise_signal(signal.SIGTERM)

        signal.signal(signal.SIGTERM, _on_sigterm)
        try:
            family = socket.AF_INET6 if ":" in bind_host else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind_host, bind_port))
            sock.listen(128)
            sock.setblocking(False)
            bound_port = int(sock.getsockname()[1])

            auth_mgr = AuthManager(
                bootstrap_ttl_seconds=config.server.bootstrap_ttl_seconds,
                sse_ticket_ttl_seconds=config.server.sse_ticket_ttl_seconds,
                session_ttl_seconds=config.server.session_ttl_seconds,
            )
            asgi_app = create_app(
                config,
                cases_dir=resolved_cases_dir,
                bind_host=bind_host,
                bound_port=bound_port,
                extra_origins=allowed_origin or (),
                auth_manager=auth_mgr,
            )
            descriptor = DaemonDescriptor(
                pid=os.getpid(),
                host=bind_host,
                port=bound_port,
                token=auth_mgr.cli_token,
                cases_dir=str(resolved_cases_dir),
                started_at=utc_now(),
                version=__version__,
            )
            runtime_lock.write_descriptor(descriptor)

            url_host = (
                "127.0.0.1"
                if bind_host in {"0.0.0.0", "::"}  # noqa: S104
                else (f"[{bind_host}]" if ":" in bind_host else bind_host)
            )
            typer.echo(
                f"Pivot-IR daemon listening on http://{url_host}:{bound_port} "
                f"(cases_dir={resolved_cases_dir})"
            )
            if open_browser:
                code = auth_mgr.mint_bootstrap_code()
                webbrowser.open(f"http://{url_host}:{bound_port}/#bootstrap={code}")

            uv_config = uvicorn.Config(
                asgi_app,
                host=bind_host,
                port=bound_port,
                log_level="info",
                proxy_headers=False,
            )
            server = uvicorn.Server(uv_config)
            asyncio.run(server.serve(sockets=[sock]))
        finally:
            signal.signal(signal.SIGTERM, prev_sigterm)
            if sock is not None:
                sock.close()
            runtime_lock.release()
    except PivotIRError as exc:
        _fail(exc)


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
        proxy = _detect_proxy(cases_dir=cases_dir)
        if proxy is not None:
            with proxy:
                _status, detail = proxy.request_json(
                    "POST",
                    "/api/v1/cases",
                    json_body={
                        "name": name,
                        "description": description,
                        "tlp_level": tlp.value if tlp is not None else None,
                        "offline_only": offline_only,
                        "sanitization_enabled": sanitization,
                    },
                )
            c_obj = detail["case"]
            m_obj = detail["manifest"]
            case_dir_str = str(Path(proxy.descriptor.cases_dir) / c_obj["id"])
            payload = {
                "case_id": c_obj["id"],
                "name": c_obj["name"],
                "case_dir": case_dir_str,
                "tlp_level": c_obj["tlp_level"],
                "offline_only": c_obj["offline_only"],
                "sanitization_enabled": c_obj["sanitization_enabled"],
                "schema_version": m_obj["schema_version"],
                "audit_head_seq": m_obj["audit_head_seq"],
                "audit_head_hash": m_obj["audit_head_hash"],
                "created_at": c_obj["created_at"],
            }
        else:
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
        proxy = _detect_proxy(cases_dir=cases_dir)
        if proxy is not None:
            with proxy:
                _status, raw_items = proxy.request_json("GET", "/api/v1/cases")
            items = [
                {
                    "case_id": m["case_id"],
                    "name": m["name"],
                    "tlp_level": m["tlp_level"],
                    "offline_only": m["offline_only"],
                    "schema_version": m["schema_version"],
                    "audit_head_seq": m["audit_head_seq"],
                    "created_at": m["updated_at"],
                }
                for m in raw_items
            ]
        else:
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
                    f"{item['case_id']}  name={_sanitize_terminal_text(item['name'])!r}  "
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
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, detail = proxy.request_json("GET", f"/api/v1/cases/{cid}")
            c_obj = detail["case"]
            m_obj = detail["manifest"]
            info = {
                "case_id": c_obj["id"],
                "name": c_obj["name"],
                "case_dir": str(Path(proxy.descriptor.cases_dir) / c_obj["id"]),
                "tlp_level": c_obj["tlp_level"],
                "offline_only": c_obj["offline_only"],
                "sanitization_enabled": c_obj["sanitization_enabled"],
                "artifact_count": detail["artifact_count"],
                "event_count": detail["event_count"],
                "entity_count": detail["entity_count"],
                "finding_count": detail["finding_count"],
                "audit_head_seq": m_obj["audit_head_seq"],
                "audit_head_hash": m_obj["audit_head_hash"],
                "warnings": [],
            }
        else:
            mgr = _manager()
            info = mgr.get_case_info(case, cases_dir=cases_dir)
        if as_json:
            _emit_json(info)
        else:
            typer.echo(f"Case ID: {info['case_id']}")
            typer.echo(f"Name: {_sanitize_terminal_text(info['name'])}")
            typer.echo(f"Directory: {info['case_dir']}")
            typer.echo(f"TLP: {info['tlp_level']}  Offline Only: {info['offline_only']}")
            typer.echo(
                f"Artifacts: {info['artifact_count']}  Events: {info['event_count']}  "
                f"Entities: {info['entity_count']}  Findings: {info['finding_count']}"
            )
            typer.echo(f"Audit Head: seq={info['audit_head_seq']} hash={info['audit_head_hash']}")
            for warning in info["warnings"]:
                typer.echo(f"Warning: {_sanitize_terminal_text(warning)}", err=True)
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
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, payload = proxy.request_json(
                    "POST",
                    f"/api/v1/cases/{cid}/validate",
                    params={"reset_proposals": str(not no_reset_proposals).lower()},
                )
            if as_json:
                _emit_json(payload)
            else:
                typer.echo(
                    f"VALID: {payload['case_id']} (schema v{payload['schema_version']}, "
                    f"proposals_reset={payload['proposals_reset']})"
                )
                for warning in payload.get("warnings", []):
                    typer.echo(f"Warning: {_sanitize_terminal_text(warning)}", err=True)
            return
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
                typer.echo(f"Warning: {_sanitize_terminal_text(warning)}", err=True)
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
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            from pivot_ir.core.models import utc_now

            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, res = proxy.request_json("GET", f"/api/v1/cases/{cid}/audit/verify")
            payload = {
                "case_id": res["case_id"],
                "valid": res["valid"],
                "entry_count": res["entries_verified"],
                "head_seq": res["head_seq"],
                "head_hash": res["head_hash"],
                "verified_at": format_utc_iso(utc_now()),
            }
            if as_json:
                _emit_json(payload)
            else:
                typer.echo(
                    f"AUDIT OK: {payload['case_id']} ({payload['entry_count']} entries, "
                    f"head_seq={payload['head_seq']})"
                )
            return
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
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            form_data: dict[str, str] = {
                "assumed_tz": tz,
                "clock_skew_ms": str(skew_ms),
                "source_tool": source_tool,
                "force": "true" if force else "false",
            }
            if format_name is not None:
                form_data["format_name"] = format_name
            if mapping is not None:
                form_data["mapping_yaml"] = mapping.read_text(encoding="utf-8")
            if tlp is not None:
                form_data["tlp_level"] = tlp.value
            with proxy:
                cid = proxy.resolve_case_id(case)
                res = proxy.upload_file(f"/api/v1/cases/{cid}/artifacts", path, data=form_data)
            if as_json:
                _emit_json(res)
            else:
                status_word = "DEDUPLICATED" if res.get("deduplicated") else "INGESTED"
                art = res["artifact"]
                typer.echo(
                    f"{status_word}: {art['id']} ({res['normalizer_version']}) "
                    f"events={res['events_inserted']} entities={res['entities_extracted']} "
                    f"edges={res['edges_created']}"
                )
            return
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
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            body: dict[str, Any] = {"assumed_tz": tz}
            if artifact is not None:
                body["artifact_id"] = artifact
            if format_name is not None:
                body["format_name"] = format_name
            if mapping is not None:
                body["mapping_yaml"] = mapping.read_text(encoding="utf-8")
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, res = proxy.request_json(
                    "POST", f"/api/v1/cases/{cid}/reindex", json_body=body
                )
            if as_json:
                _emit_json(res)
            else:
                typer.echo(
                    f"REINDEXED: processed={res['artifacts_processed']} "
                    f"failed={res['artifacts_failed']} events={res['events_inserted']} "
                    f"entities={res['entities_extracted']} edges={res['edges_created']}"
                )
            return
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
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, res = proxy.request_json(
                    "PATCH",
                    f"/api/v1/cases/{cid}/timeline/skew",
                    json_body={"artifact_id": artifact_id, "clock_skew_ms": clock_skew_ms},
                )
            if as_json:
                _emit_json(res)
            else:
                typer.echo(
                    f"SKEW UPDATED: {res['artifact_id']} "
                    f"{res['old_clock_skew_ms']}ms -> {res['new_clock_skew_ms']}ms"
                )
            return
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
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            hunt_def = parse_sql_hunt_file(hunt) if hunt is not None else None
            with proxy:
                cid = proxy.resolve_case_id(case)
                resp_data = proxy.run_hunt_query(
                    cid,
                    sql=sql,
                    hunt_definition=hunt_def,
                    params=bound_params,
                    timeout_seconds=timeout,
                    max_rows=limit,
                )
            res = resp_data["result"]
            if as_json:
                _emit_json(res)
            else:
                if res.get("columns"):
                    typer.echo(" | ".join(_sanitize_terminal_text(c) for c in res["columns"]))
                for row in res.get("rows", []):
                    typer.echo(" | ".join(_sanitize_terminal_text(cell) for cell in row))
                trunc = (
                    f" (truncated: {res.get('truncated_reason')})" if res.get("truncated") else ""
                )
                typer.echo(
                    f"-- {res.get('row_count', 0)} row(s) in {res.get('duration_ms', 0)}ms{trunc}"
                )
            return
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
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            params_q: dict[str, Any] = {}
            if kind is not None:
                params_q["kind"] = kind.value
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, raw_ents = proxy.request_json(
                    "GET", f"/api/v1/cases/{cid}/entities", params=params_q
                )
            items = []
            for ent in raw_ents[:limit]:
                cval = str(ent["canonical_value"])
                if defang_iocs:
                    try:
                        rendered = defang(str(ent["kind"]), cval)
                    except CanonicalizationError:
                        rendered = cval
                else:
                    rendered = cval
                items.append(
                    {
                        "id": ent["id"],
                        "kind": ent["kind"],
                        "value": rendered,
                        "canonical_value": cval,
                        "display_value": ent.get("display_value"),
                        "alias_token": ent.get("alias_token"),
                        "verdict": ent.get("verdict"),
                        "first_seen": ent.get("first_seen"),
                        "last_seen": ent.get("last_seen"),
                    }
                )
        else:
            mgr = _manager()
            with mgr.open_case(case, cases_dir=cases_dir) as handle:
                entities = handle.repo.list_entities(
                    handle.case.id,
                    kind=kind.value if kind is not None else None,
                )[:limit]

            items = []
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


@case_app.command("policy")
def case_policy(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    allow_hash_only_osint: Annotated[
        bool | None,
        typer.Option(
            "--allow-hash-only-osint/--no-allow-hash-only-osint",
            help="Allow hash-only external OSINT lookups (as HITL) under TLP:RED/AMBER+STRICT.",
        ),
    ] = None,
    allow_external_uploads: Annotated[
        bool | None,
        typer.Option(
            "--allow-external-uploads/--no-allow-external-uploads",
            help="Degrade raw artifact uploads on AMBER/GREEN/CLEAR from DENY to HITL.",
        ),
    ] = None,
    allow_tlp_red_cloud_llm: Annotated[
        bool | None,
        typer.Option(
            "--allow-tlp-red-cloud-llm/--no-allow-tlp-red-cloud-llm",
            help="Allow cloud LLM routing under TLP:RED when sanitization_enabled=True.",
        ),
    ] = None,
    require_hitl_internal_query: Annotated[
        bool | None,
        typer.Option(
            "--require-hitl-internal-query/--no-require-hitl-internal-query",
            help="Require HITL approval for internal_query under TLP:AMBER+STRICT.",
        ),
    ] = None,
    require_hitl_clear_osint: Annotated[
        bool | None,
        typer.Option(
            "--require-hitl-clear-osint/--no-require-hitl-clear-osint",
            help="Require HITL approval for external_osint under TLP:CLEAR.",
        ),
    ] = None,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """View or update per-case deterministic policy override flags."""
    try:
        patch: dict[str, bool] = {}
        for key, val in (
            ("allow_hash_only_osint", allow_hash_only_osint),
            ("allow_external_uploads", allow_external_uploads),
            ("allow_tlp_red_cloud_llm", allow_tlp_red_cloud_llm),
            ("require_hitl_internal_query", require_hitl_internal_query),
            ("require_hitl_clear_osint", require_hitl_clear_osint),
        ):
            if val is not None:
                patch[key] = val

        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                if patch:
                    _status, detail = proxy.request_json(
                        "PATCH",
                        f"/api/v1/cases/{cid}/policy",
                        json_body={"settings": patch},
                    )
                else:
                    _status, detail = proxy.request_json("GET", f"/api/v1/cases/{cid}")
            c_obj = detail["case"]
            policy_flags = CasePolicySettings.from_case_settings(c_obj.get("settings") or {})
            payload = {
                "case_id": c_obj["id"],
                "tlp_level": c_obj["tlp_level"],
                "offline_only": c_obj["offline_only"],
                "sanitization_enabled": c_obj["sanitization_enabled"],
                "policy": policy_flags.model_dump(mode="json"),
                "updated": bool(patch),
            }
        else:
            mgr = _manager()
            with mgr.open_case(case, cases_dir=cases_dir) as handle:
                if patch:
                    updated_case = mgr.update_case_settings(handle, patch)
                else:
                    updated_case = handle.case
                policy_flags = CasePolicySettings.from_case_settings(updated_case.settings)
                payload = {
                    "case_id": updated_case.id,
                    "tlp_level": updated_case.tlp_level.value,
                    "offline_only": updated_case.offline_only,
                    "sanitization_enabled": updated_case.sanitization_enabled,
                    "policy": policy_flags.model_dump(mode="json"),
                    "updated": bool(patch),
                }
        if as_json:
            _emit_json(payload)
        else:
            typer.echo(
                f"Case: {payload['case_id']}  TLP: {payload['tlp_level']}  "
                f"offline_only={payload['offline_only']}  "
                f"sanitization_enabled={payload['sanitization_enabled']}"
            )
            for key, val in policy_flags.model_dump(mode="json").items():
                typer.echo(f"  {key}: {val}")
    except PivotIRError as exc:
        _fail(exc)


@tools_app.command("list")
def tools_list(
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """List loaded declarative CLI wrappers and their risk tiers."""
    try:
        config = load_global_config()
        registry = PackLoader(config).load()
        items: list[dict[str, Any]] = []
        for _k, w in sorted(registry.wrappers.items()):
            try:
                resolved = resolve_wrapper_binary(w.binary, config)
                bin_available = True
                bin_source: str | None = resolved.source
            except ToolExecutionError:
                bin_available = False
                bin_source = None
            items.append(
                {
                    "name": w.name,
                    "version": w.version,
                    "binary": w.binary,
                    "binary_available": bin_available,
                    "binary_source": bin_source,
                    "risk_tier": w.risk_tier.value,
                    "uploads_raw_artifact": w.uploads_raw_artifact,
                    "output_normalizer": w.output_normalizer,
                    "schema_hash": w.schema_hash(),
                    "description": w.description,
                }
            )
        if as_json:
            _emit_json(items)
        else:
            if not items:
                typer.echo("No CLI wrappers loaded.")
                return
            for item in items:
                status = "available" if item["binary_available"] else "missing"
                typer.echo(
                    f"{_sanitize_terminal_text(item['name']):16s} "
                    f"tier={_sanitize_terminal_text(item['risk_tier']):14s} "
                    f"bin={_sanitize_terminal_text(item['binary'])} ({status})  "
                    f"{_sanitize_terminal_text(item['description'])}"
                )
    except PivotIRError as exc:
        _fail(exc)


@tools_app.command("run")
def tools_run(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    wrapper_name: Annotated[str, typer.Argument(help="Loaded CLI wrapper name.")],
    param: Annotated[
        list[str] | None,
        typer.Option("-p", "--param", help="Wrapper parameter binding KEY=VALUE."),
    ] = None,
    approval_id: Annotated[
        str | None,
        typer.Option("--approval-id", help="Single-use approved HITL approval ID."),
    ] = None,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Execute a policy-gated declarative CLI wrapper and archive stdout."""
    try:
        bound_params = _parse_kv_params(param or [])
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                status_code, data = proxy.request_json(
                    "POST",
                    f"/api/v1/cases/{cid}/tools/run",
                    json_body={
                        "tool_name": wrapper_name,
                        "args": bound_params,
                        "approval_id": approval_id,
                    },
                    allow_202=True,
                )
            if status_code == 202:
                _emit_proxy_approval_pause(data=data, case_ref=case, as_json=as_json, kind="tool")
            ptr = data["pointer"]
            if as_json:
                _emit_json(ptr)
            else:
                typer.echo(
                    f"TOOL OK: {_sanitize_terminal_text(ptr['tool_name'])}  "
                    f"artifact={ptr['artifact_id']}  bytes={ptr['size_bytes']}  "
                    f"truncated={ptr['output_truncated']}"
                )
                if ptr.get("preview"):
                    typer.echo(_sanitize_terminal_text(ptr["preview"], preserve_newlines=True))
            return
        config = load_global_config()
        registry = PackLoader(config).load()
        wrapper = registry.wrappers.get(wrapper_name)
        if wrapper is None:
            raise ToolExecutionError(f"Unknown CLI wrapper: {wrapper_name!r}")
        mgr = CaseManager(config)
        runner = CLIWrapperRunner(config, ingestion_service=IngestionService())
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            pointer = runner.run(
                handle,
                wrapper,
                bound_params,
                approval_id=approval_id,
            )
        if as_json:
            _emit_json(pointer.model_dump(mode="json"))
        else:
            typer.echo(
                f"TOOL OK: {_sanitize_terminal_text(pointer.tool_name)}  "
                f"artifact={pointer.artifact_id}  bytes={pointer.size_bytes}  "
                f"truncated={pointer.output_truncated}"
            )
            if pointer.preview:
                typer.echo(_sanitize_terminal_text(pointer.preview, preserve_newlines=True))
    except ApprovalRequiredError as exc:
        if as_json:
            _emit_json(
                {
                    "status": RunStatus.AWAITING_APPROVAL.value,
                    "approval_id": exc.approval_id,
                    "message": str(exc),
                }
            )
        else:
            typer.echo(
                f"APPROVAL REQUIRED: {exc.approval_id}  {_sanitize_terminal_text(exc)}",
                err=True,
            )
        raise typer.Exit(code=2) from exc
    except PivotIRError as exc:
        _fail(exc)


@packs_app.command("list")
def packs_list(
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """List verified and loaded Pivot-IR Packs."""
    try:
        config = load_global_config()
        registry = PackLoader(config).load()
        items = [
            {
                "name": p.name,
                "version": p.version,
                "license": p.license,
                "pack_hash": p.pack_hash,
                "file_count": p.file_count,
                "is_builtin": p.is_builtin,
                "description": p.description,
            }
            for _k, p in sorted(registry.packs.items())
        ]
        if as_json:
            _emit_json(items)
        else:
            for item in items:
                origin = "builtin" if item["is_builtin"] else "user"
                typer.echo(
                    f"{_sanitize_terminal_text(item['name']):16s} "
                    f"v{_sanitize_terminal_text(item['version']):8s} "
                    f"({origin}, files={item['file_count']})  "
                    f"{_sanitize_terminal_text(item['description'])}"
                )
    except PivotIRError as exc:
        _fail(exc)


@packs_app.command("inspect")
def packs_inspect(
    pack_name: Annotated[str, typer.Argument(help="Loaded pack name (e.g., core).")],
    skill: Annotated[
        str | None,
        typer.Option("--skill", help="Lazily load and display a skill body (SHA-256 verified)."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Inspect a loaded Pack's contents or lazily view a SHA-256-verified skill body."""
    try:
        config = load_global_config()
        registry = PackLoader(config).load()
        info = registry.packs.get(pack_name)
        if info is None:
            raise PackError(f"Unknown pack: {pack_name!r}")

        if skill is not None:
            doc = registry.load_skill_body(skill)
            if doc.source_pack != pack_name:
                raise PackError(
                    f"Skill {skill!r} belongs to pack {doc.source_pack!r}, not {pack_name!r}."
                )
            payload: dict[str, Any] = doc.model_dump(mode="json")
            payload["path"] = str(doc.path)
            if as_json:
                _emit_json(payload)
            else:
                typer.echo(
                    f"Skill: {_sanitize_terminal_text(doc.name)} "
                    f"(pack={_sanitize_terminal_text(doc.source_pack)}, sha256={doc.sha256[:12]})"
                )
                typer.echo(_sanitize_terminal_text(doc.body, preserve_newlines=True))
            return

        rules = sorted(r.name for r in registry.rules.values() if r.source_pack == pack_name)
        agents = sorted(a.name for a in registry.agents.values() if a.source_pack == pack_name)
        skills = sorted(s.name for s in registry.skills.values() if s.source_pack == pack_name)
        hunts = sorted(
            name for name, src in registry.hunt_sources.items() if src == pack_name
        )
        wrappers = sorted(
            name for name, src in registry.wrapper_sources.items() if src == pack_name
        )
        pipelines = sorted(
            name for name, src in registry.pipeline_sources.items() if src == pack_name
        )
        normalizers = sorted(
            name for name, src in registry.normalizer_sources.items() if src == pack_name
        )
        pack_summary = {
            "name": info.name,
            "version": info.version,
            "description": info.description,
            "author": info.author,
            "license": info.license,
            "pack_hash": info.pack_hash,
            "file_count": info.file_count,
            "is_builtin": info.is_builtin,
            "rules": rules,
            "agents": agents,
            "skills": skills,
            "hunts": hunts,
            "wrappers": wrappers,
            "pipelines": pipelines,
            "normalizers": normalizers,
        }
        if as_json:
            _emit_json(pack_summary)
        else:
            typer.echo(
                f"Pack: {_sanitize_terminal_text(info.name)} "
                f"v{_sanitize_terminal_text(info.version)} "
                f"(hash={info.pack_hash[:16]}...)"
            )
            typer.echo(f"  Rules: {', '.join(_sanitize_terminal_text(x) for x in rules) or '-'}")
            typer.echo(f"  Agents: {', '.join(_sanitize_terminal_text(x) for x in agents) or '-'}")
            typer.echo(f"  Skills: {', '.join(_sanitize_terminal_text(x) for x in skills) or '-'}")
            if hunts:
                typer.echo(
                    "  Hunts: " + ", ".join(_sanitize_terminal_text(x) for x in hunts)
                )
            if wrappers:
                typer.echo(
                    "  Wrappers: " + ", ".join(_sanitize_terminal_text(x) for x in wrappers)
                )
            if pipelines:
                typer.echo(
                    "  Pipelines: " + ", ".join(_sanitize_terminal_text(x) for x in pipelines)
                )
            if normalizers:
                typer.echo(
                    "  Normalizers: " + ", ".join(_sanitize_terminal_text(x) for x in normalizers)
                )
    except PivotIRError as exc:
        _fail(exc)


@pipeline_app.command("list")
def pipeline_list(
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """List loaded zero-LLM deterministic YAML pipelines."""
    try:
        config = load_global_config()
        registry = PackLoader(config).load()
        items = [
            {
                "name": p.name,
                "version": p.version,
                "step_count": len(p.steps),
                "content_sha256": p.content_sha256(),
                "description": p.description,
                "params": [ps.name for ps in p.params],
            }
            for _k, p in sorted(registry.pipelines.items())
        ]
        if as_json:
            _emit_json(items)
        else:
            if not items:
                typer.echo("No pipelines loaded.")
                return
            for item in items:
                typer.echo(
                    f"{_sanitize_terminal_text(item['name']):26s} "
                    f"steps={item['step_count']}  "
                    f"{_sanitize_terminal_text(item['description'])}"
                )
    except PivotIRError as exc:
        _fail(exc)


@pipeline_app.command("run")
def pipeline_run(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    pipeline_name: Annotated[
        str | None,
        typer.Argument(help="Pipeline name to execute (omit when using --resume)."),
    ] = None,
    param: Annotated[
        list[str] | None,
        typer.Option("-p", "--param", help="Pipeline parameter binding KEY=VALUE."),
    ] = None,
    resume_run_id: Annotated[
        str | None,
        typer.Option("--resume", help="Resume a paused AWAITING_APPROVAL pipeline run ID."),
    ] = None,
    approval_id: Annotated[
        str | None,
        typer.Option("--approval-id", help="Optional explicit approval ID when resuming."),
    ] = None,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Execute or resume a zero-LLM deterministic YAML pipeline DAG."""
    try:
        config = load_global_config()
        registry = PackLoader(config).load()
        mgr = CaseManager(config)
        runner = PipelineRunner(config, registry)
        bound_params = _parse_kv_params(param or [])
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                if resume_run_id is not None:
                    status_code, data = proxy.request_json(
                        "POST",
                        f"/api/v1/cases/{cid}/pipelines/{resume_run_id}/resume",
                        json_body={"approval_id": approval_id},
                        allow_202=True,
                    )
                else:
                    if not pipeline_name:
                        raise PipelineError("Specify a pipeline name or --resume <run-id>.")
                    status_code, data = proxy.request_json(
                        "POST",
                        f"/api/v1/cases/{cid}/pipelines/run",
                        json_body={
                            "pipeline_name": pipeline_name,
                            "inputs": bound_params,
                            "approval_id": approval_id,
                        },
                        allow_202=True,
                    )
            if status_code == 202:
                _emit_proxy_approval_pause(
                    data=data, case_ref=case, as_json=as_json, kind="pipeline"
                )
            prun = data["pipeline_run"]
            if as_json:
                _emit_json(data)
            else:
                typer.echo(
                    f"PIPELINE {_sanitize_terminal_text(prun['status'].upper())}: "
                    f"{prun['id']} ({_sanitize_terminal_text(prun['pipeline_name'])})"
                )
                for step in data.get("steps", []):
                    extra = f" approval={step['approval_id']}" if step.get("approval_id") else ""
                    typer.echo(
                        f"  - {_sanitize_terminal_text(step['step_id'])} "
                        f"[{_sanitize_terminal_text(step['kind'])}]: "
                        f"{_sanitize_terminal_text(step['status'])}{extra}"
                    )
            return

        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            if resume_run_id is not None:
                result = runner.resume(handle, resume_run_id, approval_id=approval_id)
            else:
                if not pipeline_name:
                    raise PipelineError("Specify a pipeline name or --resume <run-id>.")
                result = runner.run(handle, pipeline_name, bound_params)

        if as_json:
            _emit_json(result.model_dump(mode="json"))
        else:
            typer.echo(
                f"PIPELINE {_sanitize_terminal_text(result.run.status.value.upper())}: "
                f"{result.run.id} ({_sanitize_terminal_text(result.run.pipeline_name)})"
            )
            for step in result.steps:
                extra = f" approval={step.approval_id}" if step.approval_id else ""
                typer.echo(
                    f"  - {_sanitize_terminal_text(step.step_id)} "
                    f"[{_sanitize_terminal_text(step.kind)}]: "
                    f"{_sanitize_terminal_text(step.status)}{extra}"
                )
        if result.pending_approval_id is not None:
            raise typer.Exit(code=2)
    except ApprovalRequiredError as exc:
        if as_json:
            _emit_json(
                {
                    "status": RunStatus.AWAITING_APPROVAL.value,
                    "approval_id": exc.approval_id,
                    "message": str(exc),
                }
            )
        else:
            typer.echo(
                f"APPROVAL REQUIRED: {exc.approval_id}  {_sanitize_terminal_text(exc)}",
                err=True,
            )
        raise typer.Exit(code=2) from exc
    except PivotIRError as exc:
        _fail(exc)


@approvals_app.command("list")
def approvals_list(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    status: Annotated[
        ApprovalStatus | None,
        typer.Option("--status", help="Filter approvals by lifecycle status."),
    ] = None,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """List HITL approval requests for a case."""
    try:
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            params_a: dict[str, Any] = {}
            if status is not None:
                params_a["status"] = status.value
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, resp = proxy.request_json(
                    "GET", f"/api/v1/cases/{cid}/approvals", params=params_a
                )
            raw_list = resp.get("approvals", [])
            if as_json:
                _emit_json(raw_list)
            else:
                if not raw_list:
                    typer.echo("No approvals found.")
                    return
                for a in raw_list:
                    typer.echo(
                        f"{a['id']}  status={_sanitize_terminal_text(a['status']):10s} "
                        f"tool={_sanitize_terminal_text(a['tool_name'])}  "
                        f"tier={_sanitize_terminal_text(a['risk_tier'])}"
                    )
            return
        mgr = _manager()
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            approvals = handle.repo.list_approvals(handle.case.id, status=status)
        if as_json:
            _emit_json([a.model_dump(mode="json") for a in approvals])
        else:
            if not approvals:
                typer.echo("No approvals found.")
                return
            for a in approvals:
                typer.echo(
                    f"{a.id}  status={_sanitize_terminal_text(a.status.value):10s} "
                    f"tool={_sanitize_terminal_text(a.tool_name)}  "
                    f"tier={_sanitize_terminal_text(a.risk_tier.value)}"
                )
    except PivotIRError as exc:
        _fail(exc)


@approvals_app.command("approve")
def approvals_approve(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    approval_id: Annotated[str, typer.Argument(help="Pending approval ID to approve.")],
    by: Annotated[str, typer.Option("--by", help="Analyst actor identifier.")] = "analyst",
    args_json: Annotated[
        str | None,
        typer.Option("--args-json", help="Optional edited arguments as a JSON object."),
    ] = None,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Approve a pending HITL request (optionally supplying edited JSON args)."""
    try:
        edited_args: dict[str, Any] | None = None
        if args_json is not None:
            try:
                parsed = json.loads(args_json)
            except json.JSONDecodeError as exc:
                raise PolicyDeniedError(f"Invalid --args-json payload: {exc}") from exc
            if not isinstance(parsed, dict):
                raise PolicyDeniedError(
                    f"--args-json must be a JSON object, got {type(parsed).__name__}."
                )
            edited_args = parsed

        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, decided_d = proxy.request_json(
                    "POST",
                    f"/api/v1/cases/{cid}/approvals/{approval_id}/approve",
                    json_body={"edited_args": edited_args, "decided_by": by},
                )
            if as_json:
                _emit_json(decided_d)
            else:
                typer.echo(
                    f"APPROVED ({_sanitize_terminal_text(decided_d['status'])}): "
                    f"{decided_d['id']} tool={_sanitize_terminal_text(decided_d['tool_name'])}"
                )
            return

        mgr = _manager()
        policy = PolicyEngine()
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            decided = policy.approve(
                handle,
                approval_id,
                decided_by=by,
                edited_args=edited_args,
            )
        if as_json:
            _emit_json(decided.model_dump(mode="json"))
        else:
            typer.echo(
                f"APPROVED ({_sanitize_terminal_text(decided.status.value)}): "
                f"{decided.id} tool={_sanitize_terminal_text(decided.tool_name)}"
            )
    except PivotIRError as exc:
        _fail(exc)


@approvals_app.command("deny")
def approvals_deny(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    approval_id: Annotated[str, typer.Argument(help="Pending approval ID to deny.")],
    by: Annotated[str, typer.Option("--by", help="Analyst actor identifier.")] = "analyst",
    reason: Annotated[str, typer.Option("--reason", help="Optional denial reason.")] = "",
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Deny a pending HITL request and cancel any linked awaiting pipeline run."""
    try:
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, decided_d = proxy.request_json(
                    "POST",
                    f"/api/v1/cases/{cid}/approvals/{approval_id}/deny",
                    json_body={"decided_by": by},
                )
            if as_json:
                _emit_json(decided_d)
            else:
                typer.echo(
                    f"DENIED: {decided_d['id']} "
                    f"tool={_sanitize_terminal_text(decided_d['tool_name'])}"
                )
            return
        mgr = _manager()
        policy = PolicyEngine()
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            decided = policy.deny(
                handle,
                approval_id,
                decided_by=by,
                reason=reason,
            )
        if as_json:
            _emit_json(decided.model_dump(mode="json"))
        else:
            typer.echo(
                f"DENIED: {decided.id} tool={_sanitize_terminal_text(decided.tool_name)}"
            )
    except PivotIRError as exc:
        _fail(exc)


@app.command("hunt")
def hunt_case(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    prompt: Annotated[
        str | None,
        typer.Argument(help="Investigation prompt (omit when using --resume)."),
    ] = None,
    agent: Annotated[
        str,
        typer.Option("--agent", help="Pack AgentDefinition name to run."),
    ] = "lead-investigator",
    profile: Annotated[
        str | None,
        typer.Option("--profile", help="Optional named LLM profile override."),
    ] = None,
    resume_run_id: Annotated[
        str | None,
        typer.Option("--resume", help="Resume an AWAITING_APPROVAL agent run ID."),
    ] = None,
    approval_id: Annotated[
        str | None,
        typer.Option("--approval-id", help="Optional explicit approval ID when resuming."),
    ] = None,
    max_turns: Annotated[
        int | None,
        typer.Option("--max-turns", min=1, help="Maximum LLM turns."),
    ] = None,
    max_tokens: Annotated[
        int | None,
        typer.Option("--max-tokens", min=1, help="Maximum cumulative token budget."),
    ] = None,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Run or resume a guardrailed multi-agent DFIR investigation."""
    try:
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                if resume_run_id is not None:
                    status_code, data = proxy.request_json(
                        "POST",
                        f"/api/v1/cases/{cid}/runs/{resume_run_id}/resume",
                        json_body={"approval_id": approval_id, "async_mode": False},
                        allow_202=True,
                    )
                else:
                    if not prompt:
                        raise AgentRuntimeError(
                            "Specify an investigation prompt or --resume <run-id>."
                        )
                    status_code, data = proxy.request_json(
                        "POST",
                        f"/api/v1/cases/{cid}/runs",
                        json_body={
                            "prompt": prompt,
                            "agent_name": agent,
                            "profile": profile,
                            "max_turns": max_turns,
                            "max_total_tokens": max_tokens,
                            "async_mode": False,
                        },
                        allow_202=True,
                    )
            if status_code == 202:
                _emit_proxy_approval_pause(data=data, case_ref=case, as_json=as_json, kind="hunt")
            if as_json:
                _emit_json(data)
            else:
                typer.echo(
                    f"HUNT {_sanitize_terminal_text(str(data['status']).upper())}: "
                    f"{data['id']} ({_sanitize_terminal_text(data['role'])})"
                )
                if data.get("final_summary"):
                    typer.echo(
                        _sanitize_terminal_text(data["final_summary"], preserve_newlines=True)
                    )
            return

        config = load_global_config()
        registry = PackLoader(config).load()
        mgr = CaseManager(config)
        router = LLMRouter(config)
        runtime = AgentRuntime(
            config,
            registry,
            router,
            mcp_manager=MCPClientManager(config),
            osint_service=OSINTEnrichmentService(config),
        )

        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            if resume_run_id is not None:
                result = runtime.resume(handle, resume_run_id, approval_id=approval_id)
            else:
                if not prompt:
                    raise AgentRuntimeError("Specify an investigation prompt or --resume <run-id>.")
                result = runtime.run(
                    handle,
                    prompt,
                    agent_name=agent,
                    profile_override=profile,
                    max_turns=max_turns,
                    max_total_tokens=max_tokens,
                )

            pending_approval = (
                handle.repo.get_approval(result.pending_approval_id)
                if result.pending_approval_id is not None
                else None
            )

        if result.pending_approval_id is not None:
            safe_case = _sanitize_terminal_text(case)
            pause_payload = {
                "status": RunStatus.AWAITING_APPROVAL.value,
                "agent_run_id": result.run.id,
                "approval_id": result.pending_approval_id,
                "tool_name": pending_approval.tool_name if pending_approval else None,
                "proposed_args": pending_approval.proposed_args if pending_approval else {},
                "resume_command": (
                    f"pivot hunt {safe_case} --resume {result.run.id} "
                    f"--approval-id {result.pending_approval_id}"
                ),
            }
            if as_json:
                _emit_json(pause_payload)
            else:
                typer.echo(
                    f"APPROVAL REQUIRED: agent_run_id={result.run.id} "
                    f"approval_id={result.pending_approval_id}",
                    err=True,
                )
                if pending_approval is not None:
                    typer.echo(
                        f"  Tool: {_sanitize_terminal_text(pending_approval.tool_name)}",
                        err=True,
                    )
                    typer.echo(
                        "  Proposed Args: "
                        + _sanitize_terminal_text(
                            json.dumps(pending_approval.proposed_args, ensure_ascii=False)
                        ),
                        err=True,
                    )
                typer.echo(
                    f"  Resume: {_sanitize_terminal_text(str(pause_payload['resume_command']))}",
                    err=True,
                )
            raise typer.Exit(code=2)

        if as_json:
            _emit_json(result.model_dump(mode="json"))
        else:
            typer.echo(
                f"HUNT {_sanitize_terminal_text(result.run.status.value.upper())}: "
                f"{result.run.id} ({_sanitize_terminal_text(result.run.role)})"
            )
            if result.final_response:
                typer.echo(_sanitize_terminal_text(result.final_response, preserve_newlines=True))
    except ApprovalRequiredError as exc:
        if as_json:
            _emit_json(
                {
                    "status": RunStatus.AWAITING_APPROVAL.value,
                    "approval_id": exc.approval_id,
                    "message": str(exc),
                }
            )
        else:
            typer.echo(
                f"APPROVAL REQUIRED: {exc.approval_id}  {_sanitize_terminal_text(exc)}",
                err=True,
            )
        raise typer.Exit(code=2) from exc
    except PivotIRError as exc:
        _fail(exc)


@proposals_app.command("analyze")
def proposals_analyze(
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
    """Analyze verified audit traces and stage quarantined workflow proposals."""
    try:
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, resp = proxy.request_json(
                    "POST", f"/api/v1/cases/{cid}/proposals/analyze", json_body={}
                )
            staged_list = resp.get("proposals", [])
            if as_json:
                _emit_json(staged_list)
            else:
                if not staged_list:
                    typer.echo("No new proposals staged.")
                    return
                for p in staged_list:
                    typer.echo(
                        f"STAGED: {p['id']}  kind={p['kind']}  "
                        f"name={p['name']}  status={p['status']}"
                    )
            return
        mgr = _manager()
        analyzer = TraceAnalyzer()
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            staged = analyzer.analyze(handle)
        if as_json:
            _emit_json([p.model_dump(mode="json") for p in staged])
        else:
            if not staged:
                typer.echo("No new proposals staged.")
                return
            for p in staged:
                typer.echo(
                    f"STAGED: {p.id}  kind={p.kind.value}  name={p.name}  status={p.status.value}"
                )
    except PivotIRError as exc:
        _fail(exc)


@proposals_app.command("list")
def proposals_list(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    status: Annotated[
        ProposalStatus | None,
        typer.Option("--status", help="Filter proposals by lifecycle status."),
    ] = None,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """List quarantined workflow crystallization proposals for a case."""
    try:
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            params_p: dict[str, Any] = {}
            if status is not None:
                params_p["status"] = status.value
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, resp = proxy.request_json(
                    "GET", f"/api/v1/cases/{cid}/proposals", params=params_p
                )
            raw_props = resp.get("proposals", [])
            if as_json:
                _emit_json(raw_props)
            else:
                if not raw_props:
                    typer.echo("No proposals found.")
                    return
                for p in raw_props:
                    typer.echo(
                        f"{p['id']}  status={_sanitize_terminal_text(p['status']):17s} "
                        f"kind={_sanitize_terminal_text(p['kind']):18s} "
                        f"name={_sanitize_terminal_text(p['name'])}"
                    )
            return
        mgr = _manager()
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            items = handle.repo.list_proposals(handle.case.id, status=status)
        if as_json:
            _emit_json([p.model_dump(mode="json") for p in items])
        else:
            if not items:
                typer.echo("No proposals found.")
                return
            for p in items:
                typer.echo(
                    f"{p.id}  status={_sanitize_terminal_text(p.status.value):17s} "
                    f"kind={_sanitize_terminal_text(p.kind.value):18s} "
                    f"name={_sanitize_terminal_text(p.name)}"
                )
    except PivotIRError as exc:
        _fail(exc)


@proposals_app.command("diff")
def proposals_diff(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    proposal_id: Annotated[str, typer.Argument(help="Proposal ID to diff and validate.")],
    pack: Annotated[
        str,
        typer.Option("--pack", help="Target user pack name (default: crystallized)."),
    ] = "crystallized",
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Preview unified diff and fresh validation report for a proposal."""
    try:
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, diff_d = proxy.request_json(
                    "GET",
                    f"/api/v1/cases/{cid}/proposals/{proposal_id}/diff",
                    params={"target_pack": pack},
                )
            if as_json:
                _emit_json(diff_d)
            else:
                typer.echo(
                    f"PROPOSAL {diff_d['proposal_id']} -> "
                    f"{_sanitize_terminal_text(diff_d['target_name'])}"
                )
                if diff_d.get("diff"):
                    typer.echo(_sanitize_terminal_text(diff_d["diff"], preserve_newlines=True))
            return
        config = load_global_config()
        mgr = CaseManager(config)
        promoter = ProposalPromoter(config)
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            diff_res = promoter.diff(handle, proposal_id, target_pack_name=pack)
        if as_json:
            _emit_json(diff_res.model_dump(mode="json"))
        else:
            status_lbl = "VALID" if diff_res.validation_report.valid else "INVALID"
            typer.echo(
                f"PROPOSAL {diff_res.proposal_id} -> "
                f"{_sanitize_terminal_text(diff_res.target_pack_name)}/"
                f"{_sanitize_terminal_text(diff_res.target_relpath)} [{status_lbl}]"
            )
            for issue in diff_res.validation_report.issues:
                typer.echo(
                    f"  - [{_sanitize_terminal_text(issue.code)}] "
                    f"{_sanitize_terminal_text(issue.message)}"
                )
            if diff_res.unified_diff:
                typer.echo(_sanitize_terminal_text(diff_res.unified_diff, preserve_newlines=True))
    except PivotIRError as exc:
        _fail(exc)


@proposals_app.command("promote")
def proposals_promote(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    proposal_id: Annotated[str, typer.Argument(help="Proposal ID to promote.")],
    pack: Annotated[
        str,
        typer.Option("--pack", help="Target user pack name (default: crystallized)."),
    ] = "crystallized",
    by: Annotated[str, typer.Option("--by", help="Analyst actor identifier.")] = "analyst",
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Re-validate and atomically promote a proposal into a SHA-256-pinned user Pack."""
    try:
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, res_d = proxy.request_json(
                    "POST",
                    f"/api/v1/cases/{cid}/proposals/{proposal_id}/promote",
                    json_body={"target_pack": pack, "decided_by": by},
                )
            if as_json:
                _emit_json(res_d)
            else:
                typer.echo(
                    f"PROMOTED: {proposal_id} -> "
                    f"{_sanitize_terminal_text(res_d['pack_name'])}/"
                    f"{_sanitize_terminal_text(res_d['written_relpath'])} "
                    f"(pack_hash={str(res_d['pack_hash'])[:16]}...)"
                )
            return
        config = load_global_config()
        mgr = CaseManager(config)
        promoter = ProposalPromoter(config)
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            res = promoter.promote(
                handle,
                proposal_id,
                target_pack_name=pack,
                decided_by=by,
            )
        if as_json:
            _emit_json(res.model_dump(mode="json"))
        else:
            typer.echo(
                f"PROMOTED: {res.proposal.id} -> "
                f"{_sanitize_terminal_text(res.pack_name)}/"
                f"{_sanitize_terminal_text(res.written_relpath)} "
                f"(pack_hash={res.pack_hash[:16]}...)"
            )
    except PivotIRError as exc:
        _fail(exc)


@proposals_app.command("reject")
def proposals_reject(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    proposal_id: Annotated[str, typer.Argument(help="Proposal ID to reject.")],
    reason: Annotated[str, typer.Option("--reason", help="Optional rejection reason.")] = "",
    by: Annotated[str, typer.Option("--by", help="Analyst actor identifier.")] = "analyst",
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Reject a quarantined workflow crystallization proposal."""
    try:
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                _status, updated_d = proxy.request_json(
                    "POST",
                    f"/api/v1/cases/{cid}/proposals/{proposal_id}/reject",
                    json_body={"decided_by": by, "reason": reason},
                )
            if as_json:
                _emit_json(updated_d)
            else:
                typer.echo(
                    f"REJECTED: {updated_d['id']} name={_sanitize_terminal_text(updated_d['name'])}"
                )
            return
        config = load_global_config()
        mgr = CaseManager(config)
        promoter = ProposalPromoter(config)
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            updated = promoter.reject(
                handle,
                proposal_id,
                decided_by=by,
                reason=reason,
            )
        if as_json:
            _emit_json(updated.model_dump(mode="json"))
        else:
            typer.echo(
                f"REJECTED: {updated.id} name={_sanitize_terminal_text(updated.name)}"
            )
    except PivotIRError as exc:
        _fail(exc)


@mcp_app.command("list")
def mcp_list(
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """List configured MCP servers (without exposing secrets or auth headers)."""
    try:
        config = load_global_config()
        rows = [
            {
                "name": srv.name,
                "server_slug": srv.server_slug,
                "transport": srv.transport,
                "enabled": srv.enabled,
                "is_local": srv.is_local,
                "default_risk_tier": (
                    srv.default_risk_tier.value if srv.default_risk_tier else None
                ),
                "has_secret_ref": bool(srv.api_key_secret or srv.env_secrets),
                "tool_overrides": sorted(srv.tools.keys()),
            }
            for _k, srv in sorted(config.mcp_servers.items())
        ]
        if as_json:
            _emit_json(rows)
            return
        if not rows:
            typer.echo("No MCP servers configured.")
            return
        for row in rows:
            tier_label = str(row["default_risk_tier"] or "external_osint(default)")
            typer.echo(
                f"{_sanitize_terminal_text(row['name'])}  "
                f"slug={_sanitize_terminal_text(row['server_slug'])}  "
                f"transport={row['transport']}  "
                f"enabled={row['enabled']}  "
                f"default_tier={tier_label}"
            )
    except PivotIRError as exc:
        _fail(exc)


@mcp_app.command("test")
def mcp_test(
    server: Annotated[str, typer.Argument(help="Configured MCP server name.")],
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Probe a configured MCP server and print discovered namespaced tools."""
    try:
        config = load_global_config()
        mgr = MCPClientManager(config)
        health = mgr.health_check(server)
        if as_json:
            _emit_json(health.model_dump(mode="json"))
        else:
            status_lbl = "OK" if health.ok else "FAILED"
            typer.echo(
                f"MCP {status_lbl}: {_sanitize_terminal_text(health.server_name)} "
                f"transport={health.transport} tools={health.tool_count}"
            )
            if health.protocol_version:
                typer.echo(f"  protocol_version={_sanitize_terminal_text(health.protocol_version)}")
            if health.error:
                typer.echo(f"  error={_sanitize_terminal_text(health.error)}", err=True)
            for tool in health.tools:
                typer.echo(
                    f"  - {_sanitize_terminal_text(tool.full_name)}  "
                    f"tier={tool.risk_tier.value}  hash={tool.tool_schema_hash[:12]}..."
                )
        if not health.ok:
            raise typer.Exit(code=1)
    except PivotIRError as exc:
        _fail(exc)


@mitre_app.command("lookup")
def mitre_lookup(
    query: Annotated[str, typer.Argument(help="ATT&CK ID (e.g. T1059.001, TA0002) or keyword.")],
    tactic: Annotated[
        str | None,
        typer.Option("--tactic", help="Filter by tactic ID or shortname (e.g. TA0002, execution)."),
    ] = None,
    platform: Annotated[
        str | None,
        typer.Option("--platform", help="Filter by platform (e.g. Windows, Linux)."),
    ] = None,
    limit: Annotated[int, typer.Option("--limit", min=1, max=50)] = 10,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Search the offline SHA-256-pinned MITRE ATT&CK Enterprise index."""
    try:
        config = load_global_config()
        index = MitreAttackIndex.load(config)
        results = index.search(query, tactic=tactic, platform=platform, limit=limit)
        if as_json:
            _emit_json([r.model_dump(mode="json") for r in results])
            return
        if not results:
            typer.echo("No matching MITRE ATT&CK entries.")
            return
        for item in results:
            tactics_str = ",".join(item.tactics) or "-"
            plats_str = ",".join(item.platforms) or "-"
            typer.echo(
                f"{item.attack_id:10s} [{item.kind:12s}] "
                f"{_sanitize_terminal_text(item.name)}  "
                f"(tactics={_sanitize_terminal_text(tactics_str)} "
                f"platforms={_sanitize_terminal_text(plats_str)})"
            )
    except PivotIRError as exc:
        _fail(exc)


@data_app.command("sync-mitre")
def data_sync_mitre(
    sha256: Annotated[
        str,
        typer.Option("--sha256", help="Expected 64-hex SHA-256 pin of the STIX 2.1 snapshot."),
    ],
    source_file: Annotated[
        Path | None,
        typer.Option("--file", help="Local MITRE ATT&CK STIX 2.1 JSON file path."),
    ] = None,
    url: Annotated[
        str | None,
        typer.Option("--url", help="HTTPS URL to fetch the STIX 2.1 snapshot from."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Verify and install an updated MITRE ATT&CK Enterprise STIX 2.1 snapshot offline."""
    try:
        config = load_global_config()
        dest_path, digest = sync_mitre_snapshot(
            config,
            source_file=source_file,
            url=url,
            expected_sha256=sha256,
        )
        if as_json:
            _emit_json({"path": str(dest_path), "sha256": digest})
        else:
            typer.echo(
                f"MITRE SYNCED: {_sanitize_terminal_text(dest_path)} (sha256={digest})"
            )
    except PivotIRError as exc:
        _fail(exc)


@app.command("enrich")
def enrich_entity(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    entity: Annotated[str, typer.Argument(help="Entity ID, '<kind>:<value>', or raw IOC.")],
    provider: Annotated[
        str,
        typer.Option(
            "--provider",
            help="OSINT provider: dns_rdap, threatfox, urlhaus, abuseipdb, virustotal.",
        ),
    ] = "dns_rdap",
    approval_id: Annotated[
        str | None,
        typer.Option("--approval-id", help="Approved HITL approval ID if required."),
    ] = None,
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Enrich an observable using a TLP-gated, OpSec-checked OSINT provider."""
    try:
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            with proxy:
                cid = proxy.resolve_case_id(case)
                status_code, data = proxy.request_json(
                    "POST",
                    f"/api/v1/cases/{cid}/entities/enrich",
                    json_body={
                        "provider": provider,
                        "value": entity,
                        "approval_id": approval_id,
                    },
                    allow_202=True,
                )
            if status_code == 202:
                _emit_proxy_approval_pause(
                    data=data, case_ref=case, as_json=as_json, kind="enrich", provider=provider
                )
            if as_json:
                _emit_json(data)
            else:
                typer.echo(
                    f"ENRICHED: {data['provider']} entity={data['entity_id']} "
                    f"kind={data['kind']} value={_sanitize_terminal_text(data['canonical_value'])} "
                    f"verdict={data['verdict']}"
                )
                typer.echo(f"  {_sanitize_terminal_text(data['summary'])}")
                typer.echo(
                    f"  artifact_id={data['artifact_id']} "
                    f"sha256={str(data['artifact_sha256'])[:16]}..."
                )
            return
        config = load_global_config()
        mgr = CaseManager(config)
        service = OSINTEnrichmentService(config)
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            res = service.enrich(
                handle,
                entity,
                provider_name=provider,
                approval_id=approval_id,
            )
        if as_json:
            _emit_json(res.model_dump(mode="json"))
        else:
            typer.echo(
                f"ENRICHED: {res.provider} entity={res.entity_id} "
                f"kind={res.kind} value={_sanitize_terminal_text(res.canonical_value)} "
                f"verdict={res.verdict.value}"
            )
            typer.echo(f"  {_sanitize_terminal_text(res.summary)}")
            typer.echo(f"  artifact_id={res.artifact_id} sha256={res.artifact_sha256[:16]}...")
    except ApprovalRequiredError as exc:
        safe_case = _sanitize_terminal_text(case)
        safe_entity = _sanitize_terminal_text(entity)
        resume_cmd = (
            f"pivot enrich {safe_case} {safe_entity} "
            f"--provider {_sanitize_terminal_text(provider)} "
            f"--approval-id {exc.approval_id}"
        )
        if as_json:
            _emit_json(
                {
                    "status": RunStatus.AWAITING_APPROVAL.value,
                    "approval_id": exc.approval_id,
                    "message": str(exc),
                    "resume_command": resume_cmd,
                }
            )
        else:
            typer.echo(
                f"APPROVAL REQUIRED: {exc.approval_id}  {_sanitize_terminal_text(exc)}",
                err=True,
            )
            typer.echo(f"  Resume: {resume_cmd}", err=True)
        raise typer.Exit(code=2) from exc
    except PivotIRError as exc:
        _fail(exc)


@app.command("export")
def export_case(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    fmt: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Export format: md, html, stix, timesketch-jsonl, timesketch-csv.",
        ),
    ] = "md",
    output: Annotated[
        Path | None,
        typer.Option(
            "--output", "-o", help="Destination path (case paths must be under reports/)."
        ),
    ] = None,
    title: Annotated[
        str | None,
        typer.Option("--title", help="Custom report title (for md/html)."),
    ] = None,
    raw_iocs: Annotated[
        bool,
        typer.Option("--raw-iocs", help="Disable automatic IOC defanging in md/html reports."),
    ] = False,
    allow_broken_citations: Annotated[
        bool,
        typer.Option(
            "--allow-broken-citations",
            help="Emit warning banner instead of failing on broken citations.",
        ),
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
    """Export a cited IR report, STIX 2.1 bundle, or Timesketch timeline."""
    try:
        config = load_global_config()
        mgr = CaseManager(config)
        fmt_key = fmt.strip().lower()
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            api_fmt: Literal["md", "html", "stix", "timesketch-csv", "timesketch-jsonl"]
            if fmt_key in {"md", "markdown"}:
                api_fmt = "md"
            elif fmt_key == "html":
                api_fmt = "html"
            elif fmt_key == "stix":
                api_fmt = "stix"
            elif fmt_key == "timesketch-csv":
                api_fmt = "timesketch-csv"
            elif fmt_key == "timesketch-jsonl":
                api_fmt = "timesketch-jsonl"
            else:
                raise PivotIRError(
                    f"Unsupported export format {fmt!r}. "
                    "Expected: md, html, stix, timesketch-jsonl, timesketch-csv."
                )
            with proxy:
                cid = proxy.resolve_case_id(case)
                ex_res = proxy.export_case(
                    cid,
                    fmt=api_fmt,
                    output_path=output,
                    title=title,
                    defang_iocs=not raw_iocs,
                    strict_citations=not allow_broken_citations,
                )
            meta = ex_res.get("metadata") or {}
            payload = dict(meta) if isinstance(meta, dict) else {}
            payload["output_path"] = ex_res["output_path"]
            payload["relpath"] = ex_res.get("relpath")
            msg = f"EXPORTED {api_fmt.upper()}: {_sanitize_terminal_text(ex_res['output_path'])}"
            if as_json:
                _emit_json(payload)
            else:
                typer.echo(msg)
            return
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            if fmt_key in {"md", "markdown", "html"}:
                target_fmt: Literal["md", "html"] = "html" if fmt_key == "html" else "md"
                rep_res = export_report(
                    handle,
                    fmt=target_fmt,
                    output_path=output,
                    title=title,
                    defang_iocs=not raw_iocs,
                    strict_citations=not allow_broken_citations,
                )
                payload = rep_res.model_dump(mode="json")
                msg = (
                    f"EXPORTED {target_fmt.upper()}: "
                    f"{_sanitize_terminal_text(rep_res.output_path)} "
                    f"findings={rep_res.findings_count} citations={rep_res.citations_count}"
                )
            elif fmt_key == "stix":
                stix_res = export_stix_bundle(handle, output_path=output)
                payload = stix_res.model_dump(mode="json")
                msg = (
                    f"EXPORTED STIX 2.1: {_sanitize_terminal_text(stix_res.output_path)} "
                    f"objects={stix_res.object_count} marking={stix_res.tlp_marking_id}"
                )
            elif fmt_key in {"timesketch-jsonl", "timesketch-csv"}:
                ts_fmt: Literal["jsonl", "csv"] = "csv" if fmt_key == "timesketch-csv" else "jsonl"
                ts_res = export_timesketch(handle, output_path=output, fmt=ts_fmt)
                payload = ts_res.model_dump(mode="json")
                msg = (
                    f"EXPORTED TIMESKETCH ({ts_fmt.upper()}): "
                    f"{_sanitize_terminal_text(ts_res.output_path)} "
                    f"events={ts_res.events_exported}"
                )
            else:
                raise PivotIRError(
                    f"Unsupported export format {fmt!r}. "
                    "Expected: md, html, stix, timesketch-jsonl, timesketch-csv."
                )
        if as_json:
            _emit_json(payload)
        else:
            typer.echo(msg)
    except PivotIRError as exc:
        _fail(exc)


@app.command("import")
def import_case_data(
    case: Annotated[str, typer.Argument(help="Case ID, name, or directory path.")],
    source_file: Annotated[
        Path, typer.Argument(help="STIX 2.1 JSON or Timesketch file to import.")
    ],
    fmt: Annotated[
        str,
        typer.Option("--format", "-f", help="Import format: stix, timesketch."),
    ] = "stix",
    cases_dir: Annotated[
        Path | None,
        typer.Option("--cases-dir", help="Directory containing portable cases."),
    ] = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit machine-readable JSON output."),
    ] = False,
) -> None:
    """Import a STIX 2.1 bundle or Timesketch JSONL/CSV timeline with full provenance."""
    try:
        config = load_global_config()
        mgr = CaseManager(config)
        fmt_key = fmt.strip().lower()
        proxy = _detect_proxy(cases_dir=cases_dir, case_ref=case)
        if proxy is not None:
            if fmt_key not in {"stix", "timesketch"}:
                raise PivotIRError(
                    f"Unsupported import format {fmt!r}. Expected: stix, timesketch."
                )
            with proxy:
                cid = proxy.resolve_case_id(case)
                res = proxy.upload_file(
                    f"/api/v1/cases/{cid}/imports",
                    source_file,
                    data={"format": fmt_key},
                )
            if as_json:
                _emit_json(res)
            elif fmt_key == "stix":
                typer.echo(
                    f"IMPORTED STIX 2.1: artifact={res['artifact_id']} "
                    f"entities={res['entities_imported']} edges={res['edges_imported']}"
                )
            else:
                art = res["artifact"]
                typer.echo(
                    f"IMPORTED TIMESKETCH: artifact={art['id']} "
                    f"events={res['events_inserted']} entities={res['entities_extracted']}"
                )
            return
        with mgr.open_case(case, cases_dir=cases_dir) as handle:
            if fmt_key == "stix":
                stix_res = import_stix_bundle(handle, source_file)
                payload = stix_res.model_dump(mode="json")
                msg = (
                    f"IMPORTED STIX 2.1: artifact={stix_res.artifact_id} "
                    f"entities={stix_res.entities_imported} edges={stix_res.edges_imported}"
                )
            elif fmt_key == "timesketch":
                ts_res = import_timesketch(handle, source_file)
                payload = ts_res.model_dump(mode="json")
                msg = (
                    f"IMPORTED TIMESKETCH: artifact={ts_res.artifact.id} "
                    f"events={ts_res.events_inserted} entities={ts_res.entities_extracted}"
                )
            else:
                raise PivotIRError(
                    f"Unsupported import format {fmt!r}. Expected: stix, timesketch."
                )
        if as_json:
            _emit_json(payload)
        else:
            typer.echo(msg)
    except PivotIRError as exc:
        _fail(exc)
