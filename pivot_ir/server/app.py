"""FastAPI application factory, exception handlers, middleware, and safe static SPA fallback."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterable, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Final

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response

from pivot_ir import __version__
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import (
    AgentRuntimeError,
    ArchiveBombError,
    ArtifactError,
    ArtifactSizeLimitError,
    AuditVerificationError,
    AuthenticationError,
    CanonicalizationError,
    CaseIntegrityError,
    CaseNotFoundError,
    CitationIntegrityError,
    CrystallizationError,
    DaemonError,
    ExportError,
    ForbiddenError,
    IngestionError,
    LLMError,
    MCPError,
    MitreDataError,
    OSINTError,
    PackError,
    PipelineError,
    PolicyDeniedError,
    QueryTimeoutError,
    RunConflictError,
    SecretStoreError,
    SQLSandboxError,
    ToolExecutionError,
    VaultLockedError,
)
from pivot_ir.core.protocols import SecretStore
from pivot_ir.core.secrets import get_secret_store
from pivot_ir.integrations.mitre import MitreAttackIndex
from pivot_ir.runtime.llm import LLMProvider
from pivot_ir.server.auth import (
    AuthManager,
    DefaultPermissionChecker,
    PermissionChecker,
    attach_log_redaction_filter,
)
from pivot_ir.server.case_pool import CasePool
from pivot_ir.server.dependencies import ServerState
from pivot_ir.server.events import CaseEventBroker
from pivot_ir.server.middleware import (
    HostOriginSecurityMiddleware,
    compute_allowed_hosts_and_origins,
)
from pivot_ir.server.routes import (
    approvals,
    artifacts,
    audit,
    auth,
    cases,
    findings,
    graph,
    integrations,
    proposals,
    runs,
    stream,
    timeline,
)

STATIC_ROOT: Final[Path] = (Path(__file__).resolve().parent / "static").resolve()


def _register_exception_handlers(app: FastAPI) -> None:
    def _make_handler(status_code: int, code: str | None = None) -> Callable[..., JSONResponse]:
        def _handler(_request: Request, exc: Exception) -> JSONResponse:
            payload: dict[str, str] = {"detail": str(exc)}
            if code is not None:
                payload["code"] = code
            return JSONResponse(status_code=status_code, content=payload)

        return _handler

    app.add_exception_handler(AuthenticationError, _make_handler(401, "unauthorized"))
    app.add_exception_handler(ForbiddenError, _make_handler(403, "forbidden"))
    app.add_exception_handler(PolicyDeniedError, _make_handler(403, "policy_denied"))
    app.add_exception_handler(CaseNotFoundError, _make_handler(404, "not_found"))
    app.add_exception_handler(CitationIntegrityError, _make_handler(409, "citation_integrity"))
    app.add_exception_handler(RunConflictError, _make_handler(409, "run_conflict"))
    app.add_exception_handler(ArtifactSizeLimitError, _make_handler(413, "size_limit_exceeded"))
    app.add_exception_handler(VaultLockedError, _make_handler(423, "vault_locked"))
    app.add_exception_handler(QueryTimeoutError, _make_handler(504, "query_timeout"))

    for exc_cls in (
        CanonicalizationError,
        SQLSandboxError,
        CaseIntegrityError,
        IngestionError,
        ArchiveBombError,
        ArtifactError,
        PipelineError,
        AgentRuntimeError,
        CrystallizationError,
        ExportError,
        PackError,
        ToolExecutionError,
        MCPError,
        OSINTError,
        MitreDataError,
        AuditVerificationError,
        SecretStoreError,
        LLMError,
        DaemonError,
    ):
        app.add_exception_handler(exc_cls, _make_handler(400))


def create_app(
    config: GlobalConfig,
    *,
    cases_dir: Path | None = None,
    bind_host: str | None = None,
    bound_port: int | None = None,
    extra_hosts: Iterable[str] = (),
    extra_origins: Iterable[str] = (),
    auth_manager: AuthManager | None = None,
    permission_checker: PermissionChecker | None = None,
    secret_store_factory: Callable[[GlobalConfig], SecretStore] = get_secret_store,
    llm_adapters: Mapping[str, LLMProvider] | None = None,
    mitre_index: MitreAttackIndex | None = None,
    static_dir: Path | None = None,
) -> FastAPI:
    """Create and configure the hardened Pivot-IR FastAPI daemon application."""
    eff_host = bind_host or config.server.host
    eff_port = bound_port if bound_port is not None else config.server.port
    allowed_hosts, allowed_origins = compute_allowed_hosts_and_origins(
        eff_host,
        eff_port,
        extra_hosts=(*config.server.allowed_hosts, *extra_hosts),
        extra_origins=(*config.server.allowed_origins, *extra_origins),
    )

    auth_mgr = auth_manager or AuthManager(
        bootstrap_ttl_seconds=config.server.bootstrap_ttl_seconds,
        sse_ticket_ttl_seconds=config.server.sse_ticket_ttl_seconds,
        session_ttl_seconds=config.server.session_ttl_seconds,
    )
    attach_log_redaction_filter(auth_mgr)

    pool = CasePool(config, cases_dir=cases_dir)
    broker = CaseEventBroker()
    state = ServerState(
        config=config,
        pool=pool,
        auth=auth_mgr,
        broker=broker,
        permissions=permission_checker or DefaultPermissionChecker(),
        secret_store_factory=secret_store_factory,
        llm_adapters=llm_adapters,
        mitre_index=mitre_index,
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            state.pool.close_all()

    app = FastAPI(
        title="Pivot-IR Local Daemon API",
        version=__version__,
        lifespan=_lifespan,
    )
    app.state.pivot_state = state

    _register_exception_handlers(app)

    for router_mod in (
        auth,
        cases,
        artifacts,
        timeline,
        graph,
        findings,
        runs,
        proposals,
        approvals,
        audit,
        integrations,
        stream,
    ):
        app.include_router(router_mod.router)

    resolved_static = (static_dir or STATIC_ROOT).resolve()

    @app.get("/api/{full_path:path}", include_in_schema=False)
    @app.post("/api/{full_path:path}", include_in_schema=False)
    @app.put("/api/{full_path:path}", include_in_schema=False)
    @app.patch("/api/{full_path:path}", include_in_schema=False)
    @app.delete("/api/{full_path:path}", include_in_schema=False)
    def _api_not_found(full_path: str) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={"detail": f"API endpoint not found: /api/{full_path}"},
        )

    @app.get("/", include_in_schema=False)
    @app.get("/{full_path:path}", include_in_schema=False)
    def _serve_spa(full_path: str = "") -> Response:
        rel = full_path.lstrip("/")
        if rel:
            if "\x00" in rel or "\\" in rel:
                return JSONResponse(status_code=400, content={"detail": "Invalid path."})
            raw_parts = rel.split("/")
            if ".." in raw_parts:
                return JSONResponse(status_code=400, content={"detail": "Invalid path."})
            candidate = resolved_static / rel
            if candidate.exists() or candidate.is_symlink():
                if candidate.is_symlink():
                    return JSONResponse(status_code=404, content={"detail": "Not found."})
                resolved_cand = candidate.resolve()
                if not resolved_cand.is_relative_to(resolved_static):
                    return JSONResponse(status_code=400, content={"detail": "Invalid path."})
                if resolved_cand.is_file():
                    return FileResponse(resolved_cand)

        index_file = resolved_static / "index.html"
        if index_file.exists() and not index_file.is_symlink():
            return FileResponse(index_file, media_type="text/html; charset=utf-8")
        return JSONResponse(status_code=404, content={"detail": "UI bundle not found."})

    # Add pure ASGI Host/Origin + CSP + body-cap middleware as outermost layer.
    app.add_middleware(
        HostOriginSecurityMiddleware,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
        max_upload_bytes=state.max_upload_bytes,
    )
    return app
