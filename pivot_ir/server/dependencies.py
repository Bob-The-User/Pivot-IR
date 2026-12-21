"""Shared daemon application state and FastAPI dependency providers."""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import Header, Request

from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.protocols import SecretStore
from pivot_ir.core.secrets import get_secret_store
from pivot_ir.ingest.service import IngestionService
from pivot_ir.integrations.cli_wrapper import CLIWrapperRunner
from pivot_ir.integrations.mcp_client import MCPClientManager
from pivot_ir.integrations.mitre import MitreAttackIndex
from pivot_ir.integrations.osint import OSINTEnrichmentService
from pivot_ir.packs.loader import PackLoader, PackRegistry
from pivot_ir.policy.engine import PolicyEngine
from pivot_ir.runtime.engine import AgentRuntime
from pivot_ir.runtime.llm import LLMProvider, LLMRouter
from pivot_ir.server.auth import (
    ActorContext,
    AuthManager,
    DefaultPermissionChecker,
    PermissionChecker,
)
from pivot_ir.server.case_pool import CasePool, CasePoolEntry
from pivot_ir.server.events import CaseEventBroker


@dataclass
class ServerState:
    """Mutable process-wide services owned by the FastAPI daemon app."""

    config: GlobalConfig
    pool: CasePool
    auth: AuthManager
    broker: CaseEventBroker
    permissions: PermissionChecker = field(default_factory=DefaultPermissionChecker)
    ingestion: IngestionService = field(default_factory=IngestionService)
    policy: PolicyEngine = field(default_factory=PolicyEngine)
    secret_store_factory: Callable[[GlobalConfig], SecretStore] = get_secret_store
    llm_adapters: Mapping[str, LLMProvider] | None = None
    mitre_index: MitreAttackIndex | None = None
    _packs_lock: threading.RLock = field(default_factory=threading.RLock)
    _pack_loader: PackLoader = field(init=False)
    _pack_registry: PackRegistry = field(init=False)

    def __post_init__(self) -> None:
        self._pack_loader = PackLoader(self.config)
        self._pack_registry = self._pack_loader.load()

    @property
    def pack_registry(self) -> PackRegistry:
        """Return the currently loaded `PackRegistry`."""
        with self._packs_lock:
            return self._pack_registry

    def reload_packs(self) -> PackRegistry:
        """Thread-safely reload all core and user packs after proposal promotion."""
        fresh = PackLoader(self.config).load()
        with self._packs_lock:
            self._pack_registry = fresh
        return fresh

    def get_secret_store(self) -> SecretStore:
        """Resolve the configured `SecretStore` (or test-injected override)."""
        return self.secret_store_factory(self.config)

    def build_mcp_manager(self) -> MCPClientManager:
        """Construct an `MCPClientManager` using current config and secret store."""
        return MCPClientManager(
            self.config,
            secret_store=self.get_secret_store(),
            policy_engine=self.policy,
            ingestion_service=self.ingestion,
        )

    def build_osint_service(self) -> OSINTEnrichmentService:
        """Construct an `OSINTEnrichmentService` using current config and secret store."""
        return OSINTEnrichmentService(
            self.config,
            secret_store=self.get_secret_store(),
            policy_engine=self.policy,
        )

    def build_llm_router(self) -> LLMRouter:
        """Construct an `LLMRouter` using current config, secret store, and optional overrides."""
        try:
            store: SecretStore | None = self.get_secret_store()
        except Exception:
            store = None
        return LLMRouter(
            self.config,
            policy_engine=self.policy,
            secret_store=store,
            adapters=self.llm_adapters,
        )

    def build_agent_runtime(self) -> AgentRuntime:
        """Construct an `AgentRuntime` bound to current packs, MCP, OSINT, and LLM router."""
        return AgentRuntime(
            self.config,
            self.pack_registry,
            self.build_llm_router(),
            policy_engine=self.policy,
            mcp_manager=self.build_mcp_manager(),
            osint_service=self.build_osint_service(),
            mitre_index=self.mitre_index,
        )

    def build_cli_runner(self) -> CLIWrapperRunner:
        """Construct a `CLIWrapperRunner` bound to current policy and ingestion services."""
        return CLIWrapperRunner(
            self.config,
            policy_engine=self.policy,
            ingestion_service=self.ingestion,
        )

    @property
    def max_upload_bytes(self) -> int:
        """Effective maximum upload byte limit for streaming artifact/import endpoints."""
        if self.config.server.max_upload_bytes is not None:
            return self.config.server.max_upload_bytes
        return self.config.max_artifact_bytes


def get_state(request: Request) -> ServerState:
    """FastAPI dependency returning the app's `ServerState`."""
    state: ServerState = request.app.state.pivot_state
    return state


def require_actor(
    request: Request,
    authorization: str | None = Header(default=None),
) -> ActorContext:
    """Authenticate an API call strictly from `Authorization: Bearer <token>`."""
    state = get_state(request)
    return state.auth.authenticate_bearer(authorization)


def get_case_entry(case_id: str, request: Request) -> CasePoolEntry:
    """Resolve and validate a confined `CasePoolEntry` for `case_id`."""
    state = get_state(request)
    return state.pool.get_entry(case_id)


def sanitize_filename_only(raw_name: str) -> str:
    """Validate a single safe filename inside `reports/` (no slashes, traversal, or NUL)."""
    cleaned = raw_name.strip()
    if (
        not cleaned
        or cleaned in {".", ".."}
        or "/" in cleaned
        or "\\" in cleaned
        or "\x00" in cleaned
        or ".." in Path(cleaned).parts
    ):
        from pivot_ir.core.errors import ExportError

        raise ExportError(f"Invalid export filename {raw_name!r}; must be a bare filename.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        from pivot_ir.core.errors import ExportError

        raise ExportError(f"Invalid control character in export filename: {raw_name!r}")
    if cleaned.lower() in {"vault.enc", "pivot.yaml", "case.json", "case.db", "analytics.duckdb"}:
        from pivot_ir.core.errors import ExportError

        raise ExportError(f"Refusing to use protected filename {raw_name!r}.")
    return cleaned
