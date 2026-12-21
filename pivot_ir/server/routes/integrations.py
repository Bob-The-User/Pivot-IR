"""Integrations readiness, loaded packs catalog, and zero-echo `SecretStore` routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from pivot_ir.core.errors import SecretStoreError, VaultLockedError
from pivot_ir.integrations.osint import default_osint_providers
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import ServerState, get_state, require_actor
from pivot_ir.server.schemas import (
    IntegrationStatusResponse,
    SecretSetRequest,
    SecretsListResponse,
    SecretStatusResponse,
)

router = APIRouter(prefix="/api/v1", tags=["integrations"])


@router.get("/integrations", response_model=IntegrationStatusResponse)
def get_integrations(
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> IntegrationStatusResponse:
    """Return non-secret integration readiness (graceful fallback when local vault is locked)."""
    state.permissions.authorize(actor, "integrations:read")
    backend_name: str | None = None
    secret_names: list[str] = []
    locked = False
    try:
        store = state.get_secret_store()
        backend_name = store.backend_name
        secret_names = store.list_secrets()
    except (VaultLockedError, SecretStoreError):
        locked = True

    names_set = set(secret_names)
    llm_profiles: list[dict[str, Any]] = [
        {
            "name": name,
            "provider": prof.provider,
            "model": prof.model,
            "is_local": bool(prof.is_local),
            "api_key_secret": prof.api_key_secret,
            "configured": (
                True
                if not prof.api_key_secret
                else (False if locked else prof.api_key_secret in names_set)
            ),
        }
        for name, prof in sorted(state.config.llm.profiles.items())
    ]

    osint_providers: list[dict[str, Any]] = []
    for pname, prov in sorted(default_osint_providers().items()):
        cfg_field = prov.secret_config_field
        secret_key = str(getattr(state.config.osint, cfg_field)) if cfg_field else None
        osint_providers.append(
            {
                "name": pname,
                "supported_kinds": sorted(k.value for k in prov.supported_kinds),
                "secret_required": prov.secret_required,
                "secret_name": secret_key,
                "configured": (
                    True
                    if not prov.secret_required or not secret_key
                    else (False if locked else secret_key in names_set)
                ),
            }
        )

    mcp_servers: list[dict[str, Any]] = [
        {
            "name": name,
            "server_slug": srv.server_slug,
            "transport": srv.transport,
            "enabled": srv.enabled,
            "is_local": srv.is_local,
            "api_key_secret": srv.api_key_secret,
            "configured": (
                True
                if not srv.api_key_secret
                else (False if locked else srv.api_key_secret in names_set)
            ),
        }
        for name, srv in sorted(state.config.mcp_servers.items())
    ]

    return IntegrationStatusResponse(
        secret_store_backend=backend_name,
        secret_store_locked=locked,
        secret_names=secret_names,
        llm_profiles=llm_profiles,
        osint_providers=osint_providers,
        mcp_servers=mcp_servers,
    )


@router.get("/secrets", response_model=SecretsListResponse)
def list_secrets(
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> SecretsListResponse:
    """List configured secret key names ONLY (never returns secret values; `423` if locked)."""
    state.permissions.authorize(actor, "secrets:list")
    store = state.get_secret_store()
    return SecretsListResponse(backend=store.backend_name, names=store.list_secrets())


@router.post("/secrets", response_model=SecretStatusResponse)
def set_secret(
    payload: SecretSetRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> SecretStatusResponse:
    """Write a secret into `SecretStore` without echoing its value."""
    state.permissions.authorize(actor, "secrets:write")
    store = state.get_secret_store()
    store.set_secret(payload.name, payload.value)
    return SecretStatusResponse(backend=store.backend_name, name=payload.name, status="stored")


@router.delete("/secrets/{name}", response_model=SecretStatusResponse)
def delete_secret(
    name: str,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> SecretStatusResponse:
    """Delete a secret by name from `SecretStore`."""
    state.permissions.authorize(actor, "secrets:delete")
    store = state.get_secret_store()
    store.delete_secret(name)
    return SecretStatusResponse(backend=store.backend_name, name=name, status="deleted")


@router.get("/packs", response_model=dict[str, Any])
def list_packs(
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> dict[str, Any]:
    """Return metadata for loaded SHA-256-pinned packs, agents, skills, hunts, and wrappers."""
    state.permissions.authorize(actor, "packs:read")
    reg = state.pack_registry
    return {
        "packs": [
            {
                "name": p.name,
                "version": p.version,
                "description": p.description,
                "is_builtin": p.is_builtin,
                "content_sha256": p.pack_hash,
                "file_count": p.file_count,
            }
            for _k, p in sorted(reg.packs.items())
        ],
        "agents": sorted(reg.agents.keys()),
        "skills": sorted(reg.skills.keys()),
        "hunts": sorted(reg.hunts.keys()),
        "wrappers": sorted(reg.wrappers.keys()),
        "pipelines": sorted(reg.pipelines.keys()),
    }
