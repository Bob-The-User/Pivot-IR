"""Health, `#bootstrap` exchange, session logout, and case-scoped SSE ticket routes."""

from __future__ import annotations

import os

from fastapi import APIRouter, Depends, Header

from pivot_ir import __version__
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import ServerState, get_state, require_actor
from pivot_ir.server.schemas import (
    AuthMeResponse,
    BootstrapExchangeRequest,
    BootstrapExchangeResponse,
    HealthResponse,
    SSETicketRequest,
    SSETicketResponse,
)

router = APIRouter(prefix="/api/v1", tags=["auth"])


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Return unauthenticated liveness status (still guarded by Host/Origin middleware)."""
    return HealthResponse(status="ok", version=__version__, pid=os.getpid())


@router.post("/auth/exchange", response_model=BootstrapExchangeResponse)
def exchange_bootstrap(
    payload: BootstrapExchangeRequest,
    state: ServerState = Depends(get_state),  # noqa: B008
) -> BootstrapExchangeResponse:
    """Atomically exchange a single-use 30s `#bootstrap=<code>` for an in-memory bearer token."""
    token, expires_at, actor = state.auth.exchange_bootstrap_code(payload.code)
    return BootstrapExchangeResponse(
        access_token=token,
        expires_at=expires_at,
        actor_id=actor.actor_id,
        role=actor.role,
    )


@router.get("/auth/me", response_model=AuthMeResponse)
def auth_me(
    actor: ActorContext = Depends(require_actor),  # noqa: B008
) -> AuthMeResponse:
    """Return the authenticated caller's identity and auth method."""
    return AuthMeResponse(
        actor_id=actor.actor_id,
        role=actor.role,
        auth_method=actor.auth_method,
        session_id=actor.session_id,
    )


@router.post("/auth/logout")
def logout(
    authorization: str | None = Header(default=None),
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> dict[str, bool]:
    """Revoke the caller's in-memory session token."""
    _ = actor
    revoked = state.auth.revoke_session(authorization)
    return {"revoked": revoked}


@router.post("/auth/sse-ticket", response_model=SSETicketResponse)
def create_sse_ticket(
    payload: SSETicketRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> SSETicketResponse:
    """Mint a single-use, 30s, case-scoped ticket exclusively for `/stream?ticket=`."""
    state.permissions.authorize(actor, "stream:subscribe", case_id=payload.case_id)
    # Validate case exists and is confined before minting a stream ticket.
    entry = state.pool.get_entry(payload.case_id)
    ticket, expires_at = state.auth.mint_sse_ticket(actor, entry.case_id)
    return SSETicketResponse(ticket=ticket, case_id=entry.case_id, expires_at=expires_at)
