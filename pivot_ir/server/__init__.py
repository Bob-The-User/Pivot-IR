"""Local-first FastAPI daemon, authentication, middleware, and SSE broker for Pivot-IR."""

from __future__ import annotations

from pivot_ir.server.auth import ActorContext, AuthManager, PermissionChecker, TokenRedactingFilter
from pivot_ir.server.case_pool import CasePool, CasePoolEntry
from pivot_ir.server.events import CaseEventBroker, SSEEventEnvelope
from pivot_ir.server.runtime_descriptor import (
    DaemonDescriptor,
    DaemonRuntimeLock,
    read_verified_descriptor,
)

__all__ = [
    "ActorContext",
    "AuthManager",
    "CaseEventBroker",
    "CasePool",
    "CasePoolEntry",
    "DaemonDescriptor",
    "DaemonRuntimeLock",
    "PermissionChecker",
    "SSEEventEnvelope",
    "TokenRedactingFilter",
    "read_verified_descriptor",
]
