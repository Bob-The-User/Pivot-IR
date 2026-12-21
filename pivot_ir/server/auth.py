"""Daemon authentication, single-use `#bootstrap`, case-scoped SSE tickets, and log redaction."""

from __future__ import annotations

import hashlib
import logging
import re
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final, Literal, Protocol, runtime_checkable

from pivot_ir.core.errors import AuthenticationError
from pivot_ir.core.models import StrictModel, utc_now
from pivot_ir.core.secrets import redact_secrets

_TICKET_QUERY_RE: Final[re.Pattern[str]] = re.compile(r"([?&]ticket=)[^&\s\"']+", re.IGNORECASE)
_TOKEN_QUERY_RE: Final[re.Pattern[str]] = re.compile(
    r"([?&](?:access_)?token=)[^&\s\"']+", re.IGNORECASE
)
_AUTH_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"(authorization[\"']?\s*[:=]\s*[\"']?bearer\s+)\S+", re.IGNORECASE
)
_BOOTSTRAP_FRAG_RE: Final[re.Pattern[str]] = re.compile(r"(#bootstrap=)[^\s\"'&]+", re.IGNORECASE)
_MAX_TRACKED_SECRETS: Final[int] = 2048


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class ActorContext(StrictModel):
    """Authenticated caller identity passed into route handlers and permission checks."""

    actor_id: str
    role: str = "analyst"
    auth_method: Literal["cli_token", "session_token"]
    session_id: str | None = None


@runtime_checkable
class PermissionChecker(Protocol):
    """RBAC extension seam invoked by route handlers before executing case actions."""

    def authorize(
        self,
        actor: ActorContext,
        action: str,
        *,
        case_id: str | None = None,
    ) -> None:
        """Raise `ForbiddenError` if `actor` may not execute `action` on `case_id`."""
        ...


class DefaultPermissionChecker:
    """Single-analyst local-mode permission checker allowing authenticated callers."""

    def authorize(
        self,
        actor: ActorContext,
        action: str,
        *,
        case_id: str | None = None,
    ) -> None:
        _ = actor, action, case_id


@dataclass(slots=True)
class _SessionRecord:
    session_id: str
    actor_id: str
    role: str
    expires_mono: float
    expires_at: datetime


@dataclass(slots=True)
class _SSETicketRecord:
    case_id: str
    actor: ActorContext
    expires_mono: float


class AuthManager:
    """In-memory bearer, single-use `#bootstrap`, and case-scoped SSE ticket manager."""

    def __init__(
        self,
        *,
        cli_token: str | None = None,
        bootstrap_ttl_seconds: int = 30,
        sse_ticket_ttl_seconds: int = 30,
        session_ttl_seconds: int = 43200,
    ) -> None:
        self._lock = threading.Lock()
        self._cli_token = cli_token or secrets.token_urlsafe(32)
        self._cli_token_hash = _sha256_hex(self._cli_token)
        self._bootstrap_ttl = max(5, bootstrap_ttl_seconds)
        self._sse_ticket_ttl = max(5, sse_ticket_ttl_seconds)
        self._session_ttl = max(60, session_ttl_seconds)

        self._bootstrap_codes: dict[str, float] = {}
        self._sessions: dict[str, _SessionRecord] = {}
        self._sse_tickets: dict[str, _SSETicketRecord] = {}
        self._known_secrets: deque[str] = deque(maxlen=_MAX_TRACKED_SECRETS)
        self._known_secrets.append(self._cli_token)

    @property
    def cli_token(self) -> str:
        """Return the process-scoped CLI bearer token (written only to `0600` `daemon.json`)."""
        return self._cli_token

    def get_known_secret_values(self) -> list[str]:
        """Snapshot raw tokens/codes/tickets issued by this manager for log redaction."""
        with self._lock:
            return list(self._known_secrets)

    def _track_secret(self, raw_value: str) -> None:
        self._known_secrets.append(raw_value)

    def _prune_expired_locked(self, now_mono: float) -> None:
        self._bootstrap_codes = {
            k: exp for k, exp in self._bootstrap_codes.items() if exp > now_mono
        }
        self._sessions = {
            k: rec for k, rec in self._sessions.items() if rec.expires_mono > now_mono
        }
        self._sse_tickets = {
            k: rec for k, rec in self._sse_tickets.items() if rec.expires_mono > now_mono
        }

    def mint_bootstrap_code(self) -> str:
        """Mint a short-lived single-use `#bootstrap=<code>` value."""
        code = secrets.token_urlsafe(32)
        code_hash = _sha256_hex(code)
        now_mono = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now_mono)
            self._bootstrap_codes[code_hash] = now_mono + self._bootstrap_ttl
            self._track_secret(code)
        return code

    def exchange_bootstrap_code(self, code: str) -> tuple[str, datetime, ActorContext]:
        """Atomically pop a single-use bootstrap code and mint an in-memory session token."""
        if not code:
            raise AuthenticationError("Invalid or expired bootstrap code.")
        code_hash = _sha256_hex(code)
        now_mono = time.monotonic()
        with self._lock:
            matched_key: str | None = None
            for stored_hash in self._bootstrap_codes:
                if secrets.compare_digest(stored_hash, code_hash):
                    matched_key = stored_hash
                    break
            expires_mono = self._bootstrap_codes.pop(matched_key, None) if matched_key else None
            self._prune_expired_locked(now_mono)
            if expires_mono is None or now_mono > expires_mono:
                raise AuthenticationError("Invalid or expired bootstrap code.")

            session_token = secrets.token_urlsafe(32)
            session_hash = _sha256_hex(session_token)
            session_id = f"sess_{secrets.token_hex(8)}"
            expires_at = utc_now() + timedelta(seconds=self._session_ttl)
            record = _SessionRecord(
                session_id=session_id,
                actor_id="analyst",
                role="analyst",
                expires_mono=now_mono + self._session_ttl,
                expires_at=expires_at,
            )
            self._sessions[session_hash] = record
            self._track_secret(session_token)

        actor = ActorContext(
            actor_id=record.actor_id,
            role=record.role,
            auth_method="session_token",
            session_id=record.session_id,
        )
        return session_token, expires_at, actor

    def authenticate_bearer(self, authorization_header: str | None) -> ActorContext:
        """Validate an `Authorization: Bearer <token>` header against CLI or session tokens."""
        if not authorization_header:
            raise AuthenticationError("Missing Authorization header.")
        parts = authorization_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise AuthenticationError("Invalid Authorization header format.")
        raw_token = parts[1].strip()
        if not raw_token:
            raise AuthenticationError("Empty bearer token.")

        token_hash = _sha256_hex(raw_token)
        if secrets.compare_digest(token_hash, self._cli_token_hash):
            return ActorContext(actor_id="cli", role="analyst", auth_method="cli_token")

        now_mono = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now_mono)
            for stored_hash, rec in self._sessions.items():
                if secrets.compare_digest(stored_hash, token_hash):
                    return ActorContext(
                        actor_id=rec.actor_id,
                        role=rec.role,
                        auth_method="session_token",
                        session_id=rec.session_id,
                    )
        raise AuthenticationError("Invalid or expired bearer token.")

    def revoke_session(self, authorization_header: str | None) -> bool:
        """Revoke an active in-memory session token (CLI token cannot be revoked remotely)."""
        if not authorization_header:
            return False
        parts = authorization_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        raw_token = parts[1].strip()
        if not raw_token:
            return False
        token_hash = _sha256_hex(raw_token)
        with self._lock:
            for stored_hash in list(self._sessions.keys()):
                if secrets.compare_digest(stored_hash, token_hash):
                    del self._sessions[stored_hash]
                    return True
        return False

    def mint_sse_ticket(self, actor: ActorContext, case_id: str) -> tuple[str, datetime]:
        """Mint a single-use, short-lived, case-scoped SSE stream ticket."""
        ticket = secrets.token_urlsafe(32)
        ticket_hash = _sha256_hex(ticket)
        now_mono = time.monotonic()
        expires_at = utc_now() + timedelta(seconds=self._sse_ticket_ttl)
        with self._lock:
            self._prune_expired_locked(now_mono)
            self._sse_tickets[ticket_hash] = _SSETicketRecord(
                case_id=case_id,
                actor=actor,
                expires_mono=now_mono + self._sse_ticket_ttl,
            )
            self._track_secret(ticket)
        return ticket, expires_at

    def consume_sse_ticket(self, ticket: str | None, case_id: str) -> ActorContext:
        """Atomically consume a single-use SSE ticket bound strictly to `case_id`."""
        if not ticket:
            raise AuthenticationError("Missing SSE ticket.")
        ticket_hash = _sha256_hex(ticket)
        now_mono = time.monotonic()
        with self._lock:
            matched_key: str | None = None
            for stored_hash in self._sse_tickets:
                if secrets.compare_digest(stored_hash, ticket_hash):
                    matched_key = stored_hash
                    break
            record = self._sse_tickets.pop(matched_key, None) if matched_key else None
            self._prune_expired_locked(now_mono)
            if record is None or now_mono > record.expires_mono:
                raise AuthenticationError("Invalid or expired SSE ticket.")
            if record.case_id != case_id:
                raise AuthenticationError("SSE ticket is not valid for the requested case.")
            return record.actor


def scrub_log_text(text: str, auth_manager: AuthManager | None = None) -> str:
    """Redact query tickets, bearer headers, bootstrap fragments, and active auth secrets."""
    cleaned = _TICKET_QUERY_RE.sub(r"\1[REDACTED]", text)
    cleaned = _TOKEN_QUERY_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _BOOTSTRAP_FRAG_RE.sub(r"\1[REDACTED]", cleaned)
    if auth_manager is not None:
        cleaned = redact_secrets(cleaned, auth_manager.get_known_secret_values())
    return cleaned


class TokenRedactingFilter(logging.Filter):
    """Logging filter scrubbing BOTH `record.msg` AND `record.args` (handles `uvicorn.access`)."""

    def __init__(self, auth_manager: AuthManager | None = None) -> None:
        super().__init__()
        self._auth_manager = auth_manager

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = scrub_log_text(record.msg, self._auth_manager)
        args = record.args
        if isinstance(args, tuple):
            record.args = tuple(
                scrub_log_text(item, self._auth_manager) if isinstance(item, str) else item
                for item in args
            )
        elif isinstance(args, dict):
            record.args = {
                k: (scrub_log_text(v, self._auth_manager) if isinstance(v, str) else v)
                for k, v in args.items()
            }
        return True


def attach_log_redaction_filter(auth_manager: AuthManager) -> TokenRedactingFilter:
    """Attach `TokenRedactingFilter` idempotently to uvicorn and server loggers."""
    filt = TokenRedactingFilter(auth_manager)
    for logger_name in ("uvicorn.access", "uvicorn.error", "uvicorn", "pivot_ir.server"):
        logger = logging.getLogger(logger_name)
        logger.filters = [f for f in logger.filters if not isinstance(f, TokenRedactingFilter)]
        logger.addFilter(filt)
    return filt


def normalize_bearer_for_test(token: str) -> dict[str, Any]:
    """Unused placeholder avoided."""
    return {"Authorization": f"Bearer {token}"}
