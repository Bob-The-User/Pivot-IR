# Developer Guide — Local-First Daemon API, Auth & Real-Time Streaming

This guide documents Pivot-IR's Phase 6 FastAPI daemon (`pivot_ir/server/`), authentication lifecycle, pure ASGI security middleware, single-writer DuckDB `CasePool`, real-time SSE broker, and transparent CLI proxy (`pivot_ir/cli/proxy.py`).

## Architecture Overview

```mermaid
flowchart LR
    CLI["pivot CLI (DaemonProxyClient)"] -->|"Bearer cli_token (0600 daemon.json)"| MW["HostOriginSecurityMiddleware (Pure ASGI)"]
    UI["Web UI / Client"] -->|"#bootstrap exchange -> in-memory Bearer"| MW
    UI -->|"GET /stream?ticket= (30s single-use)"| MW
    MW --> API["FastAPI Routers (/api/v1/*)"]
    API --> POOL["CasePool (1 handle per case)"]
    POOL -->|"mutation_lock (bounded local ops)"| STORE["SQLite WAL + DuckDB"]
    API -->|"active_run_ids (no mutation_lock on LLM wait)"| RUNTIME["AgentRuntime"]
    RUNTIME --> BROKER["CaseEventBroker (deque replay + async queues)"]
    BROKER --> SSE["/api/v1/cases/{case_id}/stream"]
```

## Module Layout (`pivot_ir/server/`)

- `schemas.py` — Strict Pydantic v2 (`extra="forbid"`) request/response DTOs.
- `runtime_descriptor.py` — `DaemonDescriptor`, `DaemonRuntimeLock` (`0700` runtime dir, `flock` `daemon.lock`, atomic `0600` `daemon.json`), and `read_verified_descriptor()`.
- `auth.py` — `ActorContext`, `PermissionChecker` RBAC seam, `DefaultPermissionChecker`, `AuthManager` (SHA-256 hashed in-memory secrets, `secrets.compare_digest`), and `TokenRedactingFilter` (scrubbing both `record.msg` and `record.args`).
- `middleware.py` — Pure ASGI `HostOriginSecurityMiddleware` (no `BaseHTTPMiddleware` so SSE streams never buffer) enforcing single allowlisted `Host`, `Origin` / `Sec-Fetch-Site` CSRF checks, pre-parse streaming body byte caps, strict CSP, and `Cache-Control: no-store` on `/api/*`.
- `case_pool.py` — Single-writer `CasePool` with `CASE_ID_RE` confinement, symlink rejection, `CaseValidator` on open, fast `mutation_lock` (`RLock`), and `active_run_ids` (`409 Conflict` double-resume guard).
- `events.py` — Thread-safe/async `CaseEventBroker` with monotonic IDs, `deque(maxlen=200)` replay buffer (`Last-Event-ID`), bounded `asyncio.Queue(maxsize=512)`, and `lagged` notices.
- `dependencies.py` — `ServerState` (with thread-safe `reload_packs()`), `require_actor`, and `sanitize_filename_only()`.
- `app.py` — `create_app()` factory with FastAPI `lifespan` cleanup, centralized exception-to-HTTP-status handlers, modular routers, and symlink/traversal-safe static SPA serving.
- `routes/` — `auth.py`, `cases.py`, `artifacts.py`, `timeline.py`, `graph.py`, `findings.py`, `runs.py`, `proposals.py`, `approvals.py`, `audit.py`, `integrations.py`, `stream.py`.

## Security Invariants

1. **Zero Disk-Persisted Browser Tokens:** Bootstrap codes (`30s` TTL) are atomically popped on `POST /api/v1/auth/exchange` and exchanged for an in-memory session token (`session_ttl_seconds`, default `43200`). Never store bearer tokens in `localStorage` or pass them in query URLs.
2. **Case-Scoped Single-Use SSE Tickets:** `POST /api/v1/auth/sse-ticket` issues a `30s`, single-use ticket bound strictly to one `case_id`. Replays, cross-case reuse, expired tickets, and raw `cli_token`/`session_token` values passed to `?ticket=` return `401`.
3. **DNS Rebinding & CSRF Defense:** `HostOriginSecurityMiddleware` requires exactly one allowlisted `Host`, blocks `Origin: null` and unlisted origins, and blocks mutating requests with `Sec-Fetch-Site: cross-site` unless explicitly allowlisted. Wildcard `*` entries are forbidden.
4. **Streaming Body Byte Caps:** Pre-parse ASGI checks reject oversized requests with `413` before Starlette spools multipart bodies to disk (`max_upload_bytes + 1 MiB` for POST `/artifacts` and `/imports`; `2 MiB` for all other `/api/*` routes).
5. **Log Redaction:** `TokenRedactingFilter` scrubs `?ticket=`, `?token=`, `Authorization: Bearer`, `#bootstrap=`, and all issued secret strings from both `record.msg` and `record.args` (covering `uvicorn.access` tuple arguments).
6. **Two-Tier Concurrency:** `entry.mutation_lock` guards bounded local mutations while `AgentRuntime.run()`/`resume()` run without holding `mutation_lock` so outbound LLM waits never stall timeline queries. Concurrent duplicate resumes are blocked with `409 Conflict` via `entry.claim_run(run_id)`.
7. **Atomic Manifest Anchor Guard:** `AuditLogger.append()` reads and atomically writes `case.json` inside `self._repo.transaction()`; `CaseManager.update_case_settings()` holds `handle.repo.lock` across SQLite update, manifest write, and audit append.
8. **Confinement & Sandbox Parity:**
   - Notes (`PUT`/`POST /notes`) are confined strictly to `notes/*.md` with `0o600` mode.
   - Exports (`POST /exports`) accept only bare filenames inside `reports/` (or `persist_to_reports=False` for inline CLI proxy delivery); downloads (`GET /exports/download`) serve `application/octet-stream` with `Content-Disposition: attachment` and `Content-Security-Policy: default-src 'none'; sandbox`.
   - `POST /timeline/hunt` routes raw SQL, named pack hunts, and inline `SQLHuntDefinition` payloads through `run_sql_hunt()` + DuckDB sandbox.
   - `GET /secrets` returns `backend` and `names` only (`423` if vault locked); `GET /integrations` degrades gracefully with `secret_store_locked: true`.
   - `POST /proposals/{proposal_id}/promote` always re-validates freshly and calls `ServerState.reload_packs()`.
   - Unmatched `/api/*` paths always return JSON `404` (never HTML SPA fallback).

## Exception Mapping

| Domain Exception | HTTP Status | Error Code |
|---|---|---|
| `AuthenticationError` | `401` | `unauthorized` |
| `ForbiddenError` / `PolicyDeniedError` | `403` | `forbidden` / `policy_denied` |
| `CaseNotFoundError` | `404` | `not_found` |
| `CitationIntegrityError` / `RunConflictError` | `409` | `citation_integrity` / `run_conflict` |
| `ArtifactSizeLimitError` | `413` | `size_limit_exceeded` |
| `VaultLockedError` | `423` | `vault_locked` |
| `QueryTimeoutError` | `504` | `query_timeout` |
| `ApprovalRequiredError` (action routes) | `202` | `awaiting_approval` |
| Other domain/validation errors | `400` | — |

## Configuration (`pivot.yaml` `server:` section)

```yaml
server:
  host: 127.0.0.1
  port: 8765
  bootstrap_ttl_seconds: 30
  sse_ticket_ttl_seconds: 30
  session_ttl_seconds: 43200
  allowed_origins: []
  allowed_hosts: []
  max_upload_bytes: null
```

## Exporting OpenAPI Schema

```bash
pixi run pivot serve --export-openapi /path/to/openapi.json
```
