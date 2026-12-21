# Pivot-IR Architecture & Canonical Schema (Phase 1–5)

This document specifies the core storage, provenance, validation, secret isolation, deterministic ingestion, AST-sandboxed DuckDB SQL hunting, policy engine, CLI wrapper sandbox, SHA-256-pinned pack loader, zero-LLM pipeline, guardrailed agentic runtime, quarantined crystallization, and Phase 5 hybrid external integrations implemented under `pivot_ir/`. See [runtime-and-crystallization.md](runtime-and-crystallization.md) for Phase 4 internals and [integrating-mcp-and-exporters.md](integrating-mcp-and-exporters.md) for Phase 5 MCP, OSINT, MITRE ATT&CK, and exporter internals.

---

## 1. Module Layout & Protocols

`pivot_ir/core/protocols.py` defines four `@runtime_checkable` Python `Protocol` seams:

- **`CaseRepository`** (`pivot_ir/core/sqlite_store.py` → `SQLiteCaseRepository`): Thread-safe SQLite WAL persistence (`check_same_thread=False` guarded by `threading.RLock`, `isolation_level=None` with explicit `BEGIN IMMEDIATE` transactions).
- **`TimelineStore`** (`pivot_ir/core/duckdb_store.py` → `DuckDBTimelineStore`): Serialized-writer DuckDB analytics store (`threading.RLock` for DDL/DML writes, per-query `cursor()` for reads, hardened `HARDENED_DUCKDB_CONFIG`).
- **`SecretStore`** (`pivot_ir/core/secrets.py` → `KeyringSecretStore`, `EncryptedVaultSecretStore`, plus `register_secret_backend()`): Credential isolation strictly outside `cases/<case-id>/`.
- **`ExecutionBackend`** (`pivot_ir/integrations/cli_wrapper.py` → `SubprocessBackend`): Process-group isolated `shell=False` subprocess execution with scrubbed environment dicts, timeout, and output byte caps.

---

## 2. Portable Case Directory Layout

```text
cases/<case-id>/
├── case.json               # CaseManifest (schema_version, TLP, offline_only, settings, audit_head_seq/hash)
├── case.db                 # SQLite WAL store (13 tables, PRAGMA trusted_schema=OFF, foreign_keys=ON)
├── analytics.duckdb        # DuckDB timeline store (events, event_entities, artifact_skew, effective_events view)
├── artifacts/              # Immutable raw evidence (<sha256[:2]>/<sha256>.bin + .meta.json, mode 0444)
├── notes/                  # Analyst/agent Markdown notes
└── reports/                # Exported IR reports
```

All persisted timestamps use `format_utc_iso()` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`).

---

## 3. Collision-Free Hashing & IOC Canonicalization (`canonicalize.py`)

Structured hashes use `sha256_tuple(domain_tag, *parts)`, serializing `[domain_tag, *parts]` as compact UTF-8 JSON (`separators=(",", ":")`, `ensure_ascii=False`) before SHA-256:

| Domain Tag | Helper | Inputs |
|---|---|---|
| `"entity_case"` | `entity_case_id` | `(case_id, kind, canonical_value)` |
| `"entity_global"` | `global_entity_key` | `(kind, canonical_value)` |
| `"event"` | `event_id` | `(case_id, artifact_sha256, source_type, str(raw_offset))` |
| `"audit_genesis"` | `audit_genesis_hash` | `(case_id, case_created_at_iso)` |
| `"audit_entry"` | `audit_entry_hash` | `(prev_hash, str(seq), case_id, timestamp_utc_iso, actor_id, action_type, tool_name or "", risk_tier or "", policy_decision or "", payload_json)` |
| `"edge"` | `deterministic_edge_id` | `(case_id, source_entity_id, relation_type, target_entity_id, supporting_event_id or "", supporting_artifact_id or "")` |
| `"pack_manifest"` | `verify_pack_manifest` | `(manifest.name, manifest.version, canonical_json(manifest.files))` |
| `"wrapper_schema"` | `CLIWrapperDefinition.schema_hash` | `(canonical_json(wrapper.model_dump(mode="json")),)` |
| `"pipeline_def"` | `PipelineDefinition.content_sha256` | `(canonical_json(pipeline.model_dump(mode="json")),)` |
| `"mcp_schema"` | `compute_mcp_schema_hash` | `(server_slug, raw_tool_name, raw_description, canonical_json(input_schema))` |
| `"stix_edge"` | `_parse_stix_bundle_for_case` | `(case_id, artifact_sha256, src_entity_id, rel_type, dst_entity_id)` |

`canonicalize(kind, raw_value)` preserves trimmed `display_value`, applies `refang()` only to network/email kinds (`ipv4`, `ipv6`, `domain`, `url`, `email`), rejects leading-zero octal IPv4 octets, unwraps IPv4-mapped IPv6 to `ipv4`, normalizes IDNA UTS-46 domains to Punycode lowercase, preserves exact case in `url` `userinfo`/`path`/`query`/`fragment` and `unix_path`, preserves UNC `\\` prefixes on `win_path`, expands Windows registry hives (`HKLM` → `hkey_local_machine`, etc.), and validates `md5`/`sha1`/`sha256`/`cve`/`mitre_attack`.

---

## 4. SQLite (`case.db`) Schema (v1)

`SQLiteCaseRepository` sets `PRAGMA trusted_schema = OFF`, `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA synchronous = FULL`, and `PRAGMA busy_timeout = 5000`. Forward migrations track `PRAGMA user_version` (`CURRENT_SQLITE_SCHEMA_VERSION = 1`) and reject future versions with `SchemaMigrationError`.

| Table | Primary Key | Key Constraints & Invariants |
|---|---|---|
| `cases` | `id` | `tlp_level IN ('RED','AMBER+STRICT','AMBER','GREEN','CLEAR')`; `settings_json` stores Phase 3 per-case policy overrides |
| `artifacts` | `id` | `UNIQUE(case_id, sha256)`; `ingest_status IN ('pending','normalized','failed')`; `stored_relpath` strictly confined under `artifacts/` |
| `entities` | `id` | `UNIQUE(case_id, kind, canonical_value)`; `idx_entities_global_key`; partial `UNIQUE` on `(case_id, alias_token) WHERE alias_token IS NOT NULL`; `upsert_entity` merges `MIN(first_seen)` and `MAX(last_seen)` |
| `edges` | `id` | `CHECK (supporting_event_id IS NOT NULL OR supporting_artifact_id IS NOT NULL)`; `confidence BETWEEN 0.0 AND 1.0`; `idx_edges_supporting_artifact` |
| `findings` | `id` | `status IN ('open','confirmed','refuted','citation_broken')`; `confirm_finding()` requires ≥1 store-verified citation (`CitationIntegrityError` otherwise) |
| `finding_citations` | `(finding_id, target_type, target_id)` | `target_type IN ('event','artifact')` |
| `finding_entities` | `(finding_id, entity_id)` | Links findings to case entities |
| `notes_reports` | `id` | `kind IN ('note','report')`; `relpath` strictly confined under `notes/` or `reports/` |
| `agent_runs` | `id` | Reproducibility metadata (`pack_hash`, `model_id`, `temperature`, `seed`, `input_artifact_hashes_json`) |
| `pipeline_runs` | `id` | Deterministic pipeline run trace (`pipeline_sha256`, `params_json`, `steps_summary_json`) |
| `proposals` | `id` | `kind IN ('sql_hunt','yaml_pipeline','cli_wrapper','mapping_normalizer')` (`python_bridge` blocked in v0.1); `status IN ('staged','validated','validation_failed','promoted','rejected')` |
| `approvals` | `id` | `CHECK ((agent_run_id IS NOT NULL) + (pipeline_run_id IS NOT NULL) <= 1)`; `status IN ('pending','approved','edited','denied','expired')` |
| `audit_log` | `seq` | Protected by `audit_log_no_update` and `audit_log_no_delete` `BEFORE` triggers (`RAISE(ABORT, ...)`) |

---

## 5. DuckDB (`analytics.duckdb`) Schema (v1)

Opened strictly with `HARDENED_DUCKDB_CONFIG`:
`enable_external_access=False`, `autoinstall_known_extensions=False`, `autoload_known_extensions=False`, `allow_persistent_secrets=False`, `memory_limit='512MB'`.

- **`schema_meta`:** `(schema_version INTEGER PRIMARY KEY, updated_at TIMESTAMPTZ NOT NULL)`
- **`events`:** `(event_id VARCHAR PRIMARY KEY, case_id, timestamp_utc TIMESTAMPTZ, timestamp_raw, tz_assumed, source_type, event_category, action, summary, severity, host, user_name, process_name, src_ip, dst_ip, artifact_id, raw_offset, normalized_json JSON, raw_preview)`
- **`artifact_skew`:** `(artifact_id VARCHAR PRIMARY KEY, clock_skew_ms BIGINT NOT NULL DEFAULT 0)`
- **`event_entities`:** `(event_id, entity_id, artifact_id, role, PRIMARY KEY (event_id, entity_id, role))`
- **`effective_events` view:** Computes `e.timestamp_utc + (COALESCE(s.clock_skew_ms, 0) * INTERVAL '1 millisecond') AS effective_timestamp_utc` non-destructively.

---

## 6. Fail-Closed Case Validation (`CaseValidator`)

`CaseManager.open_case()` unconditionally runs `CaseValidator.validate()` in 4 stages:
1. **Filesystem & Manifest Sweep:** Uses `os.lstat` / `os.walk(..., followlinks=False)` to reject symlinks, FIFOs, sockets, and device nodes without blocking on `open()`, verifies required files/dirs, warns on untrusted customization directories (`rules/`, `skills/`, `agents/`, `pipelines/`, `wrappers/`, `hunts/`), and validates `case.json`.
2. **SQLite Audit & Split-Brain Check:** Opens `case.db` with `PRAGMA trusted_schema = OFF`, runs `PRAGMA integrity_check`, verifies `sqlite_master` contains zero views, zero virtual tables, and exactly the canonical `audit_log_no_update` / `audit_log_no_delete` triggers (`RAISE(ABORT`), cross-checks `cases` against `case.json`, verifies confined `stored_relpath`/`relpath` values, and only then resets `proposals.status = 'validated'` to `'staged'`.
3. **DuckDB Audit:** Opens `analytics.duckdb` with `HARDENED_DUCKDB_CONFIG`, verifies `events`, `event_entities`, `artifact_skew`, and `schema_meta` are `BASE TABLE`s with no unexpected objects and zero user-defined macros in `duckdb_functions()`, then refreshes `effective_events`.
4. **Audit Chain Verification:** Runs `AuditLogger.verify_chain()` from genesis (`seq = 0`) through `case.json` `(audit_head_seq, audit_head_hash)`.

---

## 7. Deterministic Ingestion & Two-Layer SQL Sandbox (Phase 2)

- **Ingestion Backbone (`pivot_ir/ingest/`):** `open_safe_binary_stream()` enforces streaming chunk decompression (`max_depth=3`, `max_ratio=100.0`, `max_bytes`), `iter_bounded_lines()` caps single lines at `1 MiB` (`truncated_record=True`), and `parse_forensic_timestamp()` resolves naive vs. offset timestamps deterministically without calling `datetime.now()`.
- **Built-In & Declarative Normalizers:** `NormalizerRegistry` scores `evtx`, `cloudtrail`, `syslog`, `jsonl`, `csv`, and `text_eml`; `DeclarativeMappingNormalizer` loads `os.lstat`-guarded YAML mappings (`MappingNormalizerSpec`) with safe dot-path traversal.
- **Entity Graph & Crash-Safe 7-Step `IngestionService`:** `IOCExtractor` extracts bounded, ReDoS-safe observables and deterministic `Edge`s (`supporting_artifact_id` always populated). `IngestionService` executes atomic DuckDB timeline replacement followed by single-transaction SQLite `commit_artifact_normalization()`, post-ingest `verify_finding_citations()`, and `audit_log` + `case.json` head updates.
- **Two-Layer DuckDB SQL Hunt Sandbox (`pivot_ir/core/sql_sandbox.py`):** Layer 1 (`validate_hunt_sql`) parses single `SELECT` / set-operation statements via `sqlglot`, enforces lexically scoped ancestor CTE resolution and `ALLOWED_HUNT_TABLES`, and blocks dangerous DuckDB functions; Layer 2 (`DuckDBTimelineStore.execute_sandboxed_query`) executes on a dedicated cursor with `cursor.interrupt()` timeout, JSON cell normalization, and `max_rows`/`max_bytes` truncation.

---

## 8. Policy Engine, CLI Sandbox, Pack Loader & Pipelines (Phase 3)

- **Policy Engine & HITL State Machine (`pivot_ir/policy/engine.py`):** Evaluates the deterministic FIRST TLP 2.0 × Risk-Tier × `offline_only` matrix with pre-gates (cloud LLM `TLP:RED` + `sanitization_enabled`, raw artifact upload guard, unclassified fail-closed to `external_osint`, strict boolean `CasePolicySettings`). `enforce()` enforces bidirectional `pipeline_run_id`/`agent_run_id` origin binding, `tool_schema_hash` rug-pull protection, argument binding, and single-use `approval_consumed` anti-replay via `audit_log`; `deny()` automatically cancels awaiting linked `pipeline_runs`.
- **`SubprocessBackend` & Declarative CLI Wrappers (`pivot_ir/integrations/cli_wrapper.py`):** `shell=False`, `start_new_session=True`, process-group `SIGKILL` on timeout/byte cap, scrubbed 5-key allowlist `env`, Leading-Dash Guard, `vault.enc`/`runtime_dir` blocklist, 3-tier binary resolution (Pixi → SHA-256-verified non-world-writable `<data_dir>/bin/` → sanitized `PATH`), and Pointer-First `ToolOutputPointer` archival (`4 KiB` UTF-8 preview cap).
- **SHA-256-Pinned Pack Loader & Core Pack (`pivot_ir/packs/`):** Enforces `os.lstat` non-symlink confinement, `1 MiB` file caps, exact `pack.yaml` SHA-256 pins (failing closed on unpinned files and `"core"` spoofing), untrusted `cases/<case-id>/` hard-block, lazy frontmatter-only `SKILL.md` indexing (`load_skill_body()` re-verifies SHA-256), and ships the built-in Core Pack (`pivot_ir/packs/core/`, including `tshark.yaml` with `-n` DNS-disabled).
- **Zero-LLM Deterministic Pipelines (`pivot_ir/pipelines/`):** Validates DAG acyclicity via deterministic Kahn topological sort, resolves only `${params.<name>}` and transitive-ancestor `${steps.<id>.<field>}` placeholders (zero `eval`/`jinja2`, preserving scalar types), persists `pipeline_runs` before policy evaluation, and verifies `pipeline_sha256` on `resume()`.

---

## 9. Hybrid External Integrations (Phase 5)

- **Shared Outbound SSRF Guard (`pivot_ir/core/net.py`):** Centralizes URL validation, IPv6-embedded IPv4 unwrapping (`ipv4_mapped`, `sixtofour`, `teredo`), exact `(host, port)` `allow_local_target` pinning at both pre-flight and connect time, chunked bounded response reading, and opt-in per-hop validated redirects (stripping sensitive headers cross-origin).
- **Hardened `MCPClientManager` (`pivot_ir/integrations/mcp_client.py`):** Strict `mcp__<server_slug>__<tool_slug>` namespacing with anti-shadowing, description hygiene, scrubbed `stdio` transport (non-blocking chunked selector reads, never `readline()`), SSRF-guarded Streamable HTTP (JSON + `202` + multi-line SSE), live `tools/list` rug-pull re-verification (`mcp_rug_pull_blocked`), and Pointer-First archival (`artifact_role="mcp_raw_output"`).
- **TLP-Gated OSINT Service (`pivot_ir/integrations/osint.py`):** `dns_rdap`, `threatfox`, `urlhaus`, `abuseipdb`, and `virustotal` (uploads hard-blocked), explicit private/internal IP OpSec refusal (preserving RFC 5737/3849 test IPs), policy-before-secret ordering with `validate_effective_args`, conservative verdict merging, and `artifact_role="osint_response"` archival.
- **Offline MITRE ATT&CK Index (`pivot_ir/integrations/mitre.py`, `pivot_ir/data/`):** Bundled SHA-256-pinned STIX 2.1 snapshot (14 Enterprise tactics + 79 DFIR techniques/sub-techniques), optional verified `<data_dir>/mitre/` override (`sync-mitre`), and `core__mitre_lookup` (`local_read`) wired into Core Pack agents.
- **Forensic Exporters & Importers (`pivot_ir/integrations/exporters/`):** Output-confined (`reports/` inside case dir) atomic writers for Cited IR Reports (Markdown + CSP-locked XSS-safe HTML with raw-URL scheme validation and pre-export citation/audit verification), deterministic UUIDv5 STIX 2.1 bundles (exact OASIS TLP 2.0 marking UUIDs + idempotent reindex-safe importer), and streaming Timesketch JSONL/CSV (CSV formula neutralization + `TimesketchNormalizer` registered in `default_registry()`).

---

## Change Log

- **Phase 1 (2026-12-12 — Validated):** Initialized repository foundation, canonical Pydantic v2 models, `sha256_tuple` & `canonicalize.py`, dual-store SQLite/DuckDB persistence (`v1`), `ArtifactManager`, `AuditLogger`, 4-stage `CaseValidator`, `KeyringSecretStore` & Argon2id/AES-256-GCM `EncryptedVaultSecretStore`, `CaseManager`, and Typer CLI (`init`, `case`, `secret`, `audit`). Verified with `pixi run test` (`34 passed`), PEP 621 clean `uv` venv (`34 passed`), `pixi run lint` (`ruff` 0 errors, `mypy --strict` 0 errors across 16 source files), 10 hostile trap probes, and 8 CLI manual checks.
- **Phase 2 (2026-12-17 — Validated):** Resolved Phase 1 carryover hardening (`FIND-P1-01`, `02`, `04`, `05`, `06`), implemented two-layer DuckDB SQL sandbox & parameterized hunt runner (`sql_sandbox.py`), streaming gzip-bomb/line/XXE/ReDoS parser defenses, YAML mapping normalizer, 6 deterministic normalizers (`evtx`, `jsonl`, `csv_tsv`, `syslog_cef`, `cloudtrail`, `text_eml`), `IOCExtractor`, 7-step crash-safe `IngestionService`, CLI commands (`ingest`, `reindex`, `skew`, `query`, `entities` with terminal control-sequence sanitization), and Phase 2 user/dev docs. Verified with `pixi run test` (`80 passed`), isolated PEP 621 `uv` venv (`80 passed`, 0 GPL/AGPL deps across 42 distributions), `pixi run lint` (`ruff` 0 errors, `mypy --strict` 0 errors across 30 source files), 10/10 hostile trap probes, and 8/8 CLI manual checks.
- **Phase 3 (2026-12-18 — Validated):** Resolved all 6 carryover findings (`FIND-P1-03`, `FIND-P2-01`–`05`), implemented `PolicyEngine` + persistent HITL approval state machine, `SubprocessBackend` + declarative YAML CLI wrappers + 3-tier binary resolution + Pointer-First archival, SHA-256-pinned `PackLoader` + lazy `SKILL.md` indexing + built-in Core Pack (`14` pinned files + `pack.yaml`), deterministic Kahn-sorted `PipelineDefinition` / `PipelineRunner` (`resume()` integrity check), Typer CLI commands (`case policy`, `tools`, `packs`, `pipeline`, `approvals`), and Phase 3 user/dev docs + `pack-and-pipeline-authoring` skill. Verified with `pixi run test -v` (`180 passed`), `pixi run lint` (`ruff` 0 errors, `mypy --strict` 0 errors across 40 source files), offline PEP 621 wheel build (`15/15` Core Pack files, `179/180` pytest — `FIND-P3-03` cwd path, `0` GPL/AGPL deps across 43 Pixi / 35 wheel distributions), `29/29` hostile runtime probe assertions, and `8/8` manual CLI checks.
- **Phase 4 (2026-12-19 — Validated with Findings):** Added `httpx>=0.27` (BSD-3-Clause), resolved all 9 Phase 3 carryovers (`FIND-P3-01`–`09`), implemented `UntrustedFencer` (`runtime/fencing.py`), two-tier `ReversibleSanitizer` + 48-byte `StreamingRehydrator` (`runtime/sanitizer.py`), SSRF-guarded connect-time-pinned `LLMRouter` with 5 adapters (`runtime/llm.py`), Pointer-First multi-agent `AgentRuntime` & `AgentToolBus` (`runtime/engine.py`), quarantined workflow crystallization (`crystallize/{validator,analyzer,promoter}.py` with bounded YAML AST/alias-expansion bomb defense), updated Core Pack agents (`pack.yaml` re-pinned), CLI (`pivot hunt`, `pivot proposals`), and Phase 4 user/dev docs. Turn 1 QA clamped `checkpoint.effective_max_risk_tier` on `AgentRuntime.resume()` (`engine.py:1582`); Turn 2b remediation resolved B1 (JSON-escaped `win_path` & scoped `(?i:...)` entity sanitization), B2 (`max_bytes`/`limit` bounds, `entity_ids` FK pre-check, ancestor risk/depth clamping, checkpoint `AgentRuntimeError` wrapping), and B3 (strict YAML mapping requirement for `sql_hunt` proposals). Verified with `pixi run test` (`218 passed`), `pixi run lint` (`ruff` 0 errors, `mypy --strict` 0 errors across 49 source files), isolated PEP 621 wheel pytest (`218/218`), `0` GPL/AGPL deps across `48` distributions, `10/10` hostile traps, and `7/7` manual CLI checks.
- **Phase 5 (2026-12-21 — Validated with Findings):** Zero new dependencies, schema `v1` unchanged. Resolved all 7 Phase 4 carryovers (`FIND-P4-01`–`06`, `FIND-P4-09`). Implemented shared outbound SSRF guard (`pivot_ir/core/net.py` with IPv6-embedded IPv4 unwrapping, exact `(host, port)` `allow_local_target` pinning, bounded response reads, and opt-in per-hop validated redirects), hardened `MCPClientManager` (`integrations/mcp_client.py` with scrubbed `stdio`, SSRF-guarded Streamable HTTP + multi-line SSE, anti-shadowing, and live rug-pull schema hash re-verification), TLP-gated `OSINTEnrichmentService` (`integrations/osint.py` with 5 providers, explicit internal-IP refusal preserving RFC 5737/3849 test IPs, policy-before-secret ordering, and hard-blocked VT binary uploads), offline SHA-256-pinned MITRE ATT&CK STIX 2.1 index (`integrations/mitre.py`, `pivot_ir/data/`, `core__mitre_lookup` in re-pinned Core Pack), cited MD/CSP-locked HTML Report, deterministic UUIDv5 STIX 2.1, and streaming formula-safe Timesketch exporters/importers (`integrations/exporters/`), STIX-preserving/sidecar-skipping `reindex()` (`ingest/service.py`), CLI (`mcp`, `enrich`, `mitre`, `data`, `export`, `import`), and Phase 5 user/dev docs. Verified across Turn 1 QA and Turn 2 Hostile Audit with `pixi run lint` (`ruff` 0 errors, `mypy --strict` 0 errors across 58 source files), `pixi run test -v` (`254 passed in 12.72s`), isolated PEP 621 wheel pytest (`254 passed in 12.62s`), `0` GPL/AGPL/LGPL deps across `48` distributions, `9/9` hostile trap probes, and `7/7` manual CLI steps (`0` validator fixes applied; `9` non-blocking findings `FIND-P5-01`–`09`: `1` `MEDIUM`, `8` `LOW`).
- **Phase 6 (2026-12-21 — Validated with Findings):** Added `fastapi>=0.115` (MIT), `uvicorn>=0.32` (BSD-3-Clause), `python-multipart>=0.0.12` (Apache-2.0) and `serve` task; schema `v1` unchanged. Resolved all 8 Phase 5 carryovers (`FIND-P5-01`–`03`, `05`–`09`); `FIND-P5-04` remains deferred to Phase 8. Hardened `AuditLogger.append()` and `CaseManager.update_case_settings()` manifest anchor concurrency; added `ServerConfig`, daemon error classes, `update_finding()`, `get_note_report()`, `list_audit_entries_page()`, parameterized `search_effective_events()` with facets, `IngestionService.ingest_stream()`, and `CaseValidator.validate(..., duckdb_conn=...)`. Implemented `pivot_ir/server/` (`schemas`, `runtime_descriptor`, `auth`, pure ASGI `middleware`, single-writer `case_pool`, `events` SSE broker, `dependencies`, `app`, 12 route modules, `51` `/api/v1/*` routes, placeholder `static/index.html`) and `pivot_ir/cli/proxy.py` + `pivot serve` (socket-first ephemeral binding, `0600` `daemon.json`, transparent REST CLI proxying with exit code `2` HITL parity). Turn 1 QA fixed `SIGTERM` `daemon.json` cleanup (`pivot_ir/cli/main.py`) so clean `SIGTERM` removes the descriptor despite `uvicorn.Server.capture_signals()` re-raising `SIGTERM`. Verified across Turn 1 QA and Turn 2 Hostile Audit with `pixi run lint` (`ruff` 0 errors, `mypy --strict` 0 errors across `81` source files), `pixi run test -v` (`273 passed, 1 warning in 23.00s`), license audit (`0` GPL/AGPL/LGPL across `54` distributions), offline PEP 621 wheel build (`23` `pivot_ir/server/` files + zip-import `INDEX_OK: True`), `9/9` hostile trap probes, and `6/6` manual checks (`desc_cleaned=True`; `14` non-blocking findings `FIND-P6-01`–`14`: `1` `MEDIUM`, `13` `LOW`). See [Daemon API & Auth](daemon-api-and-auth.md).
