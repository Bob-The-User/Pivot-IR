# Policy Governance, Sandboxed CLI Wrappers & Deterministic Pipelines

Pivot-IR evaluates every tool invocation, CLI wrapper, and pipeline step deterministically in Python against the active case's FIRST TLP 2.0 classification, `offline_only` flag, and explicit boolean override settings.

---

## 1. Per-Case Policy Settings (`pivot case policy`)

View or update per-case policy override flags stored identically in `case.db` (`cases.settings_json`) and `case.json` (`settings`), with every change recorded in the hash-chained `audit_log` (`case_settings_updated`):

```bash
# View active policy settings
pivot case policy <case-id>

# Enable hash-only OSINT lookups (still HITL-gated) on TLP:RED / AMBER+STRICT
pivot case policy <case-id> --allow-hash-only-osint

# Disable an override explicitly
pivot case policy <case-id> --no-allow-hash-only-osint --json
```

Supported flags (strict JSON booleans; non-boolean values fail closed):

| CLI Flag | Setting Key | Effect |
|---|---|---|
| `--allow-hash-only-osint` / `--no-allow-hash-only-osint` | `allow_hash_only_osint` | Degrades hash-only `external_osint` lookups on `TLP:RED` / `TLP:AMBER+STRICT` from `DENY` to `HITL_APPROVAL`. |
| `--allow-external-uploads` / `--no-allow-external-uploads` | `allow_external_uploads` | Degrades raw artifact uploads on `AMBER` / `GREEN` / `CLEAR` from `DENY` to `HITL_APPROVAL` (still `DENY` on `offline_only`, `RED`, `AMBER+STRICT`). |
| `--allow-tlp-red-cloud-llm` / `--no-allow-tlp-red-cloud-llm` | `allow_tlp_red_cloud_llm` | Permits cloud LLM routing under `TLP:RED` **only** when `sanitization_enabled=True`. |
| `--require-hitl-internal-query` / `--no-require-hitl-internal-query` | `require_hitl_internal_query` | Tightens `internal_query` under `TLP:AMBER+STRICT` from `ALLOW` to `HITL_APPROVAL`. |
| `--require-hitl-clear-osint` / `--no-require-hitl-clear-osint` | `require_hitl_clear_osint` | Tightens `external_osint` under `TLP:CLEAR` from `ALLOW` to `HITL_APPROVAL`. |

---

## 2. FIRST TLP 2.0 × Risk-Tier Decision Matrix

| Risk Tier | `offline_only=True` | `TLP:RED` | `TLP:AMBER+STRICT` | `TLP:AMBER` | `TLP:GREEN` | `TLP:CLEAR` |
|---|---|---|---|---|---|---|
| `local_read` | `ALLOW` | `ALLOW` | `ALLOW` | `ALLOW` | `ALLOW` | `ALLOW` |
| `local_sandbox` | `HITL_APPROVAL` | `HITL_APPROVAL` | `HITL_APPROVAL` | `HITL_APPROVAL` | `HITL_APPROVAL` | `HITL_APPROVAL` |
| `internal_query` | `DENY` | `HITL_APPROVAL` | `ALLOW` *(HITL if pack/setting)* | `ALLOW` | `ALLOW` | `ALLOW` |
| `external_osint` | `DENY` | `DENY` *(hash-only HITL override)* | `DENY` *(hash-only HITL override)* | `HITL_APPROVAL` | `HITL_APPROVAL` | `ALLOW` *(HITL if pack/setting)* |
| `active_collection` | `DENY` | `HITL_APPROVAL` | `HITL_APPROVAL` | `HITL_APPROVAL` | `HITL_APPROVAL` | `HITL_APPROVAL` |
| `containment` | `DENY` | `HITL_APPROVAL` | `HITL_APPROVAL` | `HITL_APPROVAL` | `HITL_APPROVAL` | `HITL_APPROVAL` |

Unclassified tools (`risk_tier=None`) fail closed as `external_osint`.

---

## 3. Sandboxed CLI Wrappers (`pivot tools`)

CLI wrappers execute with `shell=False`, scrubbed environment dicts (`PATH`, `LANG`, `LC_ALL`, `HOME`, `TMPDIR` only), process-group `SIGKILL` on timeout/byte-cap breach, Leading-Dash option-injection rejection, and Pointer-First stdout archival (`0444` full output in `artifacts/`, UTF-8 preview capped at 4 KiB).

```bash
# List loaded declarative CLI wrappers and their schema hashes
pivot tools list

# Run a wrapper (exits with code 2 when HITL approval is required)
pivot tools run <case-id> strings -p artifact_id=<art-id> -p min_length=6

# Re-run with a single-use approved HITL ID
pivot tools run <case-id> strings -p artifact_id=<art-id> -p min_length=6 --approval-id <apr-id>
```

Binary resolution order:
1. Active Pixi / Python environment `bin/`.
2. Checksum-verified `<data_dir>/bin/<binary>` (`PIVOT_DATA_DIR` / `XDG_DATA_HOME/pivot-ir/bin/` / `~/.local/share/pivot-ir/bin/`). Must be a non-symlink, non-world-writable regular file matching `binary_checksums` in `pivot.yaml` or `checksums.sha256`. Missing or mismatched checksums fail closed without falling back to `PATH`.
3. Sanitized system `PATH` (absolute entries only).

Built-in wrappers in the Core Pack: `strings`, `yara`, `tshark` (always passes `-n` to disable live DNS resolution), and `hayabusa`.

---

## 4. Packs & Lazy Skills (`pivot packs`)

```bash
# List verified SHA-256-pinned Packs
pivot packs list

# Inspect a pack's rules, agents, skills, hunts, wrappers, and pipelines
pivot packs inspect core

# Lazily load and verify a skill Markdown body on demand
pivot packs inspect core --skill triage-workflow
```

Portable `cases/<case-id>/` directories are **never** scanned for executable packs, rules, skills, pipelines, hunts, or wrappers.

---

## 5. Deterministic Pipelines & HITL Approvals (`pivot pipeline`, `pivot approvals`)

Zero-LLM declarative YAML pipelines execute in deterministic Kahn topological order and record full provenance (`pipeline_sha256`, `params`, `steps_summary`) in SQLite `pipeline_runs`:

```bash
# List loaded pipelines
pivot pipeline list

# Run the built-in zero-LLM ingest + triage hunts pipeline
pivot pipeline run <case-id> ingest_and_triage -p source_path=/path/to/events.jsonl

# Run a HITL-gated pipeline (exits with code 2 and prints approval_id / run_id)
pivot pipeline run <case-id> artifact_strings_triage -p artifact_id=<art-id> --json

# Review pending approvals
pivot approvals list <case-id> --status pending

# Approve (optionally editing arguments via JSON object) or deny
pivot approvals approve <case-id> <apr-id> --by alice
pivot approvals approve <case-id> <apr-id> --by alice --args-json '{"artifact_id":"<art-id>","min_length":8}'
pivot approvals deny <case-id> <apr-id> --by alice --reason "Not needed"

# Resume a paused AWAITING_APPROVAL pipeline run
pivot pipeline run <case-id> --resume <pip-run-id>
```

Approvals are single-use (`approval_consumed` logged in `audit_log`), schema-pinned (`tool_schema_hash`), argument-bound, and strictly bound to their originating `pipeline_run_id` or `agent_run_id`. Denying a linked approval automatically cancels its paused `pipeline_runs` row.
