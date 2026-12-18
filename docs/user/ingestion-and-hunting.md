# Evidence Ingestion, Clock Skew & SQL Hunting

This guide covers ingesting forensic artifacts into Pivot-IR cases, reindexing sealed evidence deterministically, adjusting non-destructive clock skew, querying timelines with the AST-sandboxed DuckDB SQL engine, and inspecting extracted IOCs.

---

## 1. Ingesting Artifacts (`pivot ingest`)

`pivot ingest` streams an evidence file into `cases/<case-id>/artifacts/`, seals it read-only (`0444`) by `SHA-256`, detects or applies the specified normalizer, extracts canonical entities and provenance-backed edges, and records events in `analytics.duckdb`.

```bash
# Auto-detect format and ingest
pivot ingest <case> /path/to/Security.evtx --cases-dir ./cases --json

# Explicit format, timezone for naive timestamps, TLP override, and initial skew
pivot ingest <case> /path/to/app.jsonl \
  --format jsonl \
  --tz America/New_York \
  --skew-ms -5000 \
  --tlp RED \
  --source-tool filebeat \
  --cases-dir ./cases \
  --json

# Ingest using a declarative YAML mapping normalizer
pivot ingest <case> /path/to/telemetry.edr.jsonl \
  --mapping ./custom_edr.yaml \
  --cases-dir ./cases
```

### Supported Built-In Formats

| `--format` Name | Source Types | Notes |
|---|---|---|
| `evtx` | `evtx` | Binary `.evtx` (`PyEvtxParser`) and exported Windows Event XML (`defusedxml`, XXE blocked) |
| `cloudtrail` | `cloudtrail` | AWS CloudTrail `.json`, `.json.gz`, and NDJSON streams |
| `syslog` | `syslog`, `cef` | ArcSight CEF (`CEF:0|...`), RFC 5424, and RFC 3164 (supports `.gz`) |
| `jsonl` | `jsonl` | ECS and generic `.jsonl` / `.ndjson` (supports `.gz`, isolates malformed lines) |
| `csv` | `csv`, `tsv` | `.csv` and `.tsv` (supports `.gz`, safe delimiter detection, 1 MiB line cap) |
| `text_eml` | `eml`, `text` | RFC 5322 `.eml` (in-memory attachment hashing) and `.txt` / `.log` |

### Flags
- `--format <name>`: Explicit normalizer name (mutually exclusive with `--mapping`).
- `--mapping <path>`: Path to a declarative YAML mapping normalizer file.
- `--tz <iana-tz>`: Assumed IANA timezone for naive timestamps (default: `UTC`).
- `--skew-ms <int>`: Initial clock-skew offset in milliseconds (default: `0`).
- `--tlp <level>`: Override TLP 2.0 classification (`RED`, `AMBER+STRICT`, `AMBER`, `GREEN`, `CLEAR`).
- `--source-tool <text>`: Optional collection tool label.
- `--force`: Re-normalize even if an artifact with the same `SHA-256` is already normalized.
- `--cases-dir <path>`: Root directory containing cases.
- `--json`: Emit structured JSON output.

---

## 2. Deterministic Reindexing (`pivot reindex`)

Re-parse sealed evidence files directly from `cases/<case-id>/artifacts/` after verifying each file's `SHA-256` digest on disk. Because `event_id` and `Edge.id` derive strictly from immutable provenance (`sha256_tuple`), reindexing preserves IDs, recovers from interrupted/pending ingests, and transitions orphaned `confirmed` findings to `citation_broken`.

```bash
# Reindex all sealed artifacts in a case
pivot reindex <case> --cases-dir ./cases --json

# Reindex a single artifact with an updated YAML mapping or timezone
pivot reindex <case> \
  --artifact art_0123456789abcdef... \
  --mapping ./updated_mapping.yaml \
  --tz UTC
```

Flags: `--artifact <id>`, `--format <name>`, `--mapping <path>`, `--tz <iana-tz>`, `--cases-dir <path>`, `--json`.

---

## 3. Non-Destructive Clock Skew (`pivot skew`)

Adjust an artifact's timeline offset without ever mutating raw `events.timestamp_utc`. Queries against `effective_events` reflect `effective_timestamp_utc` immediately, and `audit_log` records the old and new skew values.

```bash
# Positive skew (+30 seconds)
pivot skew <case> <artifact-id> 30000 --cases-dir ./cases

# Negative skew (-5 seconds): place options before `--` and `--` before negative numbers
pivot skew <case> <artifact-id> --cases-dir ./cases --json -- -5000
```

---

## 4. AST-Sandboxed SQL Hunting (`pivot query`)

`pivot query` executes read-only DuckDB queries validated by a two-layer sandbox:
1. **Layer 1 (`sqlglot` AST allowlist):** Single `SELECT` / set-operation statement only, restricted strictly to `effective_events`, `events`, `event_entities`, `artifact_skew`, and lexically scoped CTEs; dangerous DuckDB file/extension/eval functions are blocked.
2. **Layer 2 (Bounded Cursor + Interrupt Watchdog):** Executes on a dedicated cursor with `enable_external_access=false`, `memory_limit='512MB'`, `cursor.interrupt()` timeout, and `max_rows` / `max_bytes` caps.

```bash
# Inline read-only SQL query
pivot query <case> \
  "SELECT effective_timestamp_utc, action, host, user_name FROM effective_events ORDER BY effective_timestamp_utc LIMIT 25" \
  --cases-dir ./cases

# Parameterized .sql or .yaml hunt with bound $-parameters
pivot query <case> \
  --hunt ./my_hunt.sql \
  -p action=network_connect \
  --limit 100 \
  --timeout 10.0 \
  --cases-dir ./cases \
  --json
```

### Parameterized `.sql` Hunt Format

```sql
---
name: filter_by_action
description: Filter timeline events by exact action
version: "1.0"
default_limit: 100
timeout_seconds: 15.0
params:
  - name: case_id
    type: string
    required: true
  - name: action
    type: string
    required: true
---
SELECT event_id, action, host, effective_timestamp_utc
FROM effective_events
WHERE case_id = $case_id AND action = $action
ORDER BY effective_timestamp_utc ASC
```

When a parameter named `case_id` is declared and omitted from `-p`, `pivot query --hunt` binds the active case ID automatically. Supported parameter types: `string`, `int`, `float`, `bool`, `timestamp`.

Flags: `--hunt <path>`, `-p / --param KEY=VALUE` (repeatable), `--limit <int>`, `--timeout <float>`, `--max-bytes <int>` (default `2097152`), `--cases-dir <path>`, `--json`.

---

## 5. Inspecting Extracted Entities (`pivot entities`)

List canonicalized IOCs and entities extracted during ingestion. Network and email observables are defanged by default (`--defang`) to prevent accidental clicks; pass `--raw` for raw canonical values.

```bash
# List defanged entities (default)
pivot entities <case> --cases-dir ./cases

# Filter by kind and emit JSON with raw canonical values
pivot entities <case> --kind ipv4 --raw --limit 50 --cases-dir ./cases --json
```

Flags: `--kind <EntityKind>`, `--defang / --raw`, `--limit <int>` (default `100`), `--cases-dir <path>`, `--json`.
