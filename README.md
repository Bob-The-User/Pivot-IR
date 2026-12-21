# Pivot-IR

**Pivot-IR** is a local-first Digital Forensics & Incident Response (DFIR) and Threat Hunting workbench designed around deterministic ingestion, cryptographic provenance, portable case bundles, and fail-closed security boundaries.

> **Current Milestone:** Phase 6 — Local-First Daemon API, Bootstrap Auth & Real-Time Streaming.

## Core Design Principles

- **Portable, Self-Contained Cases (`cases/<case-id>/`):** Every case lives in a single portable directory containing `case.json` (manifest & audit head anchor), `case.db` (SQLite WAL state, entity graph, findings, approvals, proposals, append-only `audit_log`), `analytics.duckdb` (high-volume timeline events and non-destructive `artifact_skew`), `artifacts/` (read-only `0444` SHA-256 archived evidence), `notes/`, and `reports/`.
- **Zero-Secret Case Boundaries:** API keys and credentials are never stored inside `cases/<case-id>/`. Secrets live exclusively in the OS Keyring or an Argon2id + AES-256-GCM encrypted local vault (`~/.config/pivot-ir/vault.enc`, `0600`), unlocked via TTY prompt or `PIVOT_VAULT_PASSPHRASE_FD`.
- **Fail-Closed Portable Case Validation:** Opening a case runs `CaseValidator` across 4 stages (symlink/FIFO/socket sweep, SQLite `trusted_schema=OFF` & trigger/split-brain audit, DuckDB `BASE TABLE` & macro audit, and `audit_log` hash-chain verification) and resets any imported `validated` proposals back to `staged`.
- **Collision-Free Provenance & Deterministic Canonicalization:** All entity and event hashes use domain-tagged JSON-tuple SHA-256 (`sha256_tuple`) and per-kind IOC normalization (`canonicalize`).

## Installation

### Option 1: Pixi (Recommended)

[Pixi](https://pixi.sh) manages Python 3.12+, Node 22+, `libmagic`, and `yara-python` (`linux-64` / `osx-64` conda-forge targets; `libmagic` is installed across all platforms):

```bash
pixi install
pixi run pivot --version
```

### Option 2: Standard Python Virtual Environment (PEP 621)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pivot --version
```

## Quick Start

```bash
# Initialize a new portable case (defaults to ./cases)
pixi run pivot init "Phishing Triage" --tlp AMBER

# List, inspect, and validate cases
pixi run pivot case list
pixi run pivot case info <case-id>
pixi run pivot case validate <case-id>

# Verify the append-only audit hash chain
pixi run pivot audit verify <case-id>

# Ingest evidence, adjust clock skew, query via SQL sandbox, and list IOCs
pixi run pivot ingest <case-id> /path/to/Security.evtx
pixi run pivot skew <case-id> <artifact-id> -- -5000
pixi run pivot query <case-id> "SELECT effective_timestamp_utc, action, host FROM effective_events LIMIT 20"
pixi run pivot entities <case-id> --defang

# Store and list isolated credentials (interactive TTY or --value-fd)
pixi run pivot secret set VIRUSTOTAL_API_KEY --vault-only
pixi run pivot secret list --vault-only

# Policy governance, pinned packs, sandboxed CLI wrappers, and deterministic pipelines
pixi run pivot case policy <case-id> --allow-hash-only-osint
pixi run pivot packs list
pixi run pivot packs inspect core --skill triage-workflow
pixi run pivot tools list
pixi run pivot pipeline list
pixi run pivot pipeline run <case-id> ingest_and_triage -p source_path=/path/to/events.jsonl
pixi run pivot approvals list <case-id> --status pending

# Guardrailed agentic hunts and quarantined workflow crystallization
pixi run pivot hunt <case-id> "Triage suspicious PowerShell activity" --agent lead-investigator
pixi run pivot proposals analyze <case-id>
pixi run pivot proposals list <case-id>
pixi run pivot proposals diff <case-id> <proposal-id> --pack crystallized
pixi run pivot proposals promote <case-id> <proposal-id> --pack crystallized --by analyst

# Namespaced MCP servers, TLP-gated OSINT, offline MITRE ATT&CK & exports
pixi run pivot mcp list
pixi run pivot mcp test <server-name>
pixi run pivot enrich <case-id> 198.51.100.24 --provider dns_rdap
pixi run pivot mitre lookup T1059.001
pixi run pivot export <case-id> --format html
pixi run pivot export <case-id> --format stix
pixi run pivot export <case-id> --format timesketch-csv
pixi run pivot import <case-id> /path/to/bundle.json --format stix

# Local-first daemon API & transparent CLI proxy (single-writer DuckDB discipline)
pixi run serve
pixi run pivot serve --host 127.0.0.1 --port 8765 --open
```

See [Quickstart & Secret Management](docs/user/quickstart-and-secrets.md), [Evidence Ingestion, Clock Skew & SQL Hunting](docs/user/ingestion-and-hunting.md), [Policy, CLI Wrappers & Pipelines](docs/user/policy-and-pipelines.md), [Agentic Hunts & Workflow Crystallization](docs/user/agent-hunts-and-crystallization.md), [MCP Servers, OSINT & Forensic Exports](docs/user/mcp-osint-and-reports.md), and [Local Daemon API & Remote Access](docs/user/daemon-and-remote-access.md) for full CLI flags, environment variables, and hunt syntax.

## Documentation

- **User Guide (Setup & Secrets):** [docs/user/quickstart-and-secrets.md](docs/user/quickstart-and-secrets.md)
- **User Guide (Ingestion & SQL Hunting):** [docs/user/ingestion-and-hunting.md](docs/user/ingestion-and-hunting.md)
- **User Guide (Policy, Wrappers & Pipelines):** [docs/user/policy-and-pipelines.md](docs/user/policy-and-pipelines.md)
- **User Guide (Agentic Hunts & Crystallization):** [docs/user/agent-hunts-and-crystallization.md](docs/user/agent-hunts-and-crystallization.md)
- **User Guide (MCP, OSINT & Reports):** [docs/user/mcp-osint-and-reports.md](docs/user/mcp-osint-and-reports.md)
- **User Guide (Local Daemon & Remote Access):** [docs/user/daemon-and-remote-access.md](docs/user/daemon-and-remote-access.md)
- **Developer Architecture & Schema:** [docs/dev/architecture-and-schema.md](docs/dev/architecture-and-schema.md)
- **Developer Guide (Writing Normalizers):** [docs/dev/writing-normalizers.md](docs/dev/writing-normalizers.md)
- **Developer Guide (Writing Packs & Skills):** [docs/dev/writing-packs-and-skills.md](docs/dev/writing-packs-and-skills.md)
- **Developer Guide (Runtime & Crystallization):** [docs/dev/runtime-and-crystallization.md](docs/dev/runtime-and-crystallization.md)
- **Developer Guide (MCP, OSINT & Exporters):** [docs/dev/integrating-mcp-and-exporters.md](docs/dev/integrating-mcp-and-exporters.md)
- **Developer Guide (Daemon API & Auth):** [docs/dev/daemon-api-and-auth.md](docs/dev/daemon-api-and-auth.md)
- **Contributing & Quality Gates:** [CONTRIBUTING.md](CONTRIBUTING.md)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
