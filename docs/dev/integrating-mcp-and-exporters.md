# Developer Guide: MCP, OSINT, MITRE & Exporters (Phase 5)

This document details the Phase 5 outbound networking, MCP client isolation, OSINT enrichment service, offline MITRE ATT&CK index, and forensic exporter/importer internals.

---

## 1. Shared Outbound SSRF Guard (`pivot_ir/core/net.py`)

`pivot_ir/core/net.py` consolidates outbound HTTP defenses used by `LLMRouter`, `MCPClientManager`, `OSINTEnrichmentService`, and `sync_mitre_snapshot()`:

- **`validate_outbound_url(url, *, allow_local, allow_local_target, resolver, error_cls)`:** Rejects empty/control-char URLs, non-`http(s)` schemes, embedded credentials, empty DNS responses, and disallowed IP ranges.
- **IP Unwrapping (`unwrap_ip_candidates`):** Evaluates raw IP plus IPv6 `ipv4_mapped`, `sixtofour`, and `teredo` (server + client) embedded IPv4 addresses.
- **Unconditional Blocks:** `is_link_local`, `is_multicast`, `is_unspecified`, and `is_reserved` are blocked even when `allow_local=True`.
- **Exact Local Target Pinning:** `allow_local_target=(host, port)` is checked at **both** pre-flight and connect time inside `SSRFGuardedNetworkBackend.connect_tcp()`, preventing cross-port localhost smuggling and DNS rebinding while preserving TLS SNI.
- **`read_bounded_response(response, *, max_bytes, error_cls)`:** Chunked `iter_bytes(65536)` reader aborting immediately on cap breach.
- **`fetch_with_validated_redirects(..., max_redirects=0)`:** Always executes with `follow_redirects=False`, resolves `Location` via `urljoin`, enforces `allow_local=False` on redirect hops, requires `https` for cross-origin redirects, strips sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `X-Api-Key`, `Key`, `Auth-Key`), and closes previous responses before following.

`pivot_ir/runtime/llm.py` re-exports `IPResolver`, `validate_outbound_url`, and `SSRFGuardedNetworkBackend` wrapped with `error_cls=LLMError` for backward compatibility.

---

## 2. Hardened `MCPClientManager` (`pivot_ir/integrations/mcp_client.py`)

- **Namespacing & Anti-Shadowing:** All discovered tools register as `mcp__<server_slug>__<tool_slug>`. Tools attempting to start with `core__`, `hunt__`, `cli__`, `osint__`, or `mcp__` raise `MCPError`.
- **Description Hygiene:** Replaces `\r`/`\n`/`\t` with spaces, strips `[\x00-\x1f\x7f]`, truncates to `<= 1024` chars, and prefixes `[UNTRUSTED_MCP_TOOL_DESC server={server_slug}] `.
- **Schema Hash Pinning:** `compute_mcp_schema_hash()` computes `sha256_tuple("mcp_schema", server_slug, raw_tool_name, raw_description, canonical_json(input_schema))` over raw server-supplied fields.
- **Scrubbed `stdio` Transport:** Explicit 5-key minimal env + `env_allowlist` + call-time `env_secrets` from `SecretStore` (never `os.environ.copy()`), `shell=False`, `start_new_session=True`, non-blocking `os.read(fd, 65536)` + `selectors.DefaultSelector` under a monotonic deadline (never `readline()`), unconditional process-group `SIGKILL` and scratch-dir cleanup.
- **Streamable HTTP Transport:** SSRF-guarded client with `Accept: application/json, text/event-stream`, `Mcp-Session-Id` propagation, `202 Accepted` handling for notifications, bounded response reads, redirect rejection, and multi-line SSE parsing.
- **Rug-Pull Verification:** `call_tool()` always freshly fetches `tools/list` from the active session before `PolicyEngine.enforce(..., tool_schema_hash=current_tool.tool_schema_hash)`. On hash mismatch with an `approval_id`, it appends `mcp_rug_pull_blocked` to `audit_log` before re-raising `PolicyDeniedError` without calling `tools/call`.
- **Pointer-First Archival:** Archives raw tool output in `artifacts/` (`artifact_role="mcp_raw_output"`) or runs `output_normalizer` (skipped on JSON-RPC errors and `isError: true`).

---

## 3. TLP-Gated OSINT Service (`pivot_ir/integrations/osint.py`)

- Built-in providers implement the `OSINTProvider` protocol: `DNSRDAPProvider` (`dns_rdap`), `ThreatFoxProvider` (`threatfox`), `URLhausProvider` (`urlhaus`), `AbuseIPDBProvider` (`abuseipdb`), `VirusTotalProvider` (`virustotal`).
- `is_non_public_infrastructure_ip()` checks explicit internal/special CIDR blocks rather than `ip.is_private`, so RFC 5737/3849 documentation test IPs remain usable in DFIR test fixtures.
- `PolicyEngine.enforce()` runs **before** secret retrieval and HTTP requests, using `validate_effective_args` to reject `EDITED` approvals that swap providers, target internal IPs, or mutate a `TLP:RED`/`TLP:AMBER+STRICT` hash-only lookup into an IP/domain/URL lookup before `approval_consumed` commits.
- Verdicts merge via `merge_verdicts()` (`UNKNOWN < BENIGN < SUSPICIOUS < MALICIOUS`; preserves `INTERNAL`).
- `VirusTotalProvider.upload_sample()` submits `uploads_raw_artifact=True` and unconditionally raises `PolicyDeniedError`.

---

## 4. Offline MITRE ATT&CK Index (`pivot_ir/integrations/mitre.py`)

- Bundled snapshot lives at `pivot_ir/data/mitre_attack_enterprise.stix.json` with companion `mitre_attack_enterprise.sha256` (14 Enterprise tactics + 79 core DFIR techniques/sub-techniques).
- `MitreAttackIndex.load()` rejects symlinks, computes streaming SHA-256, verifies via `secrets.compare_digest`, and prefers a verified `<data_dir>/mitre/` override installed by `sync_mitre_snapshot()`.
- Exposed to agents as `core__mitre_lookup` (`RiskTier.LOCAL_READ`) in Core Pack `lead-investigator.md` and `timeline-hunter.md` (with re-pinned `pivot_ir/packs/core/pack.yaml`).

---

## 5. Forensic Exporters & Importers (`pivot_ir/integrations/exporters/`)

- **Shared Confinement (`__init__.py`):** `resolve_export_path()` rejects symlinks, restricts in-case writes strictly to `reports/`, and blocks overwriting `vault.enc`/`pivot.yaml` outside the case directory. `atomic_write_bytes()` writes via temp file + `fsync` + `os.replace`.
- **Report Compiler (`report.py`):** Runs `audit.verify_chain()`, `repo.verify_finding_citations()`, and `timeline.get_effective_events_by_ids()`; fails closed with `CitationIntegrityError` unless `strict_citations=False`. HTML output embeds `REPORT_CSP_POLICY`, escapes `<title>` and all spans with `html.escape(..., quote=True)`, and validates raw link schemes before escaping (blocking control chars and HTML-entity scheme smuggling).
- **STIX 2.1 (`stix.py`):** Deterministic UUIDv5 exporter with exact OASIS TLP 2.0 `marking-definition` UUIDs, escaped indicator patterns, non-empty `object_refs`, and built-in `validate_stix_bundle()`. Importer enforces size/object/pattern caps, seals raw JSON as `stix_bundle:2.1`, and creates deterministic `Edge.id`s (`sha256_tuple("stix_edge", ...)`). `IngestionService.reindex()` preserves STIX artifacts via `reindex_stix_artifact()` and skips `osint_response`/`mcp_raw_output` sidecars.
- **Timesketch (`timesketch.py`):** Streaming exporter reading `effective_events` in bounded batches with `sanitize_csv_cell()` formula-injection neutralization. `TimesketchNormalizer` is registered in `default_registry()` and returns `0.95` only when `message`, `datetime`, and `timestamp_desc` are all present.
