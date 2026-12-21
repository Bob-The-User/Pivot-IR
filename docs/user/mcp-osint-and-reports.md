# MCP Servers, OSINT Enrichment & Forensic Exports

Pivot-IR Phase 5 extends the local-first DFIR workbench with:

- **Namespaced MCP servers** (`stdio` and Streamable HTTP) with strict `mcp__<server_slug>__<tool_slug>` isolation and rug-pull schema pinning.
- **TLP-gated OSINT enrichment** (`dns_rdap`, `threatfox`, `urlhaus`, `abuseipdb`, `virustotal`) with internal-IP OpSec guards and zero secret leakage.
- **Offline MITRE ATT&CK Enterprise lookup** backed by a SHA-256-pinned STIX 2.1 bundle.
- **Forensic exporters & importers** for cited Incident Response reports (Markdown & CSP-locked HTML), STIX 2.1 bundles, and Timesketch timelines (JSONL & formula-safe CSV).

> **Note:** On a repo checkout, prefix commands with `pixi run` (for example `pixi run pivot mcp list`).

---

## 1. Configuring & Testing MCP Servers

Add MCP servers under `mcp_servers:` in `~/.config/pivot-ir/pivot.yaml`. Plaintext credential headers (`Authorization`, `X-Api-Key`, etc.) and dangerous dynamic-linker environment keys (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, etc.) are rejected at config load time — always reference secrets by `SecretStore` key name.

```yaml
mcp_servers:
  intel-local:
    name: intel-local
    transport: stdio
    command: python3
    args: ["/opt/mcp/server.py"]
    env_allowlist:
      LOG_LEVEL: "INFO"
    env_secrets:
      API_TOKEN: "my_mcp_api_token"
    default_risk_tier: local_sandbox
    timeout_seconds: 30
    max_output_bytes: 5242880
    tools:
      search_events:
        risk_tier: local_read
        output_normalizer: jsonl

  remote-ti:
    name: remote-ti
    transport: http
    url: "https://mcp.example.org/mcp"
    is_local: false
    api_key_secret: "remote_mcp_token"
    auth_header: "Authorization"
    auth_scheme: "Bearer"
```

Reserved server slugs (`core`, `hunt`, `cli`, `osint`, `mcp`) and duplicate normalized slugs are rejected. Any tool without an explicit risk tier fails closed to `external_osint`.

```bash
pivot mcp list
pivot mcp list --json
pivot mcp test intel-local
```

When a case has `offline_only=true`, outbound HTTP MCP discovery and calls are skipped completely.

---

## 2. TLP-Gated OSINT Enrichment

Store optional API keys in `SecretStore` (never inside `cases/` or `pivot.yaml`):

```bash
pivot secret set virustotal_api_key --vault-only
pivot secret set abuseipdb_api_key --vault-only
pivot secret set threatfox_api_key --vault-only
pivot secret set urlhaus_api_key --vault-only
```

`dns_rdap` works keyless. Run enrichment against an existing `entity_id`, a `<kind>:<value>` string, or a raw IOC:

```bash
pivot enrich case_acme_1234 198.51.100.24 --provider dns_rdap
pivot enrich case_acme_1234 sha256:44d88612fea8a8f36de82e1278abb02f... --provider virustotal
pivot enrich case_acme_1234 198.51.100.24 --provider abuseipdb --approval-id apr_...
```

Security invariants:
- `TLP:RED`, `TLP:AMBER+STRICT`, and `offline_only=true` hard-deny outbound IP/domain/URL OSINT queries with zero secret reads and zero HTTP calls.
- With `allow_hash_only_osint=true` (`pivot case policy <case> --allow-hash-only-osint`), hash-only lookups (`md5`/`sha1`/`sha256`) degrade to `HITL_APPROVAL` (CLI exits with code **`2`**).
- Private/internal IPs (RFC 1918, CGNAT, loopback, link-local/metadata, IPv6 ULA, multicast, unspecified) are refused even under `TLP:CLEAR`, while RFC 5737/3849 documentation test IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) remain queryable for lab fixtures.
- VirusTotal binary/sample uploads are hard-blocked.
- Raw provider JSON responses are archived read-only in `artifacts/` (`artifact_role="osint_response"`), verdicts merge conservatively (never downgrading `MALICIOUS`), and `osint_enriched` is recorded in `audit_log`.

---

## 3. Offline MITRE ATT&CK Enterprise Lookup

Query the bundled SHA-256-pinned STIX 2.1 Enterprise snapshot offline:

```bash
pivot mitre lookup T1059.001
pivot mitre lookup powershell --tactic TA0002 --platform Windows --limit 10
```

Install an updated verified STIX 2.1 snapshot into `<data_dir>/mitre/`:

```bash
pivot data sync-mitre --file /path/to/enterprise-attack.json --sha256 <64-hex-sha256>
# or over HTTPS with SSRF validation (up to 3 hops):
pivot data sync-mitre --url https://example.org/enterprise-attack.json --sha256 <64-hex-sha256>
```

---

## 4. Exporting Reports, STIX 2.1 & Timesketch

All exports targeting a path inside `cases/<case-id>/` must stay strictly under `reports/`. Symlinks and protected config/vault files are rejected.

### Cited Incident Response Report (Markdown / HTML)

```bash
pivot export case_acme_1234 --format md
pivot export case_acme_1234 --format html --title "Acme Phishing IR"
pivot export case_acme_1234 --format md --raw-iocs
pivot export case_acme_1234 --format html --allow-broken-citations
```

- Verifies the `audit_log` hash chain and every finding citation before writing.
- Fails closed on broken/missing citations unless `--allow-broken-citations` is passed (which embeds `[WARNING: CITATION BROKEN]`).
- Automatically defangs `ipv4`, `ipv6`, `domain`, `url`, and `email` IOCs unless `--raw-iocs` is specified.
- HTML exports embed a strict Content-Security-Policy meta tag (`default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`), escape all untrusted text including `<title>`, and block `javascript:`/`data:`/`vbscript:`/`file:` link schemes (including HTML-entity smuggling).
- Reports saved inside `reports/` are idempotently registered in `notes_reports`.

### STIX 2.1 Bundles

```bash
pivot export case_acme_1234 --format stix
pivot import case_acme_1234 /path/to/bundle.json --format stix
```

- Uses deterministic UUIDv5 IDs and exact OASIS STIX 2.1 TLP 2.0 `marking-definition` UUIDs.
- Imported STIX bundles are sealed as read-only artifacts (`normalizer_version="stix_bundle:2.1"`) with deterministic provenance-backed `Edge` records preserved across full-case `pivot reindex`.

### Timesketch JSONL / CSV

```bash
pivot export case_acme_1234 --format timesketch-jsonl
pivot export case_acme_1234 --format timesketch-csv
pivot import case_acme_1234 /path/to/timeline.jsonl --format timesketch
```

- Streams skew-adjusted `effective_events` with `message`, `datetime`, `timestamp_desc`, `timestamp` (epoch microseconds), and full Pivot-IR provenance columns.
- Neutralizes CSV/DDE formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`, and whitespace-prefixed formulas) by prefixing `'`.
