# Agentic Hunts & Workflow Crystallization

Pivot-IR combines deterministic zero-LLM workflows with a guardrailed multi-agent runtime. Repeat investigative steps start as agent-assisted exploration and can be crystallized into SHA-256-pinned Packs (`~/.config/pivot-ir/packs/<pack>/`).

## Running a Guardrailed Hunt

Configure one or more named LLM profiles in `~/.config/pivot-ir/pivot.yaml`. Reference API keys **strictly** by `SecretStore` key name — never inline secrets in `pivot.yaml` or inside a case folder.

```yaml
llm:
  default_profile: local_ollama
  role_profiles:
    lead-investigator: cloud_sonnet
    timeline-hunter: local_ollama
  profiles:
    local_ollama:
      name: local_ollama
      provider: ollama
      model: qwen2.5:14b
      base_url: http://127.0.0.1:11434
      is_local: true
    cloud_sonnet:
      name: cloud_sonnet
      provider: anthropic
      model: claude-sonnet-4-20250514
      base_url: https://api.anthropic.com
      api_key_secret: ANTHROPIC_API_KEY
      is_local: false
```

Store credentials out-of-band:

```bash
pivot secret set ANTHROPIC_API_KEY
```

Start a hunt:

```bash
pivot hunt case_acme_1234 "Triage suspicious PowerShell activity and summarize findings" \
  --agent lead-investigator
```

Useful flags:
- `--agent <name>`: Pack `AgentDefinition` to execute (default: `lead-investigator`).
- `--profile <name>`: Override the configured LLM profile.
- `--max-turns <n>` / `--max-tokens <n>`: Override execution budgets.
- `--json`: Emit structured JSON output.

### Human-in-the-Loop (HITL) Pause & Resume

Whenever an agent requests a `local_sandbox` action (`core__ingest`, `cli__strings`, `cli__yara`, `cli__tshark`, `cli__hayabusa`, or `core__run_pipeline` on a pipeline containing `ingest` or `cli_wrapper` steps), `pivot hunt` pauses safely and exits with code **`2`**:

1. Inspect the pending approval (real **rehydrated** values are always shown):
   ```bash
   pivot approvals list case_acme_1234 --status pending
   ```
2. Approve, edit, or deny:
   ```bash
   pivot approvals approve case_acme_1234 apr_... --by analyst
   # or edit arguments:
   pivot approvals approve case_acme_1234 apr_... --args-json '{"artifact_id":"art_...","min_length":6}'
   # or deny (cancels the paused agent run and any linked pipeline run):
   pivot approvals deny case_acme_1234 apr_... --reason "out of scope"
   ```
3. Resume the paused hunt:
   ```bash
   pivot hunt case_acme_1234 --resume run_... --approval-id apr_...
   ```

## TLP 2.0, Offline Mode & Reversible Sanitization

- `offline_only=true` hard-denies all non-local cloud LLM providers.
- `TLP:RED` hard-denies cloud LLM providers unless **both** `allow_tlp_red_cloud_llm=true` (`pivot case policy <case> --allow-tlp-red-cloud-llm`) **and** `sanitization_enabled=true` (`--sanitization` on `pivot init`) are active.
- When sanitization is active on outbound cloud LLM calls:
  - Internal IPs, hostnames, usernames, emails, internal domains, and paths are replaced with deterministic `[[PIVOT_ALIAS:KIND_NNNN]]` tokens persisted in `entities.alias_token`.
  - Inline API keys, Bearer tokens, private keys, and unindexed RFC1918 IPs are aliased **ephemerally in memory only** and are never written to `case.db` or `audit_log`.
  - Streaming replies rehydrate split tokens safely via a sliding-window buffer, and HITL Approval Cards always display real rehydrated targets.

## Quarantined Workflow Crystallization

Analyze verified traces for repeated deterministic patterns (e.g., repeated ad-hoc `core__query_events` SQL queries):

```bash
pivot proposals analyze case_acme_1234
pivot proposals list case_acme_1234
pivot proposals diff case_acme_1234 prp_... --pack crystallized
pivot proposals promote case_acme_1234 prp_... --pack crystallized --by analyst
# or reject:
pivot proposals reject case_acme_1234 prp_... --reason "too case-specific"
```

Safety guarantees:
- `cases/<case-id>/` is never executed as a Pack.
- `pivot proposals promote` always re-validates raw `content_yaml` from scratch (never trusting cached `proposals.status == 'validated'`).
- Promoting into the built-in `core` pack is blocked.
- Promoted files are atomically written into `~/.config/pivot-ir/packs/<pack>/` and SHA-256-pinned in `pack.yaml`.
