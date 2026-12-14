# Quickstart & Secret Management

This guide covers initializing and validating Pivot-IR portable cases, verifying tamper-evident audit chains, configuring `pivot.yaml`, and storing credentials safely outside case directories.

---

## 1. Configuration & Environment Variables

Pivot-IR resolves settings from defaults, an optional `pivot.yaml` file, and environment overrides:

| Environment Variable | Default | Purpose |
|---|---|---|
| `PIVOT_CONFIG_DIR` | `$XDG_CONFIG_HOME/pivot-ir` or `~/.config/pivot-ir` | Directory holding `pivot.yaml` and encrypted `vault.enc` |
| `PIVOT_CASES_DIR` | `./cases` | Default root directory for portable `cases/<case-id>/` folders |
| `XDG_RUNTIME_DIR` | `<config_dir>/run` | Runtime directory (`$XDG_RUNTIME_DIR/pivot-ir`) |
| `PIVOT_VAULT_PASSPHRASE_FD` | *(unset)* | Open integer file descriptor supplying the vault passphrase in headless/CI runs |

### Optional `pivot.yaml`

Place `~/.config/pivot-ir/pivot.yaml` (must be a regular non-symlink file):

```yaml
cases_dir: ./cases
max_artifact_bytes: 536870912 # 512 MiB
default_tlp: AMBER            # RED | AMBER+STRICT | AMBER | GREEN | CLEAR
default_offline_only: false
secrets:
  backend: auto               # auto | keyring | vault
  # vault_path: ~/.config/pivot-ir/vault.enc
```

---

## 2. Case Lifecycle CLI

### `pivot init`

Create a new portable case directory with initialized SQLite (`case.db`), DuckDB (`analytics.duckdb`), `case.json`, `artifacts/`, `notes/`, `reports/`, and the genesis `case_created` audit entry:

```bash
pivot init "Ransomware Triage" \
  --tlp RED \
  --offline-only \
  --sanitization \
  --description "Initial triage of host WS-014" \
  --cases-dir ./cases \
  --json
```

Flags:
- `--cases-dir <path>`: Root directory for cases (overrides `PIVOT_CASES_DIR`).
- `--tlp <level>`: `RED`, `AMBER+STRICT`, `AMBER`, `GREEN`, or `CLEAR`.
- `--offline-only / --online-allowed`: Enforce strict offline-only policy flag.
- `--sanitization / --no-sanitization`: Enable reversible entity alias sanitization for outbound LLM calls.
- `--description <text>`: Optional human-readable case summary.
- `--json`: Emit structured JSON output.

### `pivot case list`

List valid cases in the configured cases directory:

```bash
pivot case list --cases-dir ./cases --json
```

### `pivot case info`

Run fail-closed validation on a case (by case ID, unique case name, or directory path) and display metadata and counts:

```bash
pivot case info <case-id> --cases-dir ./cases --json
```

### `pivot case validate`

Run the 4-stage `CaseValidator` integrity suite on a portable case directory:

```bash
pivot case validate <case-id> --cases-dir ./cases --json
```

By default, `pivot case validate` resets any imported `proposals` rows with `status = 'validated'` back to `'staged'` so untrusted shared cases cannot smuggle pre-validated automation. Pass `--no-reset-proposals` to inspect without resetting.

---

## 3. Verifying the Audit Hash Chain

Every security-relevant action is recorded in SQLite's trigger-protected `audit_log` table and anchored to `case.json` (`audit_head_seq` and `audit_head_hash`). Verify integrity at any time with:

```bash
pivot audit verify <case-id> --cases-dir ./cases --json
```

If any row is modified, deleted, reordered, truncated at the tail, or if the append-only triggers are missing or altered, `pivot audit verify` exits non-zero.

---

## 4. Secret Management (`pivot secret`)

Credentials are stored **exclusively** in your OS Keyring (`keyring`) or in an Argon2id + AES-256-GCM encrypted local vault (`~/.config/pivot-ir/vault.enc`, mode `0600` inside a `0700` directory). **Never** store credentials inside `cases/<case-id>/`.

### Commands

```bash
# Interactive TTY prompt (recommended for workstation use)
pivot secret set VIRUSTOTAL_API_KEY

# Force local encrypted vault instead of OS Keyring
pivot secret set ABUSEIPDB_API_KEY --vault-only

# List stored secret names (values are never printed)
pivot secret list --vault-only --json

# Delete a secret
pivot secret delete ABUSEIPDB_API_KEY --vault-only
```

### Headless / Automation Unlock via File Descriptors

Pivot-IR intentionally omits `--passphrase` and `--value` CLI flags (which leak secrets via `ps`) and plaintext `PIVOT_VAULT_PASSPHRASE` environment variables. In non-TTY environments, pass both the vault passphrase and secret value through open file descriptors:

```bash
# Example using bash process substitution (FD 3 = passphrase, FD 4 = secret value)
PIVOT_VAULT_PASSPHRASE_FD=3 \
  pivot secret set VIRUSTOTAL_API_KEY --vault-only --value-fd 4 \
  3<<<"your-strong-vault-passphrase" \
  4<<<"your-virustotal-api-key"
```

Secret names must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
