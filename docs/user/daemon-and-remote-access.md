# User Guide — Local Daemon API & Remote Access

Pivot-IR includes a local-first FastAPI daemon (`pivot serve`) that owns single-writer DuckDB connections for concurrent CLI and Web UI access.

## Starting the Daemon

```bash
# Start on loopback 127.0.0.1:8765 (default)
pixi run serve

# Or pass explicit options
pixi run pivot serve --host 127.0.0.1 --port 8765 --cases-dir ./cases

# Launch browser via single-use 30s #bootstrap=<code> fragment
pixi run pivot serve --open

# Bind an ephemeral port (writes actual bound port to 0600 daemon.json)
pixi run pivot serve --port 0

# Export OpenAPI schema without starting the server
pixi run pivot serve --export-openapi ./openapi.json
```

When running, the daemon writes `<runtime_dir>/daemon.json` with strict `0600` owner-only permissions inside a `0700` runtime directory and holds an exclusive `daemon.lock`. A second `pivot serve` targeting the same runtime directory exits immediately with an error.

## Transparent CLI Proxy Mode

While `pivot serve` is active for the same `--cases-dir`, case and DuckDB CLI commands automatically detect `daemon.json` and proxy over localhost REST — eliminating DuckDB single-writer lock conflicts:

- `pivot init`, `pivot case list|info|validate|policy`
- `pivot ingest` (streams multipart uploads and forwards `--mapping` YAML)
- `pivot reindex` (forwards `--mapping` YAML)
- `pivot skew`, `pivot query` (inline SQL or `--hunt` file), `pivot entities`
- `pivot audit verify`
- `pivot tools run`, `pivot pipeline run`
- `pivot approvals list|approve|deny` (preserves `--by`)
- `pivot hunt`
- `pivot proposals analyze|list|diff|promote|reject` (preserves `--by` and live-reloads packs on promote)
- `pivot enrich`
- `pivot export` (external `--output` writes client-side `0600` without leaving stray files inside `reports/`)
- `pivot import`

Commands that pause for HITL approval return the same `APPROVAL REQUIRED` message and exit code `2` whether running directly or proxied through the daemon.

When the daemon stops, `daemon.json` is automatically removed and the CLI falls back seamlessly to direct local mode.

## Remote Access (Recommended: SSH Tunneling)

By default, `pivot serve` binds strictly to `127.0.0.1`. Do **not** expose the daemon directly to untrusted networks. To access a remote investigation workstation securely, forward the port over SSH:

```bash
ssh -L 8765:127.0.0.1:8765 analyst@dfir-workstation
```

If you explicitly pass a non-loopback `--host` (e.g., `0.0.0.0`), the daemon emits a `SECURITY WARNING` to `stderr` and still requires explicit `--allowed-origin` entries (wildcards `*` and `null` are rejected).

## Managing Secrets with a Running Daemon

- The REST API exposes `GET /api/v1/secrets` (names only — never values), `POST /api/v1/secrets` (write-only), and `DELETE /api/v1/secrets/{name}`.
- If using the encrypted local vault (`vault.enc`) without an unlocked session (`PIVOT_VAULT_PASSPHRASE_FD`), `/api/v1/secrets` returns HTTP `423 Locked` while `GET /api/v1/integrations` continues returning HTTP `200` with `"secret_store_locked": true`.
