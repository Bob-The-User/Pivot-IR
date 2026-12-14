# Contributing to Pivot-IR

Thank you for contributing to Pivot-IR! This repository enforces strict reproducibility, license hygiene, and adversarial safety standards.

## Development Setup

### Using Pixi (Primary Toolchain)

```bash
pixi install
pixi run test
pixi run lint
```

### Using `uv` / Standard `venv` (PEP 621 Compatibility)

```bash
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
pytest
```

> **Platform Packaging Note:** `pyproject.toml` configures `libmagic` across `linux-64`, `osx-arm64`, `osx-64`, and `win-64`, while `yara-python` is pinned under `[tool.pixi.target.linux-64.dependencies]` and `[tool.pixi.target.osx-64.dependencies]` because conda-forge does not publish `yara-python` artifacts for `osx-arm64` or `win-64`.

## Quality & Verification Gates

Before submitting any change, all of the following checks must pass with zero errors:

1. **Test Suite:** `pixi run test` (`pytest`)
2. **Ruff Lint:** `pixi run lint-ruff` (`ruff check pivot_ir tests`)
3. **Strict Static Type Checking:** `pixi run lint-mypy` (`mypy pivot_ir` with `strict = true`)
4. Or run both lint checks together: `pixi run lint`

## Coding & Security Standards

- **License Discipline:** Pivot-IR is licensed under **Apache 2.0**. Never add GPL or AGPL direct or transitive dependencies in `pyproject.toml` (or `web/package.json` in later phases).
- **Typing & Style:** Use `from __future__ import annotations`, full type annotations compatible with `mypy --strict`, Google-style docstrings on public protocols/classes/functions, and Pydantic v2 models inheriting from `StrictModel` (`ConfigDict(extra="forbid")`).
- **Storage Seams:** Implement new storage or execution integrations behind the `Protocol` interfaces in `pivot_ir/core/protocols.py` (`CaseRepository`, `TimelineStore`, `SecretStore`, `ExecutionBackend`).
- **Timestamps & Hashing:** Always serialize timestamps via `format_utc_iso()` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) and compute structured hashes via `sha256_tuple()`. Never concatenate hash fields with raw delimiters.
- **Secret Isolation:** Never log secret values, pass secrets via CLI `--value`/`--passphrase` flags, or store credentials inside `cases/<case-id>/`.
- **Documentation-as-We-Go:** Update `docs/user/`, `docs/dev/`, `README.md`, and docstrings whenever CLI flags, config keys, or schemas change.
