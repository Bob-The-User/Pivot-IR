# Writing SHA-256-Pinned Packs, Lazy Skills, CLI Wrappers & Pipelines

This developer guide describes the exact schemas, security invariants, and authoring workflows for extending Pivot-IR under `pivot_ir/packs/` or `~/.config/pivot-ir/packs/<name>/`.

---

## 1. Pack Layout & Trust Precedence

```text
<pack-dir>/
├── pack.yaml                # SHA-256 manifest pinning every file below
├── rules/*.md               # Always-on or scoped Markdown rules
├── agents/*.md              # Agent persona definitions + allowed_tools + max_risk_tier
├── skills/<name>/SKILL.md   # Lazy-indexed skills (frontmatter only during load)
├── hunts/*.sql | *.yaml     # AST-validated DuckDB SQL hunts
├── wrappers/*.yaml          # Declarative CLIWrapperDefinition files
└── pipelines/*.yaml         # Cycle-free PipelineDefinition DAGs
```

Load precedence (later overrides earlier by item `name`):
1. Built-in Core Pack (`pivot_ir/packs/core/` — **data directory, no `__init__.py`**).
2. Trusted User Packs (`<config_dir>/packs/<name>/`, sorted alphabetically; `manifest.name == pack_dir.name` and `manifest.name != "core"`).
3. Trusted Loose Overrides (`<config_dir>/{rules,agents,skills,pipelines,hunts,wrappers}/`).

`PackLoader` rejects:
- Any path inside `cases_dir` or containing `case.json` / `case.db` (`PackError`).
- Symlinked pack roots, subdirectories, or files (`os.lstat` / `os.walk(followlinks=False)`).
- Special files (FIFOs, sockets, devices) and definition files exceeding `1 MiB`.
- Any unpinned extra file under the 6 pack subdirectories or any SHA-256 mismatch.

---

## 2. Generating `pack.yaml` Pins

Use `compute_pack_files_manifest()` after editing any file in a pack:

```python
from pathlib import Path
import yaml
from pivot_ir.packs.loader import compute_pack_files_manifest

pack_dir = Path("my-pack")
manifest = {
    "name": "my-pack",
    "version": "0.1.0",
    "description": "Custom DFIR hunts and playbooks.",
    "license": "Apache-2.0",
    "files": compute_pack_files_manifest(pack_dir),
}
(pack_dir / "pack.yaml").write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")
```

`pack_hash` is computed deterministically via:
`sha256_tuple("pack_manifest", manifest.name, manifest.version, canonical_json(manifest.files))`.

---

## 3. Lazy `SKILL.md` Frontmatter Schema

During `PackLoader.load()`, Pivot-IR reads **only** the YAML block between the opening and closing `---` lines and constructs a `SkillIndexEntry` (no `body` field). Bodies are read only via `PackRegistry.load_skill_body(name)` after re-verifying non-symlink status and SHA-256 against `entry.sha256`.

Required frontmatter fields: `description`. Optional: `name`, `triggers`, `pipelines`, `allowed_tools`.

---

## 4. `CLIWrapperDefinition` Schema (`wrappers/*.yaml`)

- `name`: `^[a-z0-9][a-z0-9_-]{0,63}$`
- `binary`: bare executable name only (`^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$`, no `/` or `..`)
- `risk_tier`: default `local_sandbox`
- `uploads_raw_artifact`: boolean (default `false`)
- `timeout_seconds`: `> 0` and `<= 600.0`
- `max_output_bytes`: `1024..268435456`
- `expected_exit_codes`: non-empty list of ints (e.g., `[0, 1]` for `yara`)
- `output_normalizer`: optional normalizer name (e.g., `csv` for `hayabusa`)
- `output_filename_ext`: extension starting with `.` (no slashes or `..`)
- `params[]`: `type` in `{"artifact_path", "path", "int", "enum", "ioc_string", "bool"}`
- `args[]`: `kind` in `{"literal", "param", "flag_param", "bool_flag", "end_of_options"}`

Schema pin: `wrapper.schema_hash()` computes `sha256_tuple("wrapper_schema", canonical_json(wrapper.model_dump(mode="json")))`.
Offline wrappers that parse untrusted captures (like `tshark.yaml`) MUST include `-n` as a `literal` arg to disable live DNS egress.

---

## 5. `PipelineDefinition` Schema (`pipelines/*.yaml`)

- `steps[]`: `kind` in `{"ingest", "sql_hunt", "cli_wrapper"}`, acyclic `depends_on` (validated via Kahn's topological sort with declaration-order tie-breaking).
- Safe templates: ONLY `${params.<name>}` (declared, no `__` prefix) and `${steps.<ancestor_id>.<field>}` where `<field>` is in `{"artifact_id", "artifact_sha256", "events_inserted", "entities_extracted", "edges_created", "row_count"}`.
- Full-string placeholders preserve Python scalar types (`int`/`float`/`bool`/`str`/`None`/`null`); inline placeholders interpolate as strings.
- Pipeline pin: `pipeline.content_sha256()` computes `sha256_tuple("pipeline_def", canonical_json(pipeline.model_dump(mode="json")))`. `PipelineRunner.resume()` refuses to resume if this hash changes after pausing.
