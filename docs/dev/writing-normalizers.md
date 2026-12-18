# Writing Normalizers & Declarative YAML Mappings

This guide documents how to extend Pivot-IR's deterministic ingestion pipeline (`pivot_ir/ingest/`) via zero-LLM declarative YAML mappings or Python `Normalizer` implementations.

---

## 1. Declarative YAML Mapping Normalizers (Preferred)

Whenever an artifact is structured (`jsonl`, `csv`, `tsv`, or `json_array`), define a `MappingNormalizerSpec` YAML file instead of writing custom Python code. Mapping specs are loaded with `yaml.safe_load`, `os.lstat` symlink/size guards (`<= 1 MiB`), and strict Pydantic validation (`MappingNormalizerSpec`).

### Schema Reference (`MappingNormalizerSpec`)

```yaml
name: custom_edr_jsonl            # ^[a-z0-9][a-z0-9_-]{0,63}$
version: "1.0"
description: Custom EDR telemetry mapping
input_format: jsonl               # jsonl | csv | tsv | json_array
# records_path: data.items        # optional dot-path for json_array payloads
source_type: custom_edr           # stored in DuckDB events.source_type
file_patterns:
  - "*.edr.jsonl"
required_fields:
  - meta.ts
  - event_name
timestamp:
  field: meta.ts
  format: iso8601                 # auto | iso8601 | epoch_s | epoch_ms | strptime
  # strptime_format: "%Y-%m-%d %H:%M:%S"
  # assumed_tz: America/New_York
fields:
  event_category: category
  action: event_name
  summary: detail
  severity: sev
  host: endpoint.hostname
  user_name: actor.user
  process_name: proc.path
  src_ip: net.src
  dst_ip: net.dst
static_fields:
  event_category: endpoint
observables:
  - field: ioc.hash
    kind: sha256                  # EntityKind enum value
    role: indicator               # EventEntityRole: src | dst | actor | target | indicator
edges:
  - source_field: proc.path
    source_kind: process
    relation_type: contacted
    target_field: net.dst
    target_kind: ipv4
    confidence: 1.0
```

Dot-path resolvers (`validate_dot_path`, `resolve_dot_path`) traverse `Mapping` keys and integer `list`/`tuple` indices only (max depth `16`, `__dunder__` segments rejected, zero `getattr`).

---

## 2. Implementing a Python `Normalizer`

Custom Python normalizers implement the `@runtime_checkable` `Normalizer` `Protocol` in `pivot_ir/ingest/base.py`:

```python
from collections.abc import Iterator
from pathlib import Path
from pivot_ir.ingest.base import NormalizedRecord, ParseContext

class MyNormalizer:
    name: str = "my_format"
    version: str = "1.0"
    source_types: tuple[str, ...] = ("my_format",)

    def can_handle(self, path: Path, header_bytes: bytes, *, original_name: str = "") -> float:
        ...  # Return confidence in [0.0, 1.0]

    def parse(self, path: Path, *, context: ParseContext) -> Iterator[NormalizedRecord]:
        ...  # Stream records deterministically
```

### Mandatory Safety & Determinism Invariants

1. **Streaming Bomb & Line Bounds:** Always open inputs through `open_safe_binary_stream(path, max_bytes=context.max_uncompressed_bytes, max_ratio=context.max_compression_ratio, max_depth=context.max_archive_depth)` and read line-oriented formats with `iter_bounded_lines(stream, max_line_bytes=context.max_line_bytes)`. Never call unbounded `readline()` or `gzip.open().read()`.
2. **XML / YAML Safety:** Use `defusedxml.ElementTree` and `yaml.safe_load` exclusively; never use stdlib `xml.etree.ElementTree` or `yaml.load`.
3. **Deterministic Timestamps:** Always normalize timestamps via `parse_forensic_timestamp(raw, assumed_tz=context.assumed_tz, fallback=context.fallback_timestamp)`. **Never** call `datetime.now()` or `utc_now()` during parsing — doing so breaks deterministic `pivot reindex` IDs.
4. **Placeholder Hygiene:** Clean extracted string fields with `clean_field()` (drops `""`, `"-"`, `"n/a"`, `"none"`, `"null"`, `"unknown"`, `"local"`) and populate `src_ip`/`dst_ip` exclusively via `canonical_ip_or_none()`.
5. **Provenance Offsets:** Emit unique, deterministic `raw_offset` strings per record (`line:<n>`, `row:<n>`, `record:<id>`, `message:0`, `part:<i>`). `IngestionService` computes `event_id` via `sha256_tuple("event", case_id, artifact_sha256, source_type, disambiguated_raw_offset)` and populates `supporting_artifact_id` on every `Edge`.
6. **Registration Order:** Register built-in normalizers in `pivot_ir/ingest/registry.py:default_registry()` (`evtx`, `cloudtrail`, `syslog`, `jsonl`, `csv`, `text_eml`).
