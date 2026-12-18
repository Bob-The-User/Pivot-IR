"""Zero-LLM declarative YAML field-mapping normalizer (`MappingNormalizerSpec`)."""

from __future__ import annotations

import csv
import fnmatch
import io
import json
import os
import re
import stat
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Final, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml
from pydantic import AfterValidator, Field, ValidationError, model_validator

from pivot_ir.core.errors import IngestionError
from pivot_ir.core.models import EntityKind, EventEntityRole, StrictModel
from pivot_ir.ingest.base import (
    NormalizedEdge,
    NormalizedObservable,
    NormalizedRecord,
    ParseContext,
    canonical_ip_or_none,
    clean_field,
    iter_bounded_lines,
    open_safe_binary_stream,
    parse_forensic_timestamp,
)

_SPEC_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_MAX_YAML_BYTES: Final[int] = 1_048_576
_MAX_DOT_PATH_DEPTH: Final[int] = 16


def _validate_spec_name(value: str) -> str:
    if not _SPEC_NAME_RE.fullmatch(value):
        raise ValueError(
            f"Invalid mapping normalizer name {value!r}; expected ^[a-z0-9][a-z0-9_-]{{0,63}}$."
        )
    return value


def validate_dot_path(path: str) -> str:
    """Validate a safe dot-path against dunder attributes and excessive depth."""
    if not path or not path.strip():
        raise ValueError("Dot-path cannot be empty.")
    segments = path.split(".")
    if len(segments) > _MAX_DOT_PATH_DEPTH:
        raise ValueError(f"Dot-path exceeds maximum depth of {_MAX_DOT_PATH_DEPTH}: {path!r}")
    for seg in segments:
        if not seg:
            raise ValueError(f"Empty segment in dot-path: {path!r}")
        if seg.startswith("__") and seg.endswith("__"):
            raise ValueError(f"Dunder segment {seg!r} is forbidden in dot-path: {path!r}")
    return path


def resolve_dot_path(obj: Any, path: str) -> Any:
    """Safely traverse a mapping/list hierarchy using a validated dot-path (no `getattr`)."""
    validate_dot_path(path)
    curr: Any = obj
    for seg in path.split("."):
        if isinstance(curr, Mapping):
            if seg not in curr:
                return None
            curr = curr[seg]
        elif isinstance(curr, (list, tuple)) and seg.isdigit():
            idx = int(seg)
            if idx < 0 or idx >= len(curr):
                return None
            curr = curr[idx]
        else:
            return None
    return curr


class TimestampMappingSpec(StrictModel):
    """Timestamp extraction rules for a declarative mapping normalizer."""

    field: Annotated[str, AfterValidator(validate_dot_path)]
    format: Literal["auto", "iso8601", "epoch_s", "epoch_ms", "strptime"] = "auto"
    strptime_format: str | None = None
    assumed_tz: str | None = None

    @model_validator(mode="after")
    def _validate_strptime(self) -> TimestampMappingSpec:
        if self.format == "strptime" and not self.strptime_format:
            raise ValueError("strptime_format is required when timestamp.format == 'strptime'.")
        if self.assumed_tz is not None:
            try:
                ZoneInfo(self.assumed_tz)
            except ZoneInfoNotFoundError as exc:
                raise ValueError(f"Unknown assumed_tz: {self.assumed_tz!r}") from exc
        return self


class FieldMappingSpec(StrictModel):
    """Canonical `Event` field mappings expressed as safe dot-paths."""

    event_category: Annotated[str, AfterValidator(validate_dot_path)] | None = None
    action: Annotated[str, AfterValidator(validate_dot_path)] | None = None
    summary: Annotated[str, AfterValidator(validate_dot_path)] | None = None
    severity: Annotated[str, AfterValidator(validate_dot_path)] | None = None
    host: Annotated[str, AfterValidator(validate_dot_path)] | None = None
    user_name: Annotated[str, AfterValidator(validate_dot_path)] | None = None
    process_name: Annotated[str, AfterValidator(validate_dot_path)] | None = None
    src_ip: Annotated[str, AfterValidator(validate_dot_path)] | None = None
    dst_ip: Annotated[str, AfterValidator(validate_dot_path)] | None = None


class ObservableMappingSpec(StrictModel):
    """Structured observable extraction rule from a record field."""

    field: Annotated[str, AfterValidator(validate_dot_path)]
    kind: EntityKind
    role: EventEntityRole = EventEntityRole.INDICATOR


class EdgeMappingSpec(StrictModel):
    """Structured entity edge extraction rule from two record fields."""

    source_field: Annotated[str, AfterValidator(validate_dot_path)]
    source_kind: EntityKind
    relation_type: str = Field(min_length=1)
    target_field: Annotated[str, AfterValidator(validate_dot_path)]
    target_kind: EntityKind
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class MappingNormalizerSpec(StrictModel):
    """Validated declarative YAML specification for a zero-LLM field-mapping normalizer."""

    name: Annotated[str, AfterValidator(_validate_spec_name)]
    version: str = "1.0"
    description: str = ""
    input_format: Literal["jsonl", "csv", "tsv", "json_array"]
    records_path: Annotated[str, AfterValidator(validate_dot_path)] | None = None
    source_type: str = Field(min_length=1)
    file_patterns: list[str] = Field(default_factory=list)
    required_fields: list[Annotated[str, AfterValidator(validate_dot_path)]] = Field(
        default_factory=list
    )
    timestamp: TimestampMappingSpec
    fields: FieldMappingSpec = Field(default_factory=FieldMappingSpec)
    static_fields: dict[str, str] = Field(default_factory=dict)
    observables: list[ObservableMappingSpec] = Field(default_factory=list)
    edges: list[EdgeMappingSpec] = Field(default_factory=list)


class DeclarativeMappingNormalizer:
    """`Normalizer` implementation driven by a validated `MappingNormalizerSpec`."""

    def __init__(self, spec: MappingNormalizerSpec) -> None:
        self._spec = spec
        self.name: str = spec.name
        self.version: str = spec.version
        self.source_types: tuple[str, ...] = (spec.source_type,)

    @property
    def spec(self) -> MappingNormalizerSpec:
        """Return the underlying `MappingNormalizerSpec`."""
        return self._spec

    def can_handle(self, path: Path, header_bytes: bytes, *, original_name: str = "") -> float:
        _ = header_bytes
        target_name = original_name or path.name
        for pat in self._spec.file_patterns:
            if fnmatch.fnmatch(target_name, pat):
                return 0.95
        return 0.0

    def parse(self, path: Path, *, context: ParseContext) -> Iterator[NormalizedRecord]:
        fmt = self._spec.input_format
        if fmt == "jsonl":
            yield from self._parse_jsonl(path, context)
        elif fmt in {"csv", "tsv"}:
            delimiter = "\t" if fmt == "tsv" else ","
            yield from self._parse_delimited(path, context, delimiter=delimiter)
        elif fmt == "json_array":
            yield from self._parse_json_array(path, context)

    def _parse_jsonl(self, path: Path, context: ParseContext) -> Iterator[NormalizedRecord]:
        with open_safe_binary_stream(
            path,
            max_bytes=context.max_uncompressed_bytes,
            max_ratio=context.max_compression_ratio,
            max_depth=context.max_archive_depth,
        ) as stream:
            for line_no, line_text, truncated in iter_bounded_lines(
                stream, max_line_bytes=context.max_line_bytes
            ):
                stripped = line_text.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise IngestionError(
                        f"Invalid JSON on line {line_no} in {path}: {exc}"
                    ) from exc
                if not isinstance(obj, dict):
                    raise IngestionError(
                        f"Expected JSON object on line {line_no} in {path}."
                    )
                yield self._map_record(
                    obj,
                    raw_offset=f"line:{line_no}",
                    raw_preview=stripped[:512],
                    context=context,
                    truncated=truncated,
                )

    def _parse_delimited(
        self,
        path: Path,
        context: ParseContext,
        *,
        delimiter: str,
    ) -> Iterator[NormalizedRecord]:
        with open_safe_binary_stream(
            path,
            max_bytes=context.max_uncompressed_bytes,
            max_ratio=context.max_compression_ratio,
            max_depth=context.max_archive_depth,
        ) as stream:
            headers: list[str] | None = None
            row_no = 0
            for _line_no, line_text, truncated in iter_bounded_lines(
                stream, max_line_bytes=context.max_line_bytes
            ):
                if not line_text.strip():
                    continue
                parsed_rows = list(csv.reader(io.StringIO(line_text), delimiter=delimiter))
                if not parsed_rows:
                    continue
                cells = parsed_rows[0]
                if headers is None:
                    headers = [c.strip() for c in cells]
                    continue
                row_no += 1
                row_dict = {
                    headers[idx]: (cells[idx] if idx < len(cells) else "")
                    for idx in range(len(headers))
                }
                yield self._map_record(
                    row_dict,
                    raw_offset=f"row:{row_no}",
                    raw_preview=line_text[:512],
                    context=context,
                    truncated=truncated,
                )

    def _parse_json_array(self, path: Path, context: ParseContext) -> Iterator[NormalizedRecord]:
        buf = bytearray()
        with open_safe_binary_stream(
            path,
            max_bytes=context.max_uncompressed_bytes,
            max_ratio=context.max_compression_ratio,
            max_depth=context.max_archive_depth,
        ) as stream:
            while chunk := stream.read(65536):
                buf.extend(chunk)
        try:
            payload = json.loads(buf.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IngestionError(f"Invalid JSON payload in {path}: {exc}") from exc

        records_obj: Any = (
            resolve_dot_path(payload, self._spec.records_path)
            if self._spec.records_path is not None
            else payload
        )
        if not isinstance(records_obj, list):
            raise IngestionError(
                f"Expected JSON array at records_path={self._spec.records_path!r} in {path}."
            )
        for idx, item in enumerate(records_obj):
            if not isinstance(item, dict):
                raise IngestionError(f"Expected JSON object at record index {idx} in {path}.")
            yield self._map_record(
                item,
                raw_offset=f"record:{idx}",
                raw_preview=json.dumps(item, ensure_ascii=False)[:512],
                context=context,
                truncated=False,
            )

    def _parse_ts(self, raw_ts: Any, context: ParseContext) -> tuple[datetime, str, str | None]:
        ts_spec = self._spec.timestamp
        effective_tz = ts_spec.assumed_tz or context.assumed_tz
        if raw_ts is None or (isinstance(raw_ts, str) and not raw_ts.strip()):
            return context.fallback_timestamp, "", "MISSING"

        if ts_spec.format == "epoch_s":
            try:
                dt = datetime.fromtimestamp(float(raw_ts), tz=UTC)
                return dt, str(raw_ts), None
            except (ValueError, TypeError, OSError, OverflowError):
                return context.fallback_timestamp, str(raw_ts), "MISSING"

        if ts_spec.format == "epoch_ms":
            try:
                dt = datetime.fromtimestamp(float(raw_ts) / 1000.0, tz=UTC)
                return dt, str(raw_ts), None
            except (ValueError, TypeError, OSError, OverflowError):
                return context.fallback_timestamp, str(raw_ts), "MISSING"

        if ts_spec.format == "strptime" and ts_spec.strptime_format is not None:
            raw_str = str(raw_ts).strip()
            try:
                dt = datetime.strptime(raw_str, ts_spec.strptime_format)
            except ValueError:
                return context.fallback_timestamp, raw_str, "MISSING"
            if dt.tzinfo is not None:
                return dt.astimezone(UTC), raw_str, None
            return dt.replace(tzinfo=ZoneInfo(effective_tz)).astimezone(UTC), raw_str, effective_tz

        return parse_forensic_timestamp(
            raw_ts,
            assumed_tz=effective_tz,
            fallback=context.fallback_timestamp,
        )

    def _map_record(
        self,
        raw_obj: dict[str, Any],
        *,
        raw_offset: str,
        raw_preview: str,
        context: ParseContext,
        truncated: bool,
    ) -> NormalizedRecord:
        for req_path in self._spec.required_fields:
            if resolve_dot_path(raw_obj, req_path) is None:
                raise IngestionError(
                    f"Mapping normalizer {self.name!r} missing required field {req_path!r} "
                    f"at {raw_offset}."
                )

        raw_ts = resolve_dot_path(raw_obj, self._spec.timestamp.field)
        ts_utc, ts_raw, tz_assumed = self._parse_ts(raw_ts, context)

        def _get_str(mapped_path: str | None, key: str, default: str = "") -> str:
            if mapped_path is not None:
                val = clean_field(resolve_dot_path(raw_obj, mapped_path))
                if val is not None:
                    return val
            return self._spec.static_fields.get(key, default)

        def _get_opt(mapped_path: str | None, key: str) -> str | None:
            if mapped_path is not None:
                val = clean_field(resolve_dot_path(raw_obj, mapped_path))
                if val is not None:
                    return val
            return clean_field(self._spec.static_fields.get(key))

        f = self._spec.fields
        src_ip_raw = (
            resolve_dot_path(raw_obj, f.src_ip)
            if f.src_ip is not None
            else self._spec.static_fields.get("src_ip")
        )
        dst_ip_raw = (
            resolve_dot_path(raw_obj, f.dst_ip)
            if f.dst_ip is not None
            else self._spec.static_fields.get("dst_ip")
        )

        observables: list[NormalizedObservable] = []
        for obs_spec in self._spec.observables:
            raw_val = clean_field(resolve_dot_path(raw_obj, obs_spec.field))
            if raw_val is not None:
                observables.append(
                    NormalizedObservable(
                        kind=obs_spec.kind,
                        raw_value=raw_val,
                        role=obs_spec.role,
                    )
                )

        edges: list[NormalizedEdge] = []
        for edge_spec in self._spec.edges:
            src_val = clean_field(resolve_dot_path(raw_obj, edge_spec.source_field))
            dst_val = clean_field(resolve_dot_path(raw_obj, edge_spec.target_field))
            if src_val is not None and dst_val is not None:
                edges.append(
                    NormalizedEdge(
                        source_kind=edge_spec.source_kind,
                        source_value=src_val,
                        relation_type=edge_spec.relation_type,
                        target_kind=edge_spec.target_kind,
                        target_value=dst_val,
                        confidence=edge_spec.confidence,
                    )
                )

        norm_json = dict(raw_obj)
        if truncated:
            norm_json["truncated_record"] = True

        return NormalizedRecord(
            timestamp_utc=ts_utc,
            timestamp_raw=ts_raw,
            tz_assumed=tz_assumed,
            source_type=self._spec.source_type,
            event_category=_get_str(f.event_category, "event_category"),
            action=_get_str(f.action, "action"),
            summary=_get_str(f.summary, "summary"),
            severity=_get_str(f.severity, "severity", "info").lower(),
            host=_get_opt(f.host, "host"),
            user_name=_get_opt(f.user_name, "user_name"),
            process_name=_get_opt(f.process_name, "process_name"),
            src_ip=canonical_ip_or_none(src_ip_raw),
            dst_ip=canonical_ip_or_none(dst_ip_raw),
            raw_offset=raw_offset,
            normalized_json=norm_json,
            raw_preview=raw_preview,
            structured_observables=observables,
            structured_edges=edges,
        )


def load_mapping_normalizer_yaml(content: str) -> DeclarativeMappingNormalizer:
    """Parse and validate a YAML string into a `DeclarativeMappingNormalizer`."""
    try:
        loaded = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise IngestionError(f"Invalid YAML in mapping normalizer: {exc}") from exc
    if not isinstance(loaded, dict):
        raise IngestionError("Mapping normalizer YAML must contain a mapping object.")
    try:
        spec = MappingNormalizerSpec.model_validate(loaded)
    except ValidationError as exc:
        raise IngestionError(f"Invalid mapping normalizer specification: {exc}") from exc
    return DeclarativeMappingNormalizer(spec)


def load_mapping_normalizer(path: Path) -> DeclarativeMappingNormalizer:
    """Safely load a mapping normalizer YAML file with `os.lstat` symlink and size guards."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise IngestionError(f"Cannot inspect mapping file {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise IngestionError(f"Mapping normalizer file cannot be a symlink: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise IngestionError(f"Mapping normalizer path must be a regular file: {path}")
    if st.st_size > _MAX_YAML_BYTES:
        raise IngestionError(
            f"Mapping normalizer file exceeds {_MAX_YAML_BYTES} bytes: {path}"
        )
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise IngestionError(f"Failed reading mapping normalizer {path}: {exc}") from exc
    return load_mapping_normalizer_yaml(text)
