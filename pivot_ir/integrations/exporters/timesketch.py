"""Timesketch JSONL/CSV streaming exporter (with CSV formula defense) and normalizer."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterator
from datetime import UTC
from pathlib import Path
from typing import Any, Final, Literal

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.errors import ExportError
from pivot_ir.core.models import (
    EffectiveEvent,
    IngestResult,
    StrictModel,
    format_utc_iso,
)
from pivot_ir.ingest.base import (
    NormalizedRecord,
    ParseContext,
    canonical_ip_or_none,
    clean_field,
    iter_bounded_lines,
    open_safe_binary_stream,
    parse_forensic_timestamp,
)
from pivot_ir.ingest.service import IngestionService
from pivot_ir.integrations.exporters import atomic_write_bytes, resolve_export_path

TIMESKETCH_FIELDS: Final[tuple[str, ...]] = (
    "message",
    "datetime",
    "timestamp_desc",
    "timestamp",
    "data_type",
    "event_id",
    "artifact_id",
    "raw_offset",
    "source_type",
    "event_category",
    "action",
    "severity",
    "host",
    "user_name",
    "process_name",
    "src_ip",
    "dst_ip",
    "clock_skew_ms",
    "tag",
)
_FORMULA_CHARS: Final[frozenset[str]] = frozenset({"=", "+", "-", "@", "\t", "\r"})
_FORMULA_LEADING_STRIP_CHARS: Final[frozenset[str]] = frozenset({"=", "+", "-", "@"})
_REQUIRED_TIMESKETCH_KEYS: Final[frozenset[str]] = frozenset(
    {"message", "datetime", "timestamp_desc"}
)


class TimesketchExportResult(StrictModel):
    """Structured result returned by `export_timesketch()`."""

    case_id: str
    format: Literal["jsonl", "csv"]
    output_path: str
    relpath: str | None = None
    events_exported: int = 0
    size_bytes: int = 0


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize CSV/DDE formula injection by prefixing risky leading characters with `'`."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    if text[0] in _FORMULA_CHARS:
        return f"'{text}"
    stripped = text.lstrip()
    if stripped and stripped[0] in _FORMULA_LEADING_STRIP_CHARS:
        return f"'{text}"
    return text


def _event_to_timesketch_row(ev: EffectiveEvent) -> dict[str, Any]:
    eff_dt = ev.effective_timestamp_utc
    if eff_dt.tzinfo is None:
        eff_dt = eff_dt.replace(tzinfo=UTC)
    epoch_us = int(eff_dt.timestamp() * 1_000_000)
    message = ev.summary or ev.action or f"{ev.source_type} event"
    return {
        "message": message,
        "datetime": format_utc_iso(eff_dt),
        "timestamp_desc": f"{ev.source_type}:effective_timestamp",
        "timestamp": epoch_us,
        "data_type": f"pivot_ir:{ev.source_type}",
        "event_id": ev.event_id,
        "artifact_id": ev.artifact_id,
        "raw_offset": ev.raw_offset,
        "source_type": ev.source_type,
        "event_category": ev.event_category,
        "action": ev.action,
        "severity": ev.severity,
        "host": ev.host or "",
        "user_name": ev.user_name or "",
        "process_name": ev.process_name or "",
        "src_ip": ev.src_ip or "",
        "dst_ip": ev.dst_ip or "",
        "clock_skew_ms": ev.clock_skew_ms,
        "tag": ev.event_category or ev.source_type,
    }


def export_timesketch(
    handle: CaseHandle,
    *,
    output_path: Path | None = None,
    fmt: Literal["jsonl", "csv"] = "jsonl",
    batch_size: int = 1000,
    actor_id: str = "analyst",
) -> TimesketchExportResult:
    """Stream `effective_events` to Timesketch JSONL or formula-safe CSV."""
    if fmt not in {"jsonl", "csv"}:
        raise ExportError(f"Unsupported Timesketch format {fmt!r}; expected 'jsonl' or 'csv'.")
    if batch_size < 1:
        raise ExportError("batch_size must be >= 1.")

    default_filename = f"timesketch_{handle.case.id}.{fmt}"
    target_path, relpath = resolve_export_path(
        handle, output_path, default_filename=default_filename
    )

    buf = io.StringIO()
    csv_writer: csv.DictWriter[str] | None = None
    if fmt == "csv":
        csv_writer = csv.DictWriter(
            buf,
            fieldnames=list(TIMESKETCH_FIELDS),
            extrasaction="ignore",
            lineterminator="\n",
        )
        csv_writer.writeheader()

    exported = 0
    offset = 0
    while True:
        batch = handle.timeline.query_effective_events(
            handle.case.id,
            limit=batch_size,
            offset=offset,
        )
        if not batch:
            break
        for ev in batch:
            row = _event_to_timesketch_row(ev)
            if fmt == "jsonl":
                buf.write(json.dumps(row, ensure_ascii=False) + "\n")
            elif csv_writer is not None:
                safe_row = {k: sanitize_csv_cell(row.get(k)) for k in TIMESKETCH_FIELDS}
                csv_writer.writerow(safe_row)
            exported += 1
        if len(batch) < batch_size:
            break
        offset += len(batch)

    raw_bytes = buf.getvalue().encode("utf-8")
    atomic_write_bytes(target_path, raw_bytes)

    handle.audit.append(
        handle.case.id,
        actor_id,
        "timesketch_exported",
        payload={
            "format": fmt,
            "output_path": str(target_path),
            "relpath": relpath,
            "events_exported": exported,
            "size_bytes": len(raw_bytes),
        },
    )
    handle.manifest = load_case_manifest(handle.case_dir)

    return TimesketchExportResult(
        case_id=handle.case.id,
        format=fmt,
        output_path=str(target_path),
        relpath=relpath,
        events_exported=exported,
        size_bytes=len(raw_bytes),
    )


def _unescape_csv_formula(val: str | None) -> str | None:
    if val is None:
        return None
    if len(val) >= 2 and val[0] == "'" and (
        val[1] in _FORMULA_CHARS
        or (val[1:].lstrip() and val[1:].lstrip()[0] in _FORMULA_LEADING_STRIP_CHARS)
    ):
        return val[1:]
    return val


class TimesketchNormalizer:
    """Streaming Timesketch JSONL and CSV normalizer (only matches explicit Timesketch schema)."""

    name: str = "timesketch"
    version: str = "1.0"
    source_types: tuple[str, ...] = ("timesketch_jsonl", "timesketch_csv")

    def can_handle(self, path: Path, header_bytes: bytes, *, original_name: str = "") -> float:
        _ = path, original_name
        head = header_bytes.decode("utf-8", errors="replace")
        non_empty = [ln.strip() for ln in head.splitlines() if ln.strip()]
        if not non_empty:
            return 0.0
        first = non_empty[0]
        if first.startswith("{"):
            try:
                obj = json.loads(first)
            except json.JSONDecodeError:
                return 0.0
            if isinstance(obj, dict):
                keys_lower = {str(k).lower() for k in obj.keys()}
                if _REQUIRED_TIMESKETCH_KEYS.issubset(keys_lower):
                    return 0.95
            return 0.0
        try:
            headers = next(csv.reader(io.StringIO(first)))
        except (StopIteration, csv.Error):
            return 0.0
        keys_lower = {h.strip().lower() for h in headers}
        if _REQUIRED_TIMESKETCH_KEYS.issubset(keys_lower):
            return 0.95
        return 0.0

    def parse(self, path: Path, *, context: ParseContext) -> Iterator[NormalizedRecord]:
        with open_safe_binary_stream(
            path,
            max_bytes=context.max_uncompressed_bytes,
            max_ratio=context.max_compression_ratio,
            max_depth=context.max_archive_depth,
        ) as stream:
            lines_iter = iter_bounded_lines(stream, max_line_bytes=context.max_line_bytes)
            first_line = ""
            first_line_no = 0
            first_truncated = False
            for line_no, text, truncated in lines_iter:
                if text.strip():
                    first_line = text
                    first_line_no = line_no
                    first_truncated = truncated
                    break
            if not first_line:
                return

            stripped_first = first_line.strip()
            if stripped_first.startswith("{"):
                # JSONL mode
                yield from self._parse_jsonl_record(
                    first_line_no, stripped_first, first_truncated, context=context
                )
                for line_no, text, truncated in lines_iter:
                    s = text.strip()
                    if not s:
                        continue
                    yield from self._parse_jsonl_record(
                        line_no, s, truncated, context=context
                    )
            else:
                # CSV mode
                try:
                    raw_headers = next(csv.reader(io.StringIO(first_line)))
                except (StopIteration, csv.Error):
                    return
                headers = [h.strip() for h in raw_headers]
                row_no = 0
                for _line_no, text, truncated in lines_iter:
                    if not text.strip():
                        continue
                    row_no += 1
                    try:
                        cells = next(csv.reader(io.StringIO(text)))
                    except (StopIteration, csv.Error):
                        cells = text.split(",")
                    row_dict: dict[str, Any] = {}
                    for idx, hdr in enumerate(headers):
                        raw_cell = cells[idx] if idx < len(cells) else ""
                        row_dict[hdr] = _unescape_csv_formula(raw_cell)
                    yield self._build_record(
                        row_dict,
                        source_type="timesketch_csv",
                        raw_offset=f"row:{row_no}",
                        raw_preview=text[:512],
                        truncated=truncated,
                        context=context,
                    )

    def _parse_jsonl_record(
        self,
        line_no: int,
        stripped: str,
        truncated: bool,
        *,
        context: ParseContext,
    ) -> Iterator[NormalizedRecord]:
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            return
        if not isinstance(obj, dict):
            return
        yield self._build_record(
            obj,
            source_type="timesketch_jsonl",
            raw_offset=f"line:{line_no}",
            raw_preview=stripped[:512],
            truncated=truncated,
            context=context,
        )

    def _build_record(
        self,
        row: dict[str, Any],
        *,
        source_type: str,
        raw_offset: str,
        raw_preview: str,
        truncated: bool,
        context: ParseContext,
    ) -> NormalizedRecord:
        lower = {k.lower(): v for k, v in row.items()}
        raw_ts = lower.get("datetime") or lower.get("timestamp")
        ts_utc, ts_raw, tz_assumed = parse_forensic_timestamp(
            raw_ts,
            assumed_tz=context.assumed_tz,
            fallback=context.fallback_timestamp,
        )
        summary = clean_field(lower.get("message")) or ""
        norm_json = dict(row)
        if truncated:
            norm_json["truncated_record"] = True
        return NormalizedRecord(
            timestamp_utc=ts_utc,
            timestamp_raw=ts_raw,
            tz_assumed=tz_assumed,
            source_type=source_type,
            event_category=clean_field(lower.get("event_category") or lower.get("tag")) or "",
            action=clean_field(lower.get("action") or lower.get("timestamp_desc")) or "",
            summary=summary,
            severity=(clean_field(lower.get("severity")) or "info").lower(),
            host=clean_field(lower.get("host")),
            user_name=clean_field(lower.get("user_name")),
            process_name=clean_field(lower.get("process_name")),
            src_ip=canonical_ip_or_none(lower.get("src_ip")),
            dst_ip=canonical_ip_or_none(lower.get("dst_ip")),
            raw_offset=raw_offset,
            normalized_json=norm_json,
            raw_preview=raw_preview,
        )


def import_timesketch(
    handle: CaseHandle,
    source_path: Path,
    *,
    ingestion_service: IngestionService | None = None,
    actor_id: str = "analyst",
) -> IngestResult:
    """Import a Timesketch JSONL or CSV file via the 7-step crash-safe ingestion pipeline."""
    service = ingestion_service or IngestionService()
    return service.ingest_file(
        handle,
        source_path,
        format_name="timesketch",
        source_tool="timesketch_import",
        actor_id=actor_id,
    )
