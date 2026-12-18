"""Bounded streaming CSV and TSV normalizer."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from pathlib import Path

from pivot_ir.core.errors import IngestionError
from pivot_ir.ingest.base import (
    NormalizedRecord,
    ParseContext,
    canonical_ip_or_none,
    clean_field,
    iter_bounded_lines,
    open_safe_binary_stream,
    parse_forensic_timestamp,
)

_TS_KEYS = ("@timestamp", "timestamp", "time", "ts", "datetime", "date")
_HOST_KEYS = ("host", "hostname", "computer", "host_name", "dvc", "device")
_USER_KEYS = ("user", "username", "user_name", "account", "suser")
_PROC_KEYS = ("process", "process_name", "image", "executable", "sproc")
_SRC_IP_KEYS = ("src_ip", "source_ip", "src", "source_address", "client_ip")
_DST_IP_KEYS = ("dst_ip", "dest_ip", "destination_ip", "dst", "destination_address")
_ACTION_KEYS = ("action", "event", "event_action", "event_type", "activity")
_CATEGORY_KEYS = ("event_category", "category", "source")
_SEVERITY_KEYS = ("severity", "level", "priority")
_SUMMARY_KEYS = ("summary", "message", "msg", "description", "details")


def _detect_delimiter(header_line: str, *, filename: str) -> str:
    lower_name = filename.lower()
    if lower_name.endswith((".tsv", ".tsv.gz")):
        return "\t"
    best_delim = ","
    best_cols = 1
    for candidate in ("\t", ",", ";", "|"):
        try:
            cols = len(next(csv.reader(io.StringIO(header_line), delimiter=candidate)))
        except (StopIteration, csv.Error):
            cols = 1
        if cols > best_cols:
            best_cols = cols
            best_delim = candidate
    return best_delim


def _pick_field(row_lower: dict[str, str], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        if key in row_lower:
            cleaned = clean_field(row_lower[key])
            if cleaned is not None:
                return cleaned
    return None


class CsvTsvNormalizer:
    """Streaming CSV/TSV normalizer using `iter_bounded_lines` and safe delimiter detection."""

    name: str = "csv"
    version: str = "1.0"
    source_types: tuple[str, ...] = ("csv", "tsv")

    def can_handle(self, path: Path, header_bytes: bytes, *, original_name: str = "") -> float:
        fname = (original_name or path.name).lower()
        if fname.endswith((".tsv", ".tsv.gz")):
            return 0.85
        if fname.endswith((".csv", ".csv.gz")):
            return 0.8
        head = header_bytes.decode("utf-8", errors="replace")
        lines = [ln for ln in head.splitlines()[:5] if ln.strip()]
        if len(lines) >= 2:
            delim = _detect_delimiter(lines[0], filename=fname)
            try:
                counts = [len(next(csv.reader(io.StringIO(ln), delimiter=delim))) for ln in lines]
            except (StopIteration, csv.Error):
                return 0.0
            if counts[0] >= 2 and all(c == counts[0] for c in counts):
                return 0.45
        return 0.0

    def parse(self, path: Path, *, context: ParseContext) -> Iterator[NormalizedRecord]:
        fname = context.original_name or path.name
        headers: list[str] | None = None
        delimiter = ","
        source_type = "tsv" if fname.lower().endswith((".tsv", ".tsv.gz")) else "csv"
        row_no = 0

        with open_safe_binary_stream(
            path,
            max_bytes=context.max_uncompressed_bytes,
            max_ratio=context.max_compression_ratio,
            max_depth=context.max_archive_depth,
        ) as stream:
            for _line_no, line_text, truncated in iter_bounded_lines(
                stream, max_line_bytes=context.max_line_bytes
            ):
                if not line_text.strip():
                    continue
                if headers is None:
                    delimiter = _detect_delimiter(line_text, filename=fname)
                    source_type = "tsv" if delimiter == "\t" else "csv"
                    try:
                        raw_headers = next(csv.reader(io.StringIO(line_text), delimiter=delimiter))
                    except (StopIteration, csv.Error) as exc:
                        raise IngestionError(f"Failed parsing header row in {path}: {exc}") from exc
                    headers = [h.strip() or f"col_{i}" for i, h in enumerate(raw_headers)]
                    continue

                row_no += 1
                try:
                    cells = next(csv.reader(io.StringIO(line_text), delimiter=delimiter))
                except (StopIteration, csv.Error):
                    cells = line_text.split(delimiter)

                row_dict: dict[str, str] = {}
                row_lower: dict[str, str] = {}
                for idx, header in enumerate(headers):
                    val = cells[idx] if idx < len(cells) else ""
                    row_dict[header] = val
                    row_lower[header.lower()] = val

                raw_ts = _pick_field(row_lower, _TS_KEYS)
                ts_utc, ts_raw, tz_assumed = parse_forensic_timestamp(
                    raw_ts,
                    assumed_tz=context.assumed_tz,
                    fallback=context.fallback_timestamp,
                )

                host = _pick_field(row_lower, _HOST_KEYS)
                user_name = _pick_field(row_lower, _USER_KEYS)
                process_name = _pick_field(row_lower, _PROC_KEYS)
                src_ip = canonical_ip_or_none(_pick_field(row_lower, _SRC_IP_KEYS))
                dst_ip = canonical_ip_or_none(_pick_field(row_lower, _DST_IP_KEYS))
                action = _pick_field(row_lower, _ACTION_KEYS) or ""
                category = _pick_field(row_lower, _CATEGORY_KEYS) or ""
                severity = (_pick_field(row_lower, _SEVERITY_KEYS) or "info").lower()
                summary = _pick_field(row_lower, _SUMMARY_KEYS) or action

                norm_json: dict[str, object] = dict(row_dict)
                if truncated:
                    norm_json["truncated_record"] = True

                yield NormalizedRecord(
                    timestamp_utc=ts_utc,
                    timestamp_raw=ts_raw,
                    tz_assumed=tz_assumed,
                    source_type=source_type,
                    event_category=category,
                    action=action,
                    summary=summary,
                    severity=severity,
                    host=host,
                    user_name=user_name,
                    process_name=process_name,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    raw_offset=f"row:{row_no}",
                    normalized_json=norm_json,
                    raw_preview=line_text[:512],
                )
