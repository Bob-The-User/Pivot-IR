"""ECS and generic JSONL / NDJSON normalizer."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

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


def _lookup_nested(obj: Mapping[str, Any], *paths: str) -> Any:
    for path in paths:
        if path in obj:
            return obj[path]
        if "." in path:
            curr: Any = obj
            matched = True
            for seg in path.split("."):
                if isinstance(curr, Mapping) and seg in curr:
                    curr = curr[seg]
                else:
                    matched = False
                    break
            if matched:
                return curr
    return None


def _clean_nested(obj: Mapping[str, Any], *paths: str) -> str | None:
    val = _lookup_nested(obj, *paths)
    if isinstance(val, Mapping):
        for subkey in ("name", "hostname", "executable", "ip", "address"):
            if subkey in val:
                cleaned = clean_field(val[subkey])
                if cleaned is not None:
                    return cleaned
        return None
    return clean_field(val)


class JsonlNormalizer:
    """Streaming JSONL/NDJSON normalizer supporting ECS and generic schemas."""

    name: str = "jsonl"
    version: str = "1.0"
    source_types: tuple[str, ...] = ("jsonl",)

    def can_handle(self, path: Path, header_bytes: bytes, *, original_name: str = "") -> float:
        fname = (original_name or path.name).lower()
        if fname.endswith((".jsonl", ".ndjson", ".jsonl.gz", ".ndjson.gz")):
            return 0.85
        head_text = header_bytes.decode("utf-8", errors="replace")
        valid_lines = 0
        for line in head_text.splitlines()[:5]:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                return 0.0
            if isinstance(obj, dict):
                valid_lines += 1
            else:
                return 0.0
        return 0.65 if valid_lines >= 1 else 0.0

    def parse(self, path: Path, *, context: ParseContext) -> Iterator[NormalizedRecord]:
        valid_count = 0
        non_empty_count = 0
        pending_records: list[NormalizedRecord] = []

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
                non_empty_count += 1
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    err_rec = NormalizedRecord(
                        timestamp_utc=context.fallback_timestamp,
                        timestamp_raw="",
                        tz_assumed="MISSING",
                        source_type="jsonl",
                        event_category="parse_error",
                        action="parse_error",
                        summary=f"Malformed JSONL line {line_no}: {exc}",
                        severity="warning",
                        raw_offset=f"line:{line_no}",
                        normalized_json={
                            "raw_line": line_text,
                            "parse_error": str(exc),
                            **({"truncated_record": True} if truncated else {}),
                        },
                        raw_preview=stripped[:512],
                    )
                    if valid_count > 0:
                        yield err_rec
                    else:
                        pending_records.append(err_rec)
                    continue

                if not isinstance(parsed, dict):
                    err_rec = NormalizedRecord(
                        timestamp_utc=context.fallback_timestamp,
                        timestamp_raw="",
                        tz_assumed="MISSING",
                        source_type="jsonl",
                        event_category="parse_error",
                        action="parse_error",
                        summary=f"Non-object JSON value on line {line_no}",
                        severity="warning",
                        raw_offset=f"line:{line_no}",
                        normalized_json={
                            "raw_line": line_text,
                            "parse_error": "Expected JSON object",
                            **({"truncated_record": True} if truncated else {}),
                        },
                        raw_preview=stripped[:512],
                    )
                    if valid_count > 0:
                        yield err_rec
                    else:
                        pending_records.append(err_rec)
                    continue

                if pending_records:
                    yield from pending_records
                    pending_records.clear()

                valid_count += 1
                raw_ts = _lookup_nested(
                    parsed, "@timestamp", "timestamp", "ts", "time", "datetime"
                )
                ts_utc, ts_raw, tz_assumed = parse_forensic_timestamp(
                    raw_ts,
                    assumed_tz=context.assumed_tz,
                    fallback=context.fallback_timestamp,
                )

                host = _clean_nested(
                    parsed, "host.name", "host.hostname", "host", "hostname", "computer"
                )
                user_name = _clean_nested(parsed, "user.name", "user", "user_name", "username")
                process_name = _clean_nested(
                    parsed,
                    "process.executable",
                    "process.name",
                    "process",
                    "process_name",
                )
                src_ip = canonical_ip_or_none(
                    _lookup_nested(parsed, "source.ip", "src_ip", "source_ip", "src")
                )
                dst_ip = canonical_ip_or_none(
                    _lookup_nested(parsed, "destination.ip", "dst_ip", "dest_ip", "dst")
                )
                action = _clean_nested(parsed, "event.action", "action", "event") or ""
                category = (
                    _clean_nested(parsed, "event.category", "event_category", "category") or ""
                )
                if isinstance(_lookup_nested(parsed, "event.category"), list):
                    raw_cat = _lookup_nested(parsed, "event.category")
                    category = ",".join(str(x) for x in raw_cat)
                severity = (
                    _clean_nested(parsed, "severity", "log.level", "level") or "info"
                ).lower()
                summary = _clean_nested(parsed, "summary", "message", "msg") or action

                norm_json = dict(parsed)
                if truncated:
                    norm_json["truncated_record"] = True

                yield NormalizedRecord(
                    timestamp_utc=ts_utc,
                    timestamp_raw=ts_raw,
                    tz_assumed=tz_assumed,
                    source_type="jsonl",
                    event_category=category,
                    action=action,
                    summary=summary,
                    severity=severity,
                    host=host,
                    user_name=user_name,
                    process_name=process_name,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    raw_offset=f"line:{line_no}",
                    normalized_json=norm_json,
                    raw_preview=stripped[:512],
                )

        if non_empty_count > 0 and valid_count == 0:
            raise IngestionError(f"Zero valid JSON objects parsed from {path}.")
        if pending_records:
            yield from pending_records
