"""Syslog (RFC 3164 / RFC 5424) and ArcSight CEF normalizer."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

from pivot_ir.core.models import EntityKind, EventEntityRole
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

_CEF_PREFIX_RE: Final[re.Pattern[str]] = re.compile(r"CEF:0\|")
_RFC5424_RE: Final[re.Pattern[str]] = re.compile(
    r"^<(\d{1,3})>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$"
)
_RFC3164_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:<(\d{1,3})>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\s]+?)(?:\[(\d+)\])?:\s*(.*)$"
)
_CEF_EXT_KEY_RE: Final[re.Pattern[str]] = re.compile(r"(?:^|\s)([A-Za-z0-9_.-]+)=")


def _unescape_cef_header(val: str) -> str:
    return val.replace(r"\|", "|").replace(r"\\", "\\").replace(r"\n", "\n").replace(r"\r", "")


def _unescape_cef_ext(val: str) -> str:
    return val.replace(r"\=", "=").replace(r"\\", "\\").replace(r"\n", "\n").replace(r"\r", "")


def _split_cef_parts(cef_body: str) -> tuple[list[str], str] | None:
    """Split `CEF:0|v|p|ver|sig|name|sev|ext` honoring escaped pipes `\\|`."""
    fields: list[str] = []
    buf: list[str] = []
    escaped = False
    ext_start: int | None = None

    for idx, ch in enumerate(cef_body):
        if escaped:
            buf.append("\\" + ch)
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "|":
            fields.append("".join(buf))
            buf.clear()
            if len(fields) == 7:
                ext_start = idx + 1
                break
            continue
        buf.append(ch)

    if escaped:
        buf.append("\\")
    if ext_start is None:
        fields.append("".join(buf))
        if len(fields) < 7:
            return None
        return [_unescape_cef_header(f) for f in fields[:7]], ""
    return [_unescape_cef_header(f) for f in fields], cef_body[ext_start:]


def _parse_cef_extensions(ext_str: str) -> dict[str, str]:
    matches = list(_CEF_EXT_KEY_RE.finditer(ext_str))
    if not matches:
        return {}
    result: dict[str, str] = {}
    for idx, match in enumerate(matches):
        key = match.group(1)
        val_start = match.end()
        val_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(ext_str)
        raw_val = ext_str[val_start:val_end].strip()
        result[key] = _unescape_cef_ext(raw_val)
    return result


def _map_cef_severity(raw_sev: str) -> str:
    cleaned = raw_sev.strip().lower()
    if cleaned in {"low", "info", "informational"}:
        return "info"
    if cleaned in {"medium", "med", "warning", "warn"}:
        return "warning"
    if cleaned in {"high"}:
        return "high"
    if cleaned in {"very-high", "very high", "critical"}:
        return "critical"
    try:
        num = int(cleaned)
    except ValueError:
        return "info"
    if num >= 9:
        return "critical"
    if num >= 7:
        return "high"
    if num >= 4:
        return "warning"
    return "info"


class SyslogCefNormalizer:
    """Deterministic normalizer for ArcSight CEF, RFC 5424, and RFC 3164 syslog lines."""

    name: str = "syslog"
    version: str = "1.0"
    source_types: tuple[str, ...] = ("syslog", "cef")

    def can_handle(self, path: Path, header_bytes: bytes, *, original_name: str = "") -> float:
        head = header_bytes.decode("utf-8", errors="replace")
        if "CEF:0|" in head:
            return 0.95
        for line in head.splitlines()[:5]:
            stripped = line.strip()
            if not stripped:
                continue
            if _RFC5424_RE.match(stripped) or _RFC3164_RE.match(stripped):
                return 0.85
        fname = (original_name or path.name).lower()
        if fname.endswith((".syslog", ".cef", ".syslog.gz", ".cef.gz")):
            return 0.7
        return 0.0

    def parse(self, path: Path, *, context: ParseContext) -> Iterator[NormalizedRecord]:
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

                cef_match = _CEF_PREFIX_RE.search(stripped)
                if cef_match:
                    rec = self._parse_cef_line(
                        stripped,
                        cef_pos=cef_match.start(),
                        line_no=line_no,
                        truncated=truncated,
                        context=context,
                    )
                    if rec is not None:
                        yield rec
                        continue

                rfc5424 = _RFC5424_RE.match(stripped)
                if rfc5424:
                    yield self._parse_rfc5424(
                        rfc5424,
                        raw_line=stripped,
                        line_no=line_no,
                        truncated=truncated,
                        context=context,
                    )
                    continue

                rfc3164 = _RFC3164_RE.match(stripped)
                if rfc3164:
                    yield self._parse_rfc3164(
                        rfc3164,
                        raw_line=stripped,
                        line_no=line_no,
                        truncated=truncated,
                        context=context,
                    )
                    continue

                yield NormalizedRecord(
                    timestamp_utc=context.fallback_timestamp,
                    timestamp_raw="",
                    tz_assumed="MISSING",
                    source_type="syslog",
                    event_category="syslog",
                    action="syslog_line",
                    summary=stripped[:256],
                    severity="info",
                    raw_offset=f"line:{line_no}",
                    normalized_json={
                        "message": stripped,
                        **({"truncated_record": True} if truncated else {}),
                    },
                    raw_preview=stripped[:512],
                )

    def _parse_cef_line(
        self,
        line: str,
        *,
        cef_pos: int,
        line_no: int,
        truncated: bool,
        context: ParseContext,
    ) -> NormalizedRecord | None:
        wrapper_prefix = line[:cef_pos].strip()
        cef_body = line[cef_pos:]
        split = _split_cef_parts(cef_body)
        if split is None:
            return None
        headers, ext_raw = split
        ext = _parse_cef_extensions(ext_raw)

        wrapper_ts: str | None = None
        wrapper_host: str | None = None
        if wrapper_prefix:
            no_pri = re.sub(r"^<\d{1,3}>", "", wrapper_prefix).strip()
            parts = no_pri.rsplit(" ", 1)
            if len(parts) == 2:
                wrapper_ts, wrapper_host = parts[0].strip(), clean_field(parts[1])
            else:
                wrapper_ts = no_pri

        raw_ts = ext.get("rt") or ext.get("end") or ext.get("start") or wrapper_ts
        ts_utc, ts_raw, tz_assumed = parse_forensic_timestamp(
            raw_ts,
            assumed_tz=context.assumed_tz,
            fallback=context.fallback_timestamp,
        )

        src_ip = canonical_ip_or_none(ext.get("src"))
        dst_ip = canonical_ip_or_none(ext.get("dst"))
        host = (
            clean_field(ext.get("dhost"))
            or clean_field(ext.get("shost"))
            or clean_field(ext.get("dvchost"))
            or wrapper_host
        )
        user_name = clean_field(ext.get("suser")) or clean_field(ext.get("duser"))
        process_name = clean_field(ext.get("sproc")) or clean_field(ext.get("dproc"))
        action = clean_field(ext.get("act")) or clean_field(headers[4]) or headers[5]
        summary = clean_field(ext.get("msg")) or headers[5]
        severity = _map_cef_severity(headers[6])

        observables: list[NormalizedObservable] = []
        edges: list[NormalizedEdge] = []
        if src_ip is not None:
            sk = EntityKind.IPV6 if ":" in src_ip else EntityKind.IPV4
            observables.append(
                NormalizedObservable(kind=sk, raw_value=src_ip, role=EventEntityRole.SRC)
            )
        if dst_ip is not None:
            dk = EntityKind.IPV6 if ":" in dst_ip else EntityKind.IPV4
            observables.append(
                NormalizedObservable(kind=dk, raw_value=dst_ip, role=EventEntityRole.DST)
            )
        if src_ip is not None and dst_ip is not None:
            sk = EntityKind.IPV6 if ":" in src_ip else EntityKind.IPV4
            dk = EntityKind.IPV6 if ":" in dst_ip else EntityKind.IPV4
            edges.append(
                NormalizedEdge(
                    source_kind=sk,
                    source_value=src_ip,
                    relation_type="connected_to",
                    target_kind=dk,
                    target_value=dst_ip,
                )
            )
        file_hash = clean_field(ext.get("fileHash"))
        if file_hash is not None and len(file_hash) in {32, 40, 64}:
            hkind = {32: EntityKind.MD5, 40: EntityKind.SHA1, 64: EntityKind.SHA256}[len(file_hash)]
            observables.append(
                NormalizedObservable(
                    kind=hkind, raw_value=file_hash, role=EventEntityRole.INDICATOR
                )
            )
        file_path = clean_field(ext.get("filePath"))
        if file_path is not None:
            pkind = EntityKind.UNIX_PATH if file_path.startswith("/") else EntityKind.WIN_PATH
            observables.append(
                NormalizedObservable(kind=pkind, raw_value=file_path, role=EventEntityRole.TARGET)
            )

        norm_json: dict[str, Any] = {
            "cef_version": 0,
            "device_vendor": headers[1],
            "device_product": headers[2],
            "device_version": headers[3],
            "signature_id": headers[4],
            "name": headers[5],
            "severity": headers[6],
            "extensions": ext,
        }
        if truncated:
            norm_json["truncated_record"] = True

        return NormalizedRecord(
            timestamp_utc=ts_utc,
            timestamp_raw=ts_raw,
            tz_assumed=tz_assumed,
            source_type="cef",
            event_category=f"{headers[1]}:{headers[2]}".strip(":"),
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
            raw_preview=line[:512],
            structured_observables=observables,
            structured_edges=edges,
        )

    def _parse_rfc5424(
        self,
        match: re.Match[str],
        *,
        raw_line: str,
        line_no: int,
        truncated: bool,
        context: ParseContext,
    ) -> NormalizedRecord:
        pri, version, ts_field, host_raw, app_raw, proc_id, msg_id, msg = match.groups()
        ts_utc, ts_raw, tz_assumed = parse_forensic_timestamp(
            None if ts_field == "-" else ts_field,
            assumed_tz=context.assumed_tz,
            fallback=context.fallback_timestamp,
        )
        host = clean_field(host_raw)
        process_name = clean_field(app_raw)
        severity = _pri_to_severity(int(pri))
        norm_json: dict[str, Any] = {
            "format": "rfc5424",
            "pri": int(pri),
            "version": int(version),
            "app_name": app_raw,
            "proc_id": proc_id,
            "msg_id": msg_id,
            "message": msg,
        }
        if truncated:
            norm_json["truncated_record"] = True
        return NormalizedRecord(
            timestamp_utc=ts_utc,
            timestamp_raw=ts_raw,
            tz_assumed=tz_assumed,
            source_type="syslog",
            event_category="syslog",
            action=clean_field(msg_id) or process_name or "syslog",
            summary=msg,
            severity=severity,
            host=host,
            process_name=process_name,
            raw_offset=f"line:{line_no}",
            normalized_json=norm_json,
            raw_preview=raw_line[:512],
        )

    def _parse_rfc3164(
        self,
        match: re.Match[str],
        *,
        raw_line: str,
        line_no: int,
        truncated: bool,
        context: ParseContext,
    ) -> NormalizedRecord:
        pri, ts_field, host_raw, tag, pid, msg = match.groups()
        ts_utc, ts_raw, tz_assumed = parse_forensic_timestamp(
            ts_field,
            assumed_tz=context.assumed_tz,
            fallback=context.fallback_timestamp,
        )
        host = clean_field(host_raw)
        process_name = clean_field(tag)
        severity = _pri_to_severity(int(pri)) if pri is not None else "info"
        norm_json: dict[str, Any] = {
            "format": "rfc3164",
            "pri": int(pri) if pri is not None else None,
            "tag": tag,
            "pid": pid,
            "message": msg,
        }
        if truncated:
            norm_json["truncated_record"] = True
        return NormalizedRecord(
            timestamp_utc=ts_utc,
            timestamp_raw=ts_raw,
            tz_assumed=tz_assumed,
            source_type="syslog",
            event_category="syslog",
            action=process_name or "syslog",
            summary=msg,
            severity=severity,
            host=host,
            process_name=process_name,
            raw_offset=f"line:{line_no}",
            normalized_json=norm_json,
            raw_preview=raw_line[:512],
        )


def _pri_to_severity(pri: int) -> str:
    sev = pri & 0x07
    if sev <= 2:
        return "critical"
    if sev == 3:
        return "error"
    if sev == 4:
        return "warning"
    return "info"
