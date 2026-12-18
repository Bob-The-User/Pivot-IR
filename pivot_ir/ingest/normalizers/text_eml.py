"""RFC 5322 EML email parser and raw text/log line normalizer."""

from __future__ import annotations

import email
import email.parser
import email.policy
import email.utils
import hashlib
import re
from collections.abc import Iterator
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Final

from pivot_ir.core.canonicalize import canonicalize
from pivot_ir.core.errors import CanonicalizationError, IngestionError
from pivot_ir.core.models import EntityKind, EventEntityRole
from pivot_ir.ingest.base import (
    NormalizedEdge,
    NormalizedObservable,
    NormalizedRecord,
    ParseContext,
    clean_field,
    iter_bounded_lines,
    open_safe_binary_stream,
    parse_forensic_timestamp,
)

_EML_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?im)^(?:From|Subject|Date|MIME-Version|Return-Path):"
)
_INLINE_TS_RE: Final[re.Pattern[str]] = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)


class _SafeHTMLTextExtractor(HTMLParser):
    """Strip HTML tags safely without evaluating scripts or styles."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        _ = attrs
        if tag.lower() in {"script", "style"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        return " ".join("".join(self._chunks).split())


def _strip_html(html_text: str) -> str:
    parser = _SafeHTMLTextExtractor()
    parser.feed(html_text)
    parser.close()
    return parser.get_text()


def _is_eml_header(header_bytes: bytes, filename: str) -> bool:
    if filename.lower().endswith((".eml", ".eml.gz")):
        return True
    head = header_bytes.decode("utf-8", errors="replace")
    matches = {m.group(0).rstrip(":").lower() for m in _EML_HEADER_RE.finditer(head[:4096])}
    return "from" in matches and bool(matches & {"subject", "date", "mime-version", "to"})


class TextEmlNormalizer:
    """Deterministic normalizer for RFC 5322 `.eml` messages and raw `.txt`/`.log` lines."""

    name: str = "text_eml"
    version: str = "1.0"
    source_types: tuple[str, ...] = ("eml", "text")

    def can_handle(self, path: Path, header_bytes: bytes, *, original_name: str = "") -> float:
        fname = (original_name or path.name).lower()
        if fname.endswith((".eml", ".eml.gz")):
            return 0.9
        if _is_eml_header(header_bytes, fname):
            return 0.85
        if fname.endswith((".txt", ".log", ".txt.gz", ".log.gz")):
            return 0.4
        if header_bytes and b"\x00" not in header_bytes[:512]:
            return 0.1
        return 0.0

    def parse(self, path: Path, *, context: ParseContext) -> Iterator[NormalizedRecord]:
        fname = context.original_name or path.name
        with open_safe_binary_stream(
            path,
            max_bytes=context.max_uncompressed_bytes,
            max_ratio=context.max_compression_ratio,
            max_depth=context.max_archive_depth,
        ) as stream:
            head = stream.read(4096)

        if _is_eml_header(head, fname):
            yield from self._parse_eml(path, context)
            return

        yield from self._parse_raw_text(path, context)

    def _parse_eml(self, path: Path, context: ParseContext) -> Iterator[NormalizedRecord]:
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
            msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(bytes(buf))
        except Exception as exc:
            raise IngestionError(f"Failed parsing EML message {path}: {exc}") from exc

        date_raw = clean_field(msg.get("Date"))
        ts_utc, ts_raw, tz_assumed = parse_forensic_timestamp(
            date_raw,
            assumed_tz=context.assumed_tz,
            fallback=context.fallback_timestamp,
        )

        from_addrs = [
            addr.strip()
            for _, addr in email.utils.getaddresses(msg.get_all("From", []))
            if addr.strip()
        ]
        to_addrs = [
            addr.strip()
            for _, addr in email.utils.getaddresses(msg.get_all("To", []))
            if addr.strip()
        ]
        cc_addrs = [
            addr.strip()
            for _, addr in email.utils.getaddresses(msg.get_all("Cc", []))
            if addr.strip()
        ]
        reply_to = [
            addr.strip()
            for _, addr in email.utils.getaddresses(msg.get_all("Reply-To", []))
            if addr.strip()
        ]
        return_path = clean_field(msg.get("Return-Path"))
        subject = clean_field(msg.get("Subject")) or ""
        message_id = clean_field(msg.get("Message-ID")) or ""
        auth_results = clean_field(msg.get("Authentication-Results")) or ""
        received_hops = [str(r).strip() for r in msg.get_all("Received", [])]

        sender_email = from_addrs[0] if from_addrs else None
        canon_sender: str | None = None

        env_observables: list[NormalizedObservable] = []
        env_edges: list[NormalizedEdge] = []

        for idx, addr in enumerate(from_addrs):
            try:
                ce = canonicalize(EntityKind.EMAIL, addr)
                if idx == 0:
                    canon_sender = ce.canonical_value
                env_observables.append(
                    NormalizedObservable(
                        kind=EntityKind.EMAIL,
                        raw_value=ce.canonical_value,
                        role=EventEntityRole.SRC,
                        display_value=addr,
                    )
                )
            except CanonicalizationError:
                pass

        for addr in (*to_addrs, *cc_addrs):
            try:
                ce = canonicalize(EntityKind.EMAIL, addr)
                env_observables.append(
                    NormalizedObservable(
                        kind=EntityKind.EMAIL,
                        raw_value=ce.canonical_value,
                        role=EventEntityRole.DST,
                        display_value=addr,
                    )
                )
                if canon_sender is not None:
                    env_edges.append(
                        NormalizedEdge(
                            source_kind=EntityKind.EMAIL,
                            source_value=canon_sender,
                            relation_type="sent_email_to",
                            target_kind=EntityKind.EMAIL,
                            target_value=ce.canonical_value,
                        )
                    )
            except CanonicalizationError:
                pass

        env_json: dict[str, Any] = {
            "date": date_raw,
            "from": from_addrs,
            "to": to_addrs,
            "cc": cc_addrs,
            "reply_to": reply_to,
            "return_path": return_path,
            "subject": subject,
            "message_id": message_id,
            "authentication_results": auth_results,
            "received_hops": received_hops,
        }

        yield NormalizedRecord(
            timestamp_utc=ts_utc,
            timestamp_raw=ts_raw,
            tz_assumed=tz_assumed,
            source_type="eml",
            event_category="email_envelope",
            action="email_received",
            summary=f"Subject: {subject}" if subject else "Email message",
            severity="info",
            user_name=canon_sender or sender_email,
            raw_offset="message:0",
            normalized_json=env_json,
            raw_preview=f"From: {sender_email or ''} | Subject: {subject}"[:512],
            structured_observables=env_observables,
            structured_edges=env_edges,
        )

        # Iterate MIME parts in memory (never extract attachments to disk)
        part_idx = 0
        for part in msg.walk():
            if part.is_multipart():
                continue
            part_idx += 1
            ctype = part.get_content_type()
            disp = part.get_content_disposition()
            filename = clean_field(part.get_filename())
            payload_obj = part.get_payload(decode=True)
            payload_bytes = payload_obj if isinstance(payload_obj, (bytes, bytearray)) else b""
            size_bytes = len(payload_bytes)
            sha256_hex = hashlib.sha256(bytes(payload_bytes)).hexdigest() if size_bytes > 0 else ""

            part_observables: list[NormalizedObservable] = []
            part_edges: list[NormalizedEdge] = []
            body_text = ""

            if disp == "attachment" or filename is not None:
                if sha256_hex:
                    part_observables.append(
                        NormalizedObservable(
                            kind=EntityKind.SHA256,
                            raw_value=sha256_hex,
                            role=EventEntityRole.INDICATOR,
                        )
                    )
                    if canon_sender is not None:
                        part_edges.append(
                            NormalizedEdge(
                                source_kind=EntityKind.EMAIL,
                                source_value=canon_sender,
                                relation_type="attached_hash",
                                target_kind=EntityKind.SHA256,
                                target_value=sha256_hex,
                            )
                        )
                if filename is not None:
                    part_observables.append(
                        NormalizedObservable(
                            kind=EntityKind.FILENAME,
                            raw_value=filename,
                            role=EventEntityRole.TARGET,
                        )
                    )
                part_action = "email_attachment"
                part_summary = f"Attachment: {filename or 'unnamed'} ({size_bytes} bytes)"
            else:
                charset = part.get_content_charset() or "utf-8"
                decoded = bytes(payload_bytes).decode(charset, errors="replace")
                body_text = _strip_html(decoded) if ctype == "text/html" else decoded.strip()
                part_action = "email_body"
                part_summary = body_text[:256]

            part_json: dict[str, Any] = {
                "part_index": part_idx,
                "content_type": ctype,
                "content_disposition": disp,
                "filename": filename,
                "size_bytes": size_bytes,
                "sha256": sha256_hex,
                "text": body_text[:65536],
            }

            yield NormalizedRecord(
                timestamp_utc=ts_utc,
                timestamp_raw=ts_raw,
                tz_assumed=tz_assumed,
                source_type="eml",
                event_category="email_part",
                action=part_action,
                summary=part_summary,
                severity="info",
                user_name=canon_sender or sender_email,
                raw_offset=f"part:{part_idx}",
                normalized_json=part_json,
                raw_preview=part_summary[:512],
                structured_observables=part_observables,
                structured_edges=part_edges,
            )

    def _parse_raw_text(self, path: Path, context: ParseContext) -> Iterator[NormalizedRecord]:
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
                ts_match = _INLINE_TS_RE.search(stripped[:256])
                ts_utc, ts_raw, tz_assumed = parse_forensic_timestamp(
                    ts_match.group(1) if ts_match else None,
                    assumed_tz=context.assumed_tz,
                    fallback=context.fallback_timestamp,
                )
                norm_json: dict[str, Any] = {"line": stripped}
                if truncated:
                    norm_json["truncated_record"] = True

                yield NormalizedRecord(
                    timestamp_utc=ts_utc,
                    timestamp_raw=ts_raw,
                    tz_assumed=tz_assumed,
                    source_type="text",
                    event_category="raw_text",
                    action="text_line",
                    summary=stripped[:256],
                    severity="info",
                    raw_offset=f"line:{line_no}",
                    normalized_json=norm_json,
                    raw_preview=stripped[:512],
                )
