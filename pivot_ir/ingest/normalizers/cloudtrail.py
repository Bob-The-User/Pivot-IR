"""AWS CloudTrail JSON / JSON.GZ / NDJSON normalizer."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from pivot_ir.core.canonicalize import canonicalize
from pivot_ir.core.errors import CanonicalizationError, IngestionError
from pivot_ir.core.models import EntityKind, EventEntityRole
from pivot_ir.ingest.base import (
    NormalizedEdge,
    NormalizedObservable,
    NormalizedRecord,
    ParseContext,
    canonical_ip_or_none,
    clean_field,
    open_safe_binary_stream,
    parse_forensic_timestamp,
)


def _extract_user_identity(identity: Any) -> tuple[str | None, str]:
    if not isinstance(identity, dict):
        return None, ""
    id_type = str(identity.get("type", "")).strip()
    user_name = (
        clean_field(identity.get("arn"))
        or clean_field(identity.get("userName"))
        or clean_field(identity.get("principalId"))
        or clean_field(id_type)
    )
    return user_name, id_type


def _cloudtrail_severity(error_code: str, identity_type: str) -> str:
    if error_code in {"AccessDenied", "UnauthorizedOperation"} or "AccessDenied" in error_code:
        return "high"
    if identity_type == "Root":
        return "high"
    if error_code:
        return "warning"
    return "info"


class CloudTrailNormalizer:
    """Deterministic normalizer for AWS CloudTrail `.json` and `.json.gz` logs."""

    name: str = "cloudtrail"
    version: str = "1.0"
    source_types: tuple[str, ...] = ("cloudtrail",)

    def can_handle(self, path: Path, header_bytes: bytes, *, original_name: str = "") -> float:
        head = header_bytes.decode("utf-8", errors="replace")
        has_event_fields = '"eventSource"' in head and '"eventName"' in head
        has_ct_markers = (
            '"Records"' in head or '"userIdentity"' in head or '"awsRegion"' in head
        )
        if has_event_fields and has_ct_markers:
            return 0.95
        fname = (original_name or path.name).lower()
        if "cloudtrail" in fname and fname.endswith((".json", ".json.gz", ".jsonl", ".jsonl.gz")):
            return 0.75
        return 0.0

    def parse(self, path: Path, *, context: ParseContext) -> Iterator[NormalizedRecord]:
        buf = bytearray()
        with open_safe_binary_stream(
            path,
            max_bytes=context.max_uncompressed_bytes,
            max_ratio=context.max_compression_ratio,
            max_depth=context.max_archive_depth,
        ) as stream:
            while chunk := stream.read(65536):
                buf.extend(chunk)

        raw_text = buf.decode("utf-8", errors="replace").strip()
        if not raw_text:
            raise IngestionError(f"Empty CloudTrail file: {path}")

        records: list[dict[str, Any]] = []
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            # Support NDJSON CloudTrail streams
            for line_no, line in enumerate(raw_text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    item = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise IngestionError(
                        f"Invalid CloudTrail JSON on line {line_no} in {path}: {exc}"
                    ) from exc
                if not isinstance(item, dict):
                    raise IngestionError(
                        f"Expected CloudTrail JSON object on line {line_no}."
                    ) from None
                records.append(item)
        else:
            if isinstance(parsed, dict) and "Records" in parsed:
                rec_list = parsed["Records"]
                if not isinstance(rec_list, list):
                    raise IngestionError(f"CloudTrail 'Records' must be a list in {path}.")
                records = [r for r in rec_list if isinstance(r, dict)]
            elif isinstance(parsed, dict):
                records = [parsed]
            elif isinstance(parsed, list):
                records = [r for r in parsed if isinstance(r, dict)]
            else:
                raise IngestionError(f"Unsupported CloudTrail JSON structure in {path}.")

        for idx, rec in enumerate(records):
            yield self._normalize_record(rec, idx=idx, context=context)

    def _normalize_record(
        self,
        rec: dict[str, Any],
        *,
        idx: int,
        context: ParseContext,
    ) -> NormalizedRecord:
        ts_utc, ts_raw, tz_assumed = parse_forensic_timestamp(
            rec.get("eventTime"),
            assumed_tz=context.assumed_tz,
            fallback=context.fallback_timestamp,
        )
        event_source = clean_field(rec.get("eventSource")) or ""
        event_name = clean_field(rec.get("eventName")) or ""
        action = f"{event_source}:{event_name}".strip(":")
        aws_region = clean_field(rec.get("awsRegion")) or ""
        error_code = clean_field(rec.get("errorCode")) or ""
        error_msg = clean_field(rec.get("errorMessage")) or ""
        user_name, id_type = _extract_user_identity(rec.get("userIdentity"))

        raw_src = clean_field(rec.get("sourceIPAddress"))
        src_ip: str | None = None
        observables: list[NormalizedObservable] = []
        edges: list[NormalizedEdge] = []

        if user_name is not None:
            observables.append(
                NormalizedObservable(
                    kind=EntityKind.USER,
                    raw_value=user_name,
                    role=EventEntityRole.ACTOR,
                )
            )

        if raw_src is not None and raw_src != "AWS Internal":
            ip_val = canonical_ip_or_none(raw_src)
            if ip_val is not None:
                src_ip = ip_val
                ip_kind = EntityKind.IPV6 if ":" in ip_val else EntityKind.IPV4
                observables.append(
                    NormalizedObservable(
                        kind=ip_kind,
                        raw_value=ip_val,
                        role=EventEntityRole.SRC,
                    )
                )
                if user_name is not None:
                    edges.append(
                        NormalizedEdge(
                            source_kind=EntityKind.USER,
                            source_value=user_name,
                            relation_type="connected_from",
                            target_kind=ip_kind,
                            target_value=ip_val,
                        )
                    )
            else:
                # Non-IP AWS service domain (e.g., "s3.amazonaws.com")
                try:
                    dom = canonicalize(EntityKind.DOMAIN, raw_src)
                    observables.append(
                        NormalizedObservable(
                            kind=EntityKind.DOMAIN,
                            raw_value=dom.canonical_value,
                            role=EventEntityRole.SRC,
                            display_value=raw_src,
                        )
                    )
                except CanonicalizationError:
                    pass

        if event_source:
            try:
                svc_dom = canonicalize(EntityKind.DOMAIN, event_source)
                observables.append(
                    NormalizedObservable(
                        kind=EntityKind.DOMAIN,
                        raw_value=svc_dom.canonical_value,
                        role=EventEntityRole.TARGET,
                    )
                )
                if user_name is not None:
                    edges.append(
                        NormalizedEdge(
                            source_kind=EntityKind.USER,
                            source_value=user_name,
                            relation_type="invoked_api",
                            target_kind=EntityKind.DOMAIN,
                            target_value=svc_dom.canonical_value,
                        )
                    )
            except CanonicalizationError:
                pass

        severity = _cloudtrail_severity(error_code, id_type)
        summary_parts = [p for p in (action, user_name, aws_region, error_code, error_msg) if p]
        summary = " | ".join(summary_parts)

        return NormalizedRecord(
            timestamp_utc=ts_utc,
            timestamp_raw=ts_raw,
            tz_assumed=tz_assumed,
            source_type="cloudtrail",
            event_category=f"aws:{aws_region}" if aws_region else "aws",
            action=action,
            summary=summary,
            severity=severity,
            host=aws_region or None,
            user_name=user_name,
            src_ip=src_ip,
            raw_offset=f"record:{idx}",
            normalized_json=dict(rec),
            raw_preview=json.dumps(rec, ensure_ascii=False)[:512],
            structured_observables=observables,
            structured_edges=edges,
        )
