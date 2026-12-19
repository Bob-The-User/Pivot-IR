"""Windows EVTX binary and exported Event XML normalizer."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import defusedxml.ElementTree as DefusedET
from defusedxml import DefusedXmlException
from evtx import PyEvtxParser

if TYPE_CHECKING:
    from xml.etree.ElementTree import Element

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

_EVTX_MAGIC: Final[bytes] = b"ElfFile\x00"
_HASH_PAIR_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(MD5|SHA1|SHA256)=([0-9a-fA-F]{32,64})\b"
)
_LEVEL_MAP: Final[dict[str, str]] = {
    "0": "info",
    "1": "critical",
    "2": "error",
    "3": "warning",
    "4": "info",
    "5": "debug",
    "critical": "critical",
    "error": "error",
    "warning": "warning",
    "information": "info",
    "info": "info",
    "verbose": "debug",
}


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _xml_event_to_dict(event_elem: Element) -> dict[str, Any]:
    """Convert a parsed `<Event>` XML element into the canonical System/EventData dict."""
    system_dict: dict[str, Any] = {}
    event_data: dict[str, Any] = {}
    user_data: dict[str, Any] = {}

    for child in event_elem:
        ctag = _strip_ns(child.tag)
        if ctag == "System":
            for snode in child:
                stag = _strip_ns(snode.tag)
                attrs = dict(snode.attrib)
                text = (snode.text or "").strip()
                if attrs and text:
                    system_dict[stag] = {"#attributes": attrs, "#text": text}
                elif attrs:
                    system_dict[stag] = {"#attributes": attrs}
                else:
                    system_dict[stag] = text
        elif ctag == "EventData":
            for idx, dnode in enumerate(child):
                dtag = _strip_ns(dnode.tag)
                key = dnode.attrib.get("Name") or f"{dtag}_{idx}"
                event_data[key] = (dnode.text or "").strip()
        elif ctag == "UserData":
            for unode in child:
                utag = _strip_ns(unode.tag)
                inner: dict[str, Any] = {}
                for sub in unode:
                    inner[_strip_ns(sub.tag)] = (sub.text or "").strip()
                user_data[utag] = inner if inner else (unode.text or "").strip()

    return {
        "Event": {
            "System": system_dict,
            "EventData": event_data,
            "UserData": user_data,
        }
    }


def _extract_attr_or_val(node: Any, attr_name: str, default: str = "") -> str:
    if isinstance(node, dict):
        attrs = node.get("#attributes")
        if isinstance(attrs, dict) and attr_name in attrs:
            return str(attrs[attr_name])
        if f"@{attr_name}" in node:
            return str(node[f"@{attr_name}"])
        if attr_name in node:
            return str(node[attr_name])
        if "#text" in node:
            return str(node["#text"])
    if node is not None:
        return str(node)
    return default


def _first_clean(mapping: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        if key in mapping:
            cleaned = clean_field(mapping[key])
            if cleaned is not None:
                return cleaned
    return None


def _normalize_evtx_dict(
    payload: dict[str, Any],
    *,
    raw_offset: str,
    raw_preview: str,
    context: ParseContext,
) -> NormalizedRecord:
    event_root = payload.get("Event", payload)
    if not isinstance(event_root, dict):
        event_root = {}

    system = event_root.get("System", {})
    if not isinstance(system, dict):
        system = {}

    event_data = event_root.get("EventData", {})
    if not isinstance(event_data, dict):
        event_data = {}

    raw_event_id = system.get("EventID")
    if isinstance(raw_event_id, dict):
        event_id_str = str(raw_event_id.get("#text", "")).strip()
    elif raw_event_id is not None:
        event_id_str = str(raw_event_id).strip()
    else:
        event_id_str = ""

    provider = clean_field(_extract_attr_or_val(system.get("Provider"), "Name")) or ""
    host = clean_field(system.get("Computer"))
    channel = clean_field(system.get("Channel")) or ""
    level_raw = str(system.get("Level", "4")).strip().lower()
    severity = _LEVEL_MAP.get(level_raw, "info")

    time_raw_val = _extract_attr_or_val(system.get("TimeCreated"), "SystemTime")
    ts_utc, ts_raw, tz_assumed = parse_forensic_timestamp(
        time_raw_val or None,
        assumed_tz=context.assumed_tz,
        fallback=context.fallback_timestamp,
    )

    user_name = _first_clean(
        event_data, "TargetUserName", "SubjectUserName", "UserName", "User"
    )
    process_name = _first_clean(
        event_data, "NewProcessName", "Image", "ProcessName", "Application"
    )
    parent_process = _first_clean(event_data, "ParentImage", "ParentProcessName")

    src_ip: str | None = None
    for key in ("IpAddress", "SourceIp", "SrcIp", "ClientAddress"):
        candidate = canonical_ip_or_none(event_data.get(key))
        if candidate is not None:
            src_ip = candidate
            break

    dst_ip: str | None = None
    for key in ("DestinationIp", "DestIp", "DstIp"):
        candidate = canonical_ip_or_none(event_data.get(key))
        if candidate is not None:
            dst_ip = candidate
            break

    observables: list[NormalizedObservable] = []
    edges: list[NormalizedEdge] = []

    if host is not None:
        observables.append(
            NormalizedObservable(
                kind=EntityKind.HOSTNAME,
                raw_value=host,
                role=EventEntityRole.TARGET,
            )
        )
    if user_name is not None:
        observables.append(
            NormalizedObservable(
                kind=EntityKind.USER,
                raw_value=user_name,
                role=EventEntityRole.ACTOR,
            )
        )
    if process_name is not None:
        observables.append(
            NormalizedObservable(
                kind=EntityKind.PROCESS,
                raw_value=process_name,
                role=EventEntityRole.ACTOR,
            )
        )
    if parent_process is not None:
        observables.append(
            NormalizedObservable(
                kind=EntityKind.PROCESS,
                raw_value=parent_process,
                role=EventEntityRole.ACTOR,
            )
        )
        if process_name is not None:
            edges.append(
                NormalizedEdge(
                    source_kind=EntityKind.PROCESS,
                    source_value=parent_process,
                    relation_type="process_spawned",
                    target_kind=EntityKind.PROCESS,
                    target_value=process_name,
                )
            )
    if src_ip is not None:
        ip_kind = EntityKind.IPV6 if ":" in src_ip else EntityKind.IPV4
        observables.append(
            NormalizedObservable(kind=ip_kind, raw_value=src_ip, role=EventEntityRole.SRC)
        )
        if user_name is not None:
            edges.append(
                NormalizedEdge(
                    source_kind=EntityKind.USER,
                    source_value=user_name,
                    relation_type="authenticated_from",
                    target_kind=ip_kind,
                    target_value=src_ip,
                )
            )
    if dst_ip is not None:
        ip_kind = EntityKind.IPV6 if ":" in dst_ip else EntityKind.IPV4
        observables.append(
            NormalizedObservable(kind=ip_kind, raw_value=dst_ip, role=EventEntityRole.DST)
        )
        if process_name is not None:
            edges.append(
                NormalizedEdge(
                    source_kind=EntityKind.PROCESS,
                    source_value=process_name,
                    relation_type="connected_to",
                    target_kind=ip_kind,
                    target_value=dst_ip,
                )
            )
        elif host is not None:
            edges.append(
                NormalizedEdge(
                    source_kind=EntityKind.HOSTNAME,
                    source_value=host,
                    relation_type="connected_to",
                    target_kind=ip_kind,
                    target_value=dst_ip,
                )
            )

    query_name = clean_field(event_data.get("QueryName"))
    if query_name is not None:
        try:
            canon_dom = canonicalize(EntityKind.DOMAIN, query_name)
            observables.append(
                NormalizedObservable(
                    kind=EntityKind.DOMAIN,
                    raw_value=canon_dom.canonical_value,
                    role=EventEntityRole.TARGET,
                )
            )
            if process_name is not None:
                edges.append(
                    NormalizedEdge(
                        source_kind=EntityKind.PROCESS,
                        source_value=process_name,
                        relation_type="queried_domain",
                        target_kind=EntityKind.DOMAIN,
                        target_value=canon_dom.canonical_value,
                    )
                )
        except CanonicalizationError:
            pass

    hashes_raw = clean_field(event_data.get("Hashes"))
    if hashes_raw is not None:
        for match in _HASH_PAIR_RE.finditer(hashes_raw):
            algo, digest = match.group(1), match.group(2)
            kind = EntityKind(algo.lower())
            observables.append(
                NormalizedObservable(
                    kind=kind,
                    raw_value=digest.lower(),
                    role=EventEntityRole.INDICATOR,
                )
            )

    action = f"EventID:{event_id_str}" if event_id_str else "evtx_event"
    summary_parts = [p for p in (provider, action, host, user_name, process_name) if p]
    summary = " | ".join(summary_parts)

    norm_json: dict[str, Any] = {
        "EventID": event_id_str,
        "Provider": provider,
        "Channel": channel,
        "System": system,
        "EventData": event_data,
    }

    return NormalizedRecord(
        timestamp_utc=ts_utc,
        timestamp_raw=ts_raw,
        tz_assumed=tz_assumed,
        source_type="evtx",
        event_category=channel or "windows_evtx",
        action=action,
        summary=summary,
        severity=severity,
        host=host,
        user_name=user_name,
        process_name=process_name,
        src_ip=src_ip,
        dst_ip=dst_ip,
        raw_offset=raw_offset,
        normalized_json=norm_json,
        raw_preview=raw_preview[:512],
        structured_observables=observables,
        structured_edges=edges,
    )


def _decode_xml_bytes(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    return raw.decode("utf-8", errors="replace")


class EvtxNormalizer:
    """Deterministic normalizer for binary `.evtx` files and exported Event XML."""

    name: str = "evtx"
    version: str = "1.0"
    source_types: tuple[str, ...] = ("evtx",)

    def can_handle(self, path: Path, header_bytes: bytes, *, original_name: str = "") -> float:
        _ = path
        if header_bytes.startswith(_EVTX_MAGIC):
            return 1.0
        head_text = _decode_xml_bytes(header_bytes[:2048])
        if "<Events" in head_text or "<Event " in head_text or "<Event>" in head_text:
            return 0.9
        if (original_name or path.name).lower().endswith(".evtx"):
            return 0.8
        return 0.0

    def parse(self, path: Path, *, context: ParseContext) -> Iterator[NormalizedRecord]:
        with path.open("rb") as fh:
            magic = fh.read(8)

        if magic == _EVTX_MAGIC:
            yield from self._parse_binary_evtx(path, context)
            return

        yield from self._parse_exported_xml(path, context)

    def _parse_binary_evtx(
        self,
        path: Path,
        context: ParseContext,
    ) -> Iterator[NormalizedRecord]:
        try:
            parser = PyEvtxParser(str(path), number_of_threads=1)
            for record in parser.records_json():
                rec_id = record.get("event_record_id")
                data_raw = str(record.get("data", ""))
                try:
                    data_obj = json.loads(data_raw)
                except json.JSONDecodeError as exc:
                    raise IngestionError(
                        f"Malformed EVTX JSON payload at record {rec_id}: {exc}"
                    ) from exc
                if not isinstance(data_obj, dict):
                    raise IngestionError(f"Unexpected EVTX record payload type at {rec_id}.")
                yield _normalize_evtx_dict(
                    data_obj,
                    raw_offset=f"record:{rec_id}",
                    raw_preview=data_raw,
                    context=context,
                )
        except IngestionError:
            raise
        except (RuntimeError, ValueError, OSError) as exc:
            raise IngestionError(f"Failed parsing binary EVTX {path}: {exc}") from exc

    def _parse_exported_xml(
        self,
        path: Path,
        context: ParseContext,
    ) -> Iterator[NormalizedRecord]:
        buf = bytearray()
        with open_safe_binary_stream(
            path,
            max_bytes=context.max_uncompressed_bytes,
            max_ratio=context.max_compression_ratio,
            max_depth=context.max_archive_depth,
        ) as stream:
            while chunk := stream.read(65536):
                buf.extend(chunk)

        xml_text = _decode_xml_bytes(bytes(buf)).strip()
        if not xml_text:
            raise IngestionError(f"Empty Event XML file: {path}")

        try:
            root = DefusedET.fromstring(xml_text)
        except (DefusedXmlException, DefusedET.ParseError, ValueError) as exc:
            raise IngestionError(f"Unsafe or malformed Event XML in {path}: {exc}") from exc

        root_tag = _strip_ns(root.tag)
        if root_tag == "Event":
            events = [root]
        elif root_tag == "Events":
            events = [child for child in root if _strip_ns(child.tag) == "Event"]
        else:
            raise IngestionError(f"Unexpected root XML element <{root_tag}> in {path}")

        if not events:
            raise IngestionError(f"No <Event> elements found in Event XML {path}")

        for idx, elem in enumerate(events, start=1):
            ev_dict = _xml_event_to_dict(elem)
            sys_dict = ev_dict["Event"]["System"]
            rec_id = clean_field(sys_dict.get("EventRecordID")) or str(idx)
            yield _normalize_evtx_dict(
                ev_dict,
                raw_offset=f"record:{rec_id}",
                raw_preview=json.dumps(ev_dict, ensure_ascii=False),
                context=context,
            )
