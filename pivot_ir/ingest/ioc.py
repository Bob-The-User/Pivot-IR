"""Deterministic ReDoS-safe IOC & entity graph extractor."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, Final
from urllib.parse import urlsplit

from pydantic import Field

from pivot_ir.core.canonicalize import (
    canonicalize,
    entity_case_id,
    global_entity_key,
    sha256_tuple,
)
from pivot_ir.core.errors import CanonicalizationError
from pivot_ir.core.models import (
    Edge,
    Entity,
    EntityKind,
    EventEntity,
    EventEntityRole,
    StrictModel,
)
from pivot_ir.ingest.base import NormalizedRecord, clean_field

_MAX_SCAN_CHARS: Final[int] = 65536
_MAX_URL_LEN: Final[int] = 4096
_MAX_DOMAIN_LEN: Final[int] = 253
_MAX_EMAIL_LEN: Final[int] = 320
_MAX_PATH_LEN: Final[int] = 1024

_IGNORED_FILE_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".exe",
        ".dll",
        ".sys",
        ".ps1",
        ".bat",
        ".cmd",
        ".vbs",
        ".js",
        ".py",
        ".sh",
        ".txt",
        ".log",
        ".csv",
        ".json",
        ".yaml",
        ".yml",
        ".xml",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".zip",
        ".gz",
        ".tar",
        ".bin",
        ".evtx",
        ".eml",
        ".pcap",
        ".msi",
        ".lnk",
    }
)

# Strictly linear patterns (zero nested quantifiers)
_URL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(?:https?|hxxps?)://[^\s<>\"']{1,4096}"
)
_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"[A-Za-z0-9._%+\-]{1,64}(?:@|\[@\]|\[at\])[A-Za-z0-9.\-]{1,253}(?:\.|\[\.\])[A-Za-z]{2,24}",
    re.IGNORECASE,
)
_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_SHA1_RE: Final[re.Pattern[str]] = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
_MD5_RE: Final[re.Pattern[str]] = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
_IPV4_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9.])\d{1,3}(?:\.|\[\.\])\d{1,3}(?:\.|\[\.\])\d{1,3}(?:\.|\[\.\])\d{1,3}(?![0-9.])"
)
_IPV6_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9a-fA-F:])[0-9a-fA-F:.]{2,45}(?![0-9a-fA-F:])"
)
_CVE_RE: Final[re.Pattern[str]] = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_MITRE_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:T\d{4}(?:\.\d{3})?|TA\d{4}|S\d{4}|G\d{4}|M\d{4})\b"
)
_REG_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|"
    r"HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR|HKU|HKCC)[\\\/][^\s\"'<>|]{1,1024}",
    re.IGNORECASE,
)
_WIN_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:[A-Za-z]:[\\\/]|\\\\[A-Za-z0-9._\-]{1,64}[\\\/])[^\s\"'<>|]{1,1024}"
)
_UNIX_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_])/(?:etc|tmp|var|usr|opt|root|home|bin|sbin|dev/shm|proc)/[^\s\"'<>|]{1,1024}"
)
_ISO_TIMESTAMP_RE: Final[re.Pattern[str]] = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?\b",
    re.IGNORECASE,
)
_DOMAIN_RE: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9\-]{1,63}(?:(?:\.|\[\.\])[A-Za-z0-9\-]{1,63})+\b"
)


def deterministic_edge_id(
    case_id: str,
    source_entity_id: str,
    relation_type: str,
    target_entity_id: str,
    supporting_event_id: str | None,
    supporting_artifact_id: str | None,
) -> str:
    """Compute provenance-stable `Edge.id` (`edg_<32hex>`)."""
    digest = sha256_tuple(
        "edge",
        case_id,
        source_entity_id,
        relation_type,
        target_entity_id,
        supporting_event_id or "",
        supporting_artifact_id or "",
    )
    return f"edg_{digest[:32]}"


class ExtractedGraphDelta(StrictModel):
    """Entities, event-entity links, and edges extracted from a single `NormalizedRecord`."""

    entities: list[Entity] = Field(default_factory=list)
    event_entities: list[EventEntity] = Field(default_factory=list)
    edges: list[Edge] = Field(default_factory=list)


def _mask_span(chars: list[str], start: int, end: int) -> None:
    for idx in range(start, end):
        chars[idx] = " "


def _iter_strings(obj: Any, budget: list[int]) -> Iterable[str]:
    if budget[0] <= 0:
        return
    if isinstance(obj, str):
        if obj:
            take = obj[: budget[0]]
            budget[0] -= len(take)
            yield take
        return
    if isinstance(obj, Mapping):
        for val in obj.values():
            if budget[0] <= 0:
                break
            yield from _iter_strings(val, budget)
        return
    if isinstance(obj, (list, tuple)):
        for item in obj:
            if budget[0] <= 0:
                break
            yield from _iter_strings(item, budget)


def _has_ignored_extension(domain_val: str) -> bool:
    lowered = domain_val.lower()
    return any(lowered.endswith(ext) for ext in _IGNORED_FILE_EXTENSIONS)


class IOCExtractor:
    """ReDoS-safe deterministic IOC & entity extractor with canonicalization."""

    def extract_text_observables(self, text: str) -> list[tuple[EntityKind, str]]:
        """Extract canonicalized `(kind, raw_match)` pairs from bounded text."""
        bounded = text[:_MAX_SCAN_CHARS]
        if not bounded.strip():
            return []

        chars = list(bounded)
        results: list[tuple[EntityKind, str]] = []

        def _current_text() -> str:
            return "".join(chars)

        # 1. URLs (and URL host extraction)
        for match in _URL_RE.finditer(_current_text()):
            raw_url = match.group(0).rstrip(".,;:!?)\"'")
            if len(raw_url) > _MAX_URL_LEN:
                continue
            try:
                canon = canonicalize(EntityKind.URL, raw_url)
            except CanonicalizationError:
                continue
            results.append((EntityKind.URL, raw_url))
            parsed = urlsplit(canon.canonical_value)
            if parsed.hostname:
                host = parsed.hostname
                if ":" in host:
                    results.append((EntityKind.IPV6, host))
                else:
                    try:
                        canonicalize(EntityKind.IPV4, host)
                    except CanonicalizationError:
                        if not _has_ignored_extension(host):
                            results.append((EntityKind.DOMAIN, host))
                    else:
                        results.append((EntityKind.IPV4, host))
            _mask_span(chars, match.start(), match.start() + len(raw_url))

        # 2. Emails
        for match in _EMAIL_RE.finditer(_current_text()):
            raw_email = match.group(0)
            if len(raw_email) <= _MAX_EMAIL_LEN:
                try:
                    canonicalize(EntityKind.EMAIL, raw_email)
                except CanonicalizationError:
                    pass
                else:
                    results.append((EntityKind.EMAIL, raw_email))
                    _mask_span(chars, match.start(), match.end())

        # 3-5. Hashes (SHA-256 -> SHA-1 -> MD5, masking longer digests)
        for kind, pattern in (
            (EntityKind.SHA256, _SHA256_RE),
            (EntityKind.SHA1, _SHA1_RE),
            (EntityKind.MD5, _MD5_RE),
        ):
            for match in pattern.finditer(_current_text()):
                tok = match.group(0)
                results.append((kind, tok))
                _mask_span(chars, match.start(), match.end())

        # 6. IPv4
        for match in _IPV4_RE.finditer(_current_text()):
            tok = match.group(0)
            try:
                canonicalize(EntityKind.IPV4, tok)
            except CanonicalizationError:
                continue
            results.append((EntityKind.IPV4, tok))
            _mask_span(chars, match.start(), match.end())

        # 7. IPv6
        for match in _IPV6_CANDIDATE_RE.finditer(_current_text()):
            tok = match.group(0).strip(".")
            if tok.count(":") < 2:
                continue
            try:
                canon = canonicalize(EntityKind.IPV6, tok)
            except CanonicalizationError:
                continue
            results.append((canon.kind, tok))
            _mask_span(chars, match.start(), match.end())

        # 8. CVEs
        for match in _CVE_RE.finditer(_current_text()):
            results.append((EntityKind.CVE, match.group(0)))
            _mask_span(chars, match.start(), match.end())

        # 9. MITRE ATT&CK
        for match in _MITRE_RE.finditer(_current_text()):
            results.append((EntityKind.MITRE_ATTACK, match.group(0)))
            _mask_span(chars, match.start(), match.end())

        # 10. Registry keys
        for match in _REG_KEY_RE.finditer(_current_text()):
            tok = match.group(0).rstrip(".,;:!?)")
            if len(tok) <= _MAX_PATH_LEN:
                results.append((EntityKind.REG_KEY, tok))
                _mask_span(chars, match.start(), match.start() + len(tok))

        # 11. Windows paths
        for match in _WIN_PATH_RE.finditer(_current_text()):
            tok = match.group(0).rstrip(".,;:!?)")
            if len(tok) <= _MAX_PATH_LEN:
                results.append((EntityKind.WIN_PATH, tok))
                _mask_span(chars, match.start(), match.start() + len(tok))

        # 12. Unix paths
        for match in _UNIX_PATH_RE.finditer(_current_text()):
            tok = match.group(0).rstrip(".,;:!?)")
            if len(tok) <= _MAX_PATH_LEN:
                results.append((EntityKind.UNIX_PATH, tok))
                _mask_span(chars, match.start(), match.start() + len(tok))

        # 12b. Mask ISO-8601 timestamps before domain scanning (e.g., avoid `00.000000z`)
        for match in _ISO_TIMESTAMP_RE.finditer(_current_text()):
            _mask_span(chars, match.start(), match.end())

        # 13. Domains (filtering common file extensions and digit-leading TLDs)
        for match in _DOMAIN_RE.finditer(_current_text()):
            tok = match.group(0)
            if len(tok) > _MAX_DOMAIN_LEN or _has_ignored_extension(tok):
                continue
            try:
                canon = canonicalize(EntityKind.DOMAIN, tok)
            except CanonicalizationError:
                continue
            canon_tld = canon.canonical_value.rsplit(".", 1)[-1]
            if not canon_tld or canon_tld[0].isdigit():
                continue
            results.append((EntityKind.DOMAIN, tok))

        return results

    def extract_from_record(
        self,
        *,
        case_id: str,
        artifact_id: str,
        ev_id: str,
        record: NormalizedRecord,
    ) -> ExtractedGraphDelta:
        """Extract canonical `Entity`, `EventEntity`, and `Edge` items from a `NormalizedRecord`."""
        entities_by_id: dict[str, Entity] = {}
        links_seen: set[tuple[str, EventEntityRole]] = set()
        event_entities: list[EventEntity] = []
        edges_by_id: dict[str, Edge] = {}

        def _add_entity(
            kind: EntityKind | str,
            raw_val: str | None,
            *,
            role: EventEntityRole | None = None,
            display_override: str | None = None,
        ) -> Entity | None:
            cleaned = clean_field(raw_val)
            if cleaned is None:
                return None
            try:
                canon = canonicalize(kind, cleaned)
            except CanonicalizationError:
                return None
            ent_id = entity_case_id(case_id, canon.kind.value, canon.canonical_value)
            if ent_id not in entities_by_id:
                entities_by_id[ent_id] = Entity(
                    id=ent_id,
                    case_id=case_id,
                    global_entity_key=global_entity_key(canon.kind.value, canon.canonical_value),
                    kind=canon.kind.value,
                    canonical_value=canon.canonical_value,
                    display_value=display_override or canon.display_value,
                    first_seen=record.timestamp_utc,
                    last_seen=record.timestamp_utc,
                )
            if role is not None and (ent_id, role) not in links_seen:
                links_seen.add((ent_id, role))
                event_entities.append(
                    EventEntity(
                        event_id=ev_id,
                        entity_id=ent_id,
                        artifact_id=artifact_id,
                        role=role,
                    )
                )
            return entities_by_id[ent_id]

        # Canonical event header observables
        if record.host:
            _add_entity(EntityKind.HOSTNAME, record.host, role=EventEntityRole.TARGET)
        if record.user_name:
            _add_entity(EntityKind.USER, record.user_name, role=EventEntityRole.ACTOR)
        if record.process_name:
            _add_entity(EntityKind.PROCESS, record.process_name, role=EventEntityRole.ACTOR)
        if record.src_ip:
            ip_kind = EntityKind.IPV6 if ":" in record.src_ip else EntityKind.IPV4
            _add_entity(ip_kind, record.src_ip, role=EventEntityRole.SRC)
        if record.dst_ip:
            ip_kind = EntityKind.IPV6 if ":" in record.dst_ip else EntityKind.IPV4
            _add_entity(ip_kind, record.dst_ip, role=EventEntityRole.DST)

        # Structured observables emitted by the normalizer
        for obs in record.structured_observables:
            _add_entity(
                obs.kind,
                obs.raw_value,
                role=obs.role,
                display_override=obs.display_value,
            )

        # Structured edges emitted by the normalizer
        for s_edge in record.structured_edges:
            src_ent = _add_entity(s_edge.source_kind, s_edge.source_value)
            dst_ent = _add_entity(s_edge.target_kind, s_edge.target_value)
            if src_ent is None or dst_ent is None:
                continue
            eid = deterministic_edge_id(
                case_id,
                src_ent.id,
                s_edge.relation_type,
                dst_ent.id,
                ev_id,
                artifact_id,
            )
            if eid not in edges_by_id:
                edges_by_id[eid] = Edge(
                    id=eid,
                    case_id=case_id,
                    source_entity_id=src_ent.id,
                    relation_type=s_edge.relation_type,
                    target_entity_id=dst_ent.id,
                    supporting_event_id=ev_id,
                    supporting_artifact_id=artifact_id,
                    confidence=s_edge.confidence,
                    created_at=record.timestamp_utc,
                )

        # Bounded regex extraction over summary, preview, and normalized_json strings
        budget = [_MAX_SCAN_CHARS]
        chunks: list[str] = []
        for candidate in (record.summary, record.raw_preview):
            if candidate and budget[0] > 0:
                piece = candidate[: budget[0]]
                budget[0] -= len(piece)
                chunks.append(piece)
        chunks.extend(_iter_strings(record.normalized_json, budget))
        combined_text = "\n".join(chunks)

        for kind, raw_match in self.extract_text_observables(combined_text):
            _add_entity(kind, raw_match, role=EventEntityRole.INDICATOR)

        return ExtractedGraphDelta(
            entities=list(entities_by_id.values()),
            event_entities=event_entities,
            edges=list(edges_by_id.values()),
        )
