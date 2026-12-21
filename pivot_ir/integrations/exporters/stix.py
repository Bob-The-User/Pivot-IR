"""Deterministic UUIDv5 STIX 2.1 bundle exporter, validator, and provenance-backed importer."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any, BinaryIO, Final

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.canonicalize import (
    canonicalize,
    entity_case_id,
    global_entity_key,
    sha256_tuple,
)
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.errors import CanonicalizationError, ExportError, IngestionError, MitreDataError
from pivot_ir.core.models import (
    Artifact,
    Edge,
    Entity,
    EntityKind,
    IngestStatus,
    StrictModel,
    TLPLevel,
    format_utc_iso,
    new_prefixed_id,
    utc_now,
)
from pivot_ir.ingest.base import ensure_safe_input_file
from pivot_ir.integrations.exporters import atomic_write_bytes, resolve_export_path
from pivot_ir.integrations.mitre import MitreAttackIndex

_STIX_NAMESPACE: Final[uuid.UUID] = uuid.UUID("a3f0c8e2-7b4d-4d91-9e6c-12a45b67c890")
_STIX_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_MAX_STIX_OBJECTS: Final[int] = 100_000
_MAX_PATTERN_LEN: Final[int] = 8192

# Exact OASIS STIX 2.1 TLP 2.0 marking-definition UUIDs.
TLP_MARKING_IDS: Final[dict[TLPLevel, str]] = {
    TLPLevel.CLEAR: "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    TLPLevel.GREEN: "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    TLPLevel.AMBER: "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    TLPLevel.AMBER_STRICT: "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    TLPLevel.RED: "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8",
}

_TLP_STATEMENT_NAMES: Final[dict[TLPLevel, str]] = {
    TLPLevel.CLEAR: "TLP:CLEAR",
    TLPLevel.GREEN: "TLP:GREEN",
    TLPLevel.AMBER: "TLP:AMBER",
    TLPLevel.AMBER_STRICT: "TLP:AMBER+STRICT",
    TLPLevel.RED: "TLP:RED",
}

_SCO_TYPES: Final[frozenset[str]] = frozenset(
    {
        "ipv4-addr",
        "ipv6-addr",
        "domain-name",
        "url",
        "email-addr",
        "file",
    }
)
_REQUIRED_FIELDS: Final[dict[str, tuple[str, ...]]] = {
    "marking-definition": ("id", "type", "spec_version", "definition_type", "definition"),
    "identity": ("id", "type", "spec_version", "name"),
    "indicator": ("id", "type", "spec_version", "pattern", "pattern_type", "valid_from"),
    "attack-pattern": ("id", "type", "spec_version", "name"),
    "relationship": (
        "id",
        "type",
        "spec_version",
        "relationship_type",
        "source_ref",
        "target_ref",
    ),
    "note": ("id", "type", "spec_version", "content", "object_refs"),
    "report": ("id", "type", "spec_version", "name", "published", "object_refs"),
}
_REF_FIELDS: Final[tuple[str, ...]] = ("source_ref", "target_ref", "created_by_ref")
_LIST_REF_FIELDS: Final[tuple[str, ...]] = ("object_refs", "object_marking_refs")


class STIXExportResult(StrictModel):
    """Structured outcome returned by `export_stix_bundle()`."""

    case_id: str
    output_path: str
    relpath: str | None = None
    bundle_id: str
    object_count: int = 0
    tlp_marking_id: str
    size_bytes: int = 0


class STIXImportResult(StrictModel):
    """Structured outcome returned by `import_stix_bundle()`."""

    case_id: str
    artifact_id: str
    artifact_sha256: str
    entities_imported: int = 0
    edges_imported: int = 0
    objects_seen: int = 0


def _stix_uuid5(obj_type: str, key: str) -> str:
    return f"{obj_type}--{uuid.uuid5(_STIX_NAMESPACE, f'{obj_type}:{key}')}"


def _escape_stix_pattern_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _stix_timestamp(dt_iso: str | None = None) -> str:
    if dt_iso:
        return dt_iso
    return format_utc_iso(utc_now())


def _build_tlp_marking(tlp: TLPLevel) -> dict[str, Any]:
    return {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": TLP_MARKING_IDS[tlp],
        "created": "2022-10-01T00:00:00.000Z",
        "name": _TLP_STATEMENT_NAMES[tlp],
        "definition_type": "tlp",
        "definition": {"tlp": tlp.value.lower()},
    }


def _entity_to_stix_pattern(entity: Entity) -> str | None:
    val = _escape_stix_pattern_value(entity.canonical_value)
    kind = entity.kind
    if kind == EntityKind.IPV4.value:
        return f"[ipv4-addr:value = '{val}']"
    if kind == EntityKind.IPV6.value:
        return f"[ipv6-addr:value = '{val}']"
    if kind == EntityKind.DOMAIN.value:
        return f"[domain-name:value = '{val}']"
    if kind == EntityKind.URL.value:
        return f"[url:value = '{val}']"
    if kind == EntityKind.EMAIL.value:
        return f"[email-addr:value = '{val}']"
    if kind == EntityKind.MD5.value:
        return f"[file:hashes.MD5 = '{val}']"
    if kind == EntityKind.SHA1.value:
        return f"[file:hashes.'SHA-1' = '{val}']"
    if kind == EntityKind.SHA256.value:
        return f"[file:hashes.'SHA-256' = '{val}']"
    return None


def _entity_to_sco(entity: Entity) -> dict[str, Any] | None:
    kind = entity.kind
    val = entity.canonical_value
    if kind == EntityKind.IPV4.value:
        return {
            "type": "ipv4-addr",
            "spec_version": "2.1",
            "id": _stix_uuid5("ipv4-addr", f"{entity.case_id}:{val}"),
            "value": val,
        }
    if kind == EntityKind.IPV6.value:
        return {
            "type": "ipv6-addr",
            "spec_version": "2.1",
            "id": _stix_uuid5("ipv6-addr", f"{entity.case_id}:{val}"),
            "value": val,
        }
    if kind == EntityKind.DOMAIN.value:
        return {
            "type": "domain-name",
            "spec_version": "2.1",
            "id": _stix_uuid5("domain-name", f"{entity.case_id}:{val}"),
            "value": val,
        }
    if kind == EntityKind.URL.value:
        return {
            "type": "url",
            "spec_version": "2.1",
            "id": _stix_uuid5("url", f"{entity.case_id}:{val}"),
            "value": val,
        }
    if kind == EntityKind.EMAIL.value:
        return {
            "type": "email-addr",
            "spec_version": "2.1",
            "id": _stix_uuid5("email-addr", f"{entity.case_id}:{val}"),
            "value": val,
        }
    if kind == EntityKind.MD5.value:
        return {
            "type": "file",
            "spec_version": "2.1",
            "id": _stix_uuid5("file", f"{entity.case_id}:md5:{val}"),
            "hashes": {"MD5": val},
        }
    if kind == EntityKind.SHA1.value:
        return {
            "type": "file",
            "spec_version": "2.1",
            "id": _stix_uuid5("file", f"{entity.case_id}:sha1:{val}"),
            "hashes": {"SHA-1": val},
        }
    if kind == EntityKind.SHA256.value:
        return {
            "type": "file",
            "spec_version": "2.1",
            "id": _stix_uuid5("file", f"{entity.case_id}:sha256:{val}"),
            "hashes": {"SHA-256": val},
        }
    return None


def validate_stix_bundle(bundle: Mapping[str, Any]) -> list[str]:
    """Validate STIX 2.1 bundle envelope, UUIDs, required fields, and internal references."""
    errors: list[str] = []
    if bundle.get("type") != "bundle":
        errors.append("Bundle 'type' must be 'bundle'.")
    bundle_id = bundle.get("id")
    if not isinstance(bundle_id, str) or not _STIX_ID_RE.fullmatch(bundle_id):
        errors.append(f"Invalid bundle id: {bundle_id!r}")
    if "spec_version" in bundle:
        errors.append("STIX 2.1 top-level bundle must not contain 'spec_version'.")

    raw_objects = bundle.get("objects")
    if not isinstance(raw_objects, list):
        errors.append("Bundle 'objects' must be a list.")
        return errors

    known_ids: set[str] = set()
    parsed_objects: list[dict[str, Any]] = []
    for idx, obj in enumerate(raw_objects):
        if not isinstance(obj, dict):
            errors.append(f"objects[{idx}] must be an object.")
            continue
        oid = obj.get("id")
        otype = obj.get("type")
        if not isinstance(oid, str) or not _STIX_ID_RE.fullmatch(oid):
            errors.append(f"objects[{idx}] has invalid STIX id: {oid!r}")
            continue
        if not isinstance(otype, str) or not oid.startswith(f"{otype}--"):
            errors.append(f"objects[{idx}] id {oid!r} does not match type {otype!r}.")
        if obj.get("spec_version") != "2.1":
            errors.append(f"objects[{idx}] ({oid}) missing spec_version='2.1'.")
        if oid in known_ids:
            errors.append(f"Duplicate STIX object id: {oid}")
        known_ids.add(oid)
        parsed_objects.append(obj)

        required = _REQUIRED_FIELDS.get(otype or "", ())
        for field_name in required:
            if field_name not in obj or obj[field_name] in (None, ""):
                errors.append(f"objects[{idx}] ({otype}) missing required field {field_name!r}.")

        if otype in {"report", "note"}:
            refs = obj.get("object_refs")
            if not isinstance(refs, list) or len(refs) < 1:
                errors.append(f"objects[{idx}] ({otype}) 'object_refs' must be a non-empty list.")

    # Verify zero dangling internal references.
    for obj in parsed_objects:
        oid = str(obj.get("id") or "")
        for ref_field in _REF_FIELDS:
            ref_val = obj.get(ref_field)
            if isinstance(ref_val, str) and ref_val not in known_ids:
                errors.append(f"{oid} has dangling {ref_field}: {ref_val!r}")
        for list_field in _LIST_REF_FIELDS:
            ref_list = obj.get(list_field)
            if isinstance(ref_list, list):
                for ref_val in ref_list:
                    if isinstance(ref_val, str) and ref_val not in known_ids:
                        errors.append(f"{oid} has dangling {list_field} entry: {ref_val!r}")

    return errors


def export_stix_bundle(
    handle: CaseHandle,
    *,
    output_path: Path | None = None,
    mitre_index: MitreAttackIndex | None = None,
    actor_id: str = "analyst",
) -> STIXExportResult:
    """Export case entities, edges, findings, and TLP 2.0 marking as a STIX 2.1 bundle."""
    case = handle.case
    created_iso = format_utc_iso(case.created_at)
    marking = _build_tlp_marking(case.tlp_level)
    marking_id = str(marking["id"])

    identity_id = _stix_uuid5("identity", case.id)
    identity: dict[str, Any] = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": created_iso,
        "modified": created_iso,
        "name": f"Pivot-IR Case {case.id}",
        "identity_class": "organization",
        "object_marking_refs": [marking_id],
    }

    objects: list[dict[str, Any]] = [marking, identity]
    seen_ids: set[str] = {marking_id, identity_id}
    entity_to_stix: dict[str, str] = {}
    all_report_refs: list[str] = [identity_id]

    active_mitre = mitre_index
    if active_mitre is None:
        try:
            active_mitre = MitreAttackIndex.load()
        except MitreDataError:
            active_mitre = None

    entities = handle.repo.list_entities(case.id)
    for ent in entities:
        sco = _entity_to_sco(ent)
        if sco is not None:
            sco_id = str(sco["id"])
            if sco_id not in seen_ids:
                objects.append(sco)
                seen_ids.add(sco_id)
                all_report_refs.append(sco_id)
            entity_to_stix[ent.id] = sco_id

        pattern = _entity_to_stix_pattern(ent)
        if pattern is not None:
            ind_id = _stix_uuid5("indicator", f"{case.id}:{ent.id}")
            if ind_id not in seen_ids:
                valid_from = format_utc_iso(ent.first_seen) if ent.first_seen else created_iso
                objects.append(
                    {
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": ind_id,
                        "created_by_ref": identity_id,
                        "created": created_iso,
                        "modified": created_iso,
                        "name": f"{ent.kind}: {ent.canonical_value}",
                        "pattern": pattern,
                        "pattern_type": "stix",
                        "valid_from": valid_from,
                        "object_marking_refs": [marking_id],
                    }
                )
                seen_ids.add(ind_id)
                all_report_refs.append(ind_id)
                if ent.id in entity_to_stix:
                    rel_id = _stix_uuid5(
                        "relationship", f"{ind_id}:based-on:{entity_to_stix[ent.id]}"
                    )
                    if rel_id not in seen_ids:
                        objects.append(
                            {
                                "type": "relationship",
                                "spec_version": "2.1",
                                "id": rel_id,
                                "created_by_ref": identity_id,
                                "created": created_iso,
                                "modified": created_iso,
                                "relationship_type": "based-on",
                                "source_ref": ind_id,
                                "target_ref": entity_to_stix[ent.id],
                                "object_marking_refs": [marking_id],
                            }
                        )
                        seen_ids.add(rel_id)
                        all_report_refs.append(rel_id)
            if ent.id not in entity_to_stix:
                entity_to_stix[ent.id] = ind_id

    for edge in handle.repo.list_edges(case.id):
        src_ref = entity_to_stix.get(edge.source_entity_id)
        dst_ref = entity_to_stix.get(edge.target_entity_id)
        if src_ref and dst_ref and src_ref != dst_ref:
            rel_type = (
                re.sub(r"[^a-z0-9-]+", "-", edge.relation_type.lower()).strip("-") or "related-to"
            )
            rel_id = _stix_uuid5(
                "relationship", f"{case.id}:{edge.id}:{src_ref}:{rel_type}:{dst_ref}"
            )
            if rel_id not in seen_ids:
                objects.append(
                    {
                        "type": "relationship",
                        "spec_version": "2.1",
                        "id": rel_id,
                        "created_by_ref": identity_id,
                        "created": created_iso,
                        "modified": created_iso,
                        "relationship_type": rel_type,
                        "source_ref": src_ref,
                        "target_ref": dst_ref,
                        "confidence": max(0, min(100, int(round(edge.confidence * 100)))),
                        "object_marking_refs": [marking_id],
                    }
                )
                seen_ids.add(rel_id)
                all_report_refs.append(rel_id)

    mitre_obj_ids: dict[str, str] = {}
    findings = handle.repo.list_findings(case.id)
    for finding in findings:
        linked_entity_ids = handle.repo.list_finding_entity_ids(finding.id)
        note_refs = [
            entity_to_stix[eid]
            for eid in linked_entity_ids
            if eid in entity_to_stix
        ]
        for tid in finding.mitre_techniques:
            clean_tid = tid.strip().upper()
            if not clean_tid:
                continue
            ap_id = mitre_obj_ids.get(clean_tid)
            if ap_id is None:
                entry = active_mitre.get(clean_tid) if active_mitre is not None else None
                ap_id = _stix_uuid5("attack-pattern", f"{case.id}:{clean_tid}")
                mitre_obj_ids[clean_tid] = ap_id
                if ap_id not in seen_ids:
                    objects.append(
                        {
                            "type": "attack-pattern",
                            "spec_version": "2.1",
                            "id": ap_id,
                            "created_by_ref": identity_id,
                            "created": created_iso,
                            "modified": created_iso,
                            "name": entry.name if entry is not None else clean_tid,
                            "description": entry.description if entry is not None else "",
                            "external_references": [
                                {
                                    "source_name": "mitre-attack",
                                    "external_id": clean_tid,
                                    "url": (
                                        entry.url
                                        if entry is not None and entry.url
                                        else (
                                            "https://attack.mitre.org/techniques/"
                                            f"{clean_tid.replace('.', '/')}/"
                                        )
                                    ),
                                }
                            ],
                            "object_marking_refs": [marking_id],
                        }
                    )
                    seen_ids.add(ap_id)
                    all_report_refs.append(ap_id)
            if ap_id not in note_refs:
                note_refs.append(ap_id)

        if not note_refs:
            note_refs = [identity_id]
        note_id = _stix_uuid5("note", f"{case.id}:{finding.id}")
        if note_id not in seen_ids:
            objects.append(
                {
                    "type": "note",
                    "spec_version": "2.1",
                    "id": note_id,
                    "created_by_ref": identity_id,
                    "created": format_utc_iso(finding.created_at),
                    "modified": format_utc_iso(finding.updated_at),
                    "abstract": finding.title,
                    "content": finding.summary or finding.title,
                    "object_refs": note_refs,
                    "object_marking_refs": [marking_id],
                }
            )
            seen_ids.add(note_id)
            all_report_refs.append(note_id)

    report_id = _stix_uuid5("report", f"{case.id}:summary")
    objects.append(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": report_id,
            "created_by_ref": identity_id,
            "created": created_iso,
            "modified": format_utc_iso(case.updated_at),
            "name": f"Pivot-IR Investigation Bundle: {case.name}",
            "published": format_utc_iso(utc_now()),
            "report_types": ["threat-report"],
            "object_refs": all_report_refs or [identity_id],
            "object_marking_refs": [marking_id],
        }
    )

    bundle_id = _stix_uuid5("bundle", case.id)
    bundle: dict[str, Any] = {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }
    validation_errors = validate_stix_bundle(bundle)
    if validation_errors:
        raise ExportError(f"Generated invalid STIX 2.1 bundle: {validation_errors[:5]}")

    default_filename = f"stix_{case.id}.json"
    target_path, relpath = resolve_export_path(
        handle, output_path, default_filename=default_filename
    )
    raw_bytes = (json.dumps(bundle, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write_bytes(target_path, raw_bytes)

    handle.audit.append(
        case.id,
        actor_id,
        "stix_exported",
        payload={
            "bundle_id": bundle_id,
            "output_path": str(target_path),
            "relpath": relpath,
            "object_count": len(objects),
            "tlp_marking_id": marking_id,
            "size_bytes": len(raw_bytes),
        },
    )
    handle.manifest = load_case_manifest(handle.case_dir)

    return STIXExportResult(
        case_id=case.id,
        output_path=str(target_path),
        relpath=relpath,
        bundle_id=bundle_id,
        object_count=len(objects),
        tlp_marking_id=marking_id,
        size_bytes=len(raw_bytes),
    )


# Linear non-backtracking indicator pattern extraction (bounded length).
_PATTERN_EQ_RE: Final[re.Pattern[str]] = re.compile(
    r"\[([a-z0-9_.:-]+)\s*=\s*'((?:\\.|[^'\\])*)'\]"
)


_UNESCAPE_STIX_RE: Final[re.Pattern[str]] = re.compile(r"\\(['\\])")


def _unescape_stix_value(val: str) -> str:
    return _UNESCAPE_STIX_RE.sub(r"\1", val)


def _extract_entities_from_stix_object(
    case_id: str,
    obj: Mapping[str, Any],
) -> list[Entity]:
    out: list[Entity] = []
    otype = str(obj.get("type") or "")
    stix_id = str(obj.get("id") or "")

    def _make_entity(kind: EntityKind, raw_val: str) -> Entity | None:
        try:
            canon = canonicalize(kind, raw_val)
        except CanonicalizationError:
            return None
        return Entity(
            id=entity_case_id(case_id, canon.kind.value, canon.canonical_value),
            case_id=case_id,
            global_entity_key=global_entity_key(canon.kind.value, canon.canonical_value),
            kind=canon.kind.value,
            canonical_value=canon.canonical_value,
            display_value=canon.display_value,
            external_refs={"stix_id": stix_id} if stix_id else {},
        )

    if otype == "ipv4-addr" and isinstance(obj.get("value"), str):
        ent = _make_entity(EntityKind.IPV4, obj["value"])
        if ent is not None:
            out.append(ent)
    elif otype == "ipv6-addr" and isinstance(obj.get("value"), str):
        ent = _make_entity(EntityKind.IPV6, obj["value"])
        if ent is not None:
            out.append(ent)
    elif otype == "domain-name" and isinstance(obj.get("value"), str):
        ent = _make_entity(EntityKind.DOMAIN, obj["value"])
        if ent is not None:
            out.append(ent)
    elif otype == "url" and isinstance(obj.get("value"), str):
        ent = _make_entity(EntityKind.URL, obj["value"])
        if ent is not None:
            out.append(ent)
    elif otype == "email-addr" and isinstance(obj.get("value"), str):
        ent = _make_entity(EntityKind.EMAIL, obj["value"])
        if ent is not None:
            out.append(ent)
    elif otype == "file" and isinstance(obj.get("hashes"), Mapping):
        hashes = obj["hashes"]
        for key, kind in (
            ("MD5", EntityKind.MD5),
            ("SHA-1", EntityKind.SHA1),
            ("SHA-256", EntityKind.SHA256),
        ):
            hv = hashes.get(key)
            if isinstance(hv, str):
                ent = _make_entity(kind, hv)
                if ent is not None:
                    out.append(ent)
    elif otype == "attack-pattern":
        ext_refs = obj.get("external_references")
        if isinstance(ext_refs, list):
            for ref in ext_refs:
                if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
                    ext_id = ref.get("external_id")
                    if isinstance(ext_id, str):
                        ent = _make_entity(EntityKind.MITRE_ATTACK, ext_id)
                        if ent is not None:
                            out.append(ent)
    elif otype == "indicator":
        pattern = obj.get("pattern")
        if isinstance(pattern, str) and len(pattern) <= _MAX_PATTERN_LEN:
            for match in _PATTERN_EQ_RE.finditer(pattern):
                lhs = match.group(1).lower()
                raw_val = _unescape_stix_value(match.group(2))
                kind_map: dict[str, EntityKind] = {
                    "ipv4-addr:value": EntityKind.IPV4,
                    "ipv6-addr:value": EntityKind.IPV6,
                    "domain-name:value": EntityKind.DOMAIN,
                    "url:value": EntityKind.URL,
                    "email-addr:value": EntityKind.EMAIL,
                    "file:hashes.md5": EntityKind.MD5,
                    "file:hashes.'sha-1'": EntityKind.SHA1,
                    "file:hashes.'sha-256'": EntityKind.SHA256,
                }
                mapped = kind_map.get(lhs)
                if mapped is not None:
                    ent = _make_entity(mapped, raw_val)
                    if ent is not None:
                        out.append(ent)
    return out


def _parse_stix_bundle_for_case(
    case_id: str,
    artifact: Artifact,
    bundle: Mapping[str, Any],
) -> tuple[list[Entity], list[Edge], int]:
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise IngestionError("STIX file is not a valid STIX 2.1 bundle.")
    raw_objects = bundle["objects"]
    if len(raw_objects) > _MAX_STIX_OBJECTS:
        raise IngestionError(
            f"STIX bundle exceeds maximum object count ({_MAX_STIX_OBJECTS})."
        )

    entities_by_id: dict[str, Entity] = {}
    stix_id_to_entity_ids: dict[str, list[str]] = {}
    relationships: list[Mapping[str, Any]] = []

    for obj in raw_objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") == "relationship":
            relationships.append(obj)
            continue
        stix_id = str(obj.get("id") or "")
        extracted = _extract_entities_from_stix_object(case_id, obj)
        for ent in extracted:
            entities_by_id[ent.id] = ent
            if stix_id:
                stix_id_to_entity_ids.setdefault(stix_id, []).append(ent.id)

    edges_by_id: dict[str, Edge] = {}
    for rel in relationships:
        src_stix = str(rel.get("source_ref") or "")
        dst_stix = str(rel.get("target_ref") or "")
        rel_type = str(rel.get("relationship_type") or "related-to").strip().lower()
        src_eids = stix_id_to_entity_ids.get(src_stix, [])
        dst_eids = stix_id_to_entity_ids.get(dst_stix, [])
        raw_conf = rel.get("confidence")
        confidence = (
            max(0.0, min(1.0, float(raw_conf) / 100.0))
            if isinstance(raw_conf, (int, float))
            else 0.8
        )
        for src_id in src_eids:
            for dst_id in dst_eids:
                if src_id == dst_id:
                    continue
                edge_digest = sha256_tuple(
                    "stix_edge", case_id, artifact.sha256, src_id, rel_type, dst_id
                )
                edge_id = f"edg_{edge_digest[:32]}"
                edges_by_id[edge_id] = Edge(
                    id=edge_id,
                    case_id=case_id,
                    source_entity_id=src_id,
                    target_entity_id=dst_id,
                    relation_type=rel_type,
                    supporting_artifact_id=artifact.id,
                    confidence=confidence,
                )

    return list(entities_by_id.values()), list(edges_by_id.values()), len(raw_objects)


def import_stix_bundle(
    handle: CaseHandle,
    source: Path | BinaryIO,
    *,
    original_name: str | None = None,
    max_bytes: int | None = None,
    actor_id: str = "analyst",
) -> STIXImportResult:
    """Safely validate, archive, and idempotently import a STIX 2.1 bundle with edge provenance."""
    byte_limit = max_bytes if max_bytes is not None else handle.artifacts._max_artifact_bytes
    if isinstance(source, Path):
        ensure_safe_input_file(source)
        file_size = source.stat().st_size
        if file_size > byte_limit:
            raise ExportError(
                f"STIX bundle {source} ({file_size} bytes) exceeds size limit ({byte_limit})."
            )
        source_label = str(source)
        resolved_name = original_name or source.name
    else:
        source_label = original_name or "stix_bundle.json"
        resolved_name = source_label

    orig_limit = handle.artifacts._max_artifact_bytes
    if max_bytes is not None:
        handle.artifacts._max_artifact_bytes = byte_limit
    try:
        sealed = handle.artifacts.stage_and_seal(source, original_name=resolved_name)
    finally:
        handle.artifacts._max_artifact_bytes = orig_limit

    sealed_path = handle.case_dir / sealed.stored_relpath
    existing = handle.repo.get_artifact_by_sha256(handle.case.id, sealed.sha256)
    artifact = Artifact(
        id=existing.id if existing is not None else new_prefixed_id("art"),
        case_id=handle.case.id,
        sha256=sealed.sha256,
        original_name=sealed.original_name,
        stored_relpath=sealed.stored_relpath,
        size_bytes=sealed.size_bytes,
        source_tool="stix_import",
        tlp_level=handle.case.tlp_level,
        ingest_status=IngestStatus.PENDING,
        normalizer_version="stix_bundle:2.1",
        metadata={"artifact_role": "stix_bundle"},
    )
    artifact = handle.repo.upsert_artifact(artifact)

    try:
        raw_text = sealed_path.read_bytes().decode("utf-8")
        raw_bundle = json.loads(raw_text)
        if not isinstance(raw_bundle, dict):
            raise ExportError(f"STIX bundle must be a JSON object: {source_label}")
        entities, edges, objects_seen = _parse_stix_bundle_for_case(
            handle.case.id, artifact, raw_bundle
        )
        normalized = handle.repo.commit_artifact_normalization(
            handle.case.id,
            artifact.id,
            entities,
            edges,
            normalizer_version="stix_bundle:2.1",
        )
    except Exception as exc:
        handle.repo.update_artifact_status(
            artifact.id,
            IngestStatus.FAILED,
            normalizer_version="stix_bundle:2.1",
            metadata_patch={"ingest_error": str(exc)},
        )
        if isinstance(exc, (ExportError, IngestionError)):
            raise
        raise ExportError(f"Failed parsing STIX bundle {source_label}: {exc}") from exc

    handle.audit.append(
        handle.case.id,
        actor_id,
        "stix_imported",
        payload={
            "artifact_id": normalized.id,
            "artifact_sha256": normalized.sha256,
            "entities_imported": len(entities),
            "edges_imported": len(edges),
            "objects_seen": objects_seen,
        },
    )
    handle.manifest = load_case_manifest(handle.case_dir)

    return STIXImportResult(
        case_id=handle.case.id,
        artifact_id=normalized.id,
        artifact_sha256=normalized.sha256,
        entities_imported=len(entities),
        edges_imported=len(edges),
        objects_seen=objects_seen,
    )


def reindex_stix_artifact(
    handle: CaseHandle,
    artifact: Artifact,
    *,
    actor_id: str = "analyst",
) -> tuple[Artifact, int, int]:
    """Re-parse a sealed `stix_bundle:*` artifact during `IngestionService.reindex()`."""
    _ = actor_id
    sealed_path = handle.case_dir / artifact.stored_relpath
    try:
        raw_bundle = json.loads(sealed_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IngestionError(f"Failed re-parsing STIX artifact {artifact.id}: {exc}") from exc
    if not isinstance(raw_bundle, dict):
        raise IngestionError(f"STIX artifact {artifact.id} is not a JSON object.")
    entities, edges, _objects_seen = _parse_stix_bundle_for_case(
        handle.case.id, artifact, raw_bundle
    )
    normalized = handle.repo.commit_artifact_normalization(
        handle.case.id,
        artifact.id,
        entities,
        edges,
        normalizer_version=artifact.normalizer_version or "stix_bundle:2.1",
    )
    return normalized, len(entities), len(edges)
