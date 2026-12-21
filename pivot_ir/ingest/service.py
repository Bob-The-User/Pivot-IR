"""7-step crash-safe ingestion, deterministic reindex, and clock-skew service."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import BinaryIO

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.canonicalize import event_id
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.errors import CaseIntegrityError, IngestionError
from pivot_ir.core.models import (
    Artifact,
    Edge,
    Entity,
    Event,
    EventEntity,
    IngestResult,
    IngestStatus,
    ReindexResult,
    SkewUpdateResult,
    TLPLevel,
    new_prefixed_id,
    normalize_utc_datetime,
)
from pivot_ir.ingest.base import Normalizer, ParseContext
from pivot_ir.ingest.ioc import IOCExtractor
from pivot_ir.ingest.mapping_normalizer import (
    load_mapping_normalizer,
    load_mapping_normalizer_yaml,
)
from pivot_ir.ingest.registry import NormalizerRegistry, default_registry


def _sanitize_upload_name(raw_name: str | None) -> str:
    if not raw_name:
        return "upload.bin"
    cleaned = Path(raw_name.replace("\\", "/")).name
    cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20 and ord(ch) != 0x7F).strip()
    if not cleaned or cleaned in {".", ".."}:
        return "upload.bin"
    return cleaned[:255]


def _merge_entity(existing: Entity, incoming: Entity) -> Entity:
    first_seen = existing.first_seen
    if incoming.first_seen is not None:
        if first_seen is None:
            first_seen = incoming.first_seen
        else:
            first_seen = min(
                normalize_utc_datetime(first_seen),
                normalize_utc_datetime(incoming.first_seen),
            )
    last_seen = existing.last_seen
    if incoming.last_seen is not None:
        if last_seen is None:
            last_seen = incoming.last_seen
        else:
            last_seen = max(
                normalize_utc_datetime(last_seen),
                normalize_utc_datetime(incoming.last_seen),
            )
    return existing.model_copy(
        update={
            "first_seen": first_seen,
            "last_seen": last_seen,
            "display_value": existing.display_value or incoming.display_value,
        }
    )


class IngestionService:
    """Orchestrates deterministic 7-step artifact ingestion, reindex, and clock skew."""

    def __init__(
        self,
        *,
        registry: NormalizerRegistry | None = None,
        ioc_extractor: IOCExtractor | None = None,
    ) -> None:
        self._registry = registry or default_registry()
        self._extractor = ioc_extractor or IOCExtractor()

    @property
    def registry(self) -> NormalizerRegistry:
        """Return the configured `NormalizerRegistry`."""
        return self._registry

    def _resolve_normalizer(
        self,
        path: Path,
        *,
        original_name: str,
        format_name: str | None = None,
        mapping_path: Path | None = None,
        mapping_yaml: str | None = None,
        fallback_norm_name: str | None = None,
    ) -> Normalizer:
        modes = sum(
            1 for opt in (format_name, mapping_path, mapping_yaml) if opt is not None
        )
        if modes > 1:
            raise IngestionError(
                "Specify at most one of format_name, mapping_path, or mapping_yaml."
            )
        if mapping_yaml is not None:
            return load_mapping_normalizer_yaml(mapping_yaml)
        if mapping_path is not None:
            return load_mapping_normalizer(mapping_path)
        if format_name is not None:
            return self._registry.get(format_name)
        if fallback_norm_name:
            try:
                return self._registry.get(fallback_norm_name)
            except IngestionError:
                pass
        return self._registry.detect(path, original_name=original_name)

    def _run_normalization_pipeline(
        self,
        handle: CaseHandle,
        artifact: Artifact,
        normalizer: Normalizer,
        *,
        assumed_tz: str,
        actor_id: str,
    ) -> tuple[Artifact, int, int, int]:
        """Execute Steps 3–5 for a sealed artifact and return `(artifact, ev, ent, edg)`."""
        case_id = handle.case.id
        norm_ver = f"{normalizer.name}:{normalizer.version}"
        pending_art = artifact.model_copy(
            update={
                "ingest_status": IngestStatus.PENDING,
                "normalizer_version": norm_ver,
            }
        )
        pending_art = handle.repo.upsert_artifact(pending_art)

        sealed_path = handle.case_dir / pending_art.stored_relpath
        context = ParseContext(
            case_id=case_id,
            artifact_id=pending_art.id,
            artifact_sha256=pending_art.sha256,
            original_name=pending_art.original_name,
            assumed_tz=assumed_tz,
        )

        events: list[Event] = []
        event_entities: list[EventEntity] = []
        merged_entities: dict[str, Entity] = {}
        deduped_edges: dict[str, Edge] = {}
        offset_counts: Counter[tuple[str, str]] = Counter()

        try:
            for record in normalizer.parse(sealed_path, context=context):
                key = (record.source_type, record.raw_offset)
                seen = offset_counts[key]
                offset_counts[key] = seen + 1
                disambiguated_offset = (
                    record.raw_offset if seen == 0 else f"{record.raw_offset}#dup{seen}"
                )
                ev_id = event_id(
                    case_id,
                    pending_art.sha256,
                    record.source_type,
                    disambiguated_offset,
                )
                events.append(
                    Event(
                        event_id=ev_id,
                        case_id=case_id,
                        timestamp_utc=record.timestamp_utc,
                        timestamp_raw=record.timestamp_raw,
                        tz_assumed=record.tz_assumed,
                        source_type=record.source_type,
                        event_category=record.event_category,
                        action=record.action,
                        summary=record.summary,
                        severity=record.severity,
                        host=record.host,
                        user_name=record.user_name,
                        process_name=record.process_name,
                        src_ip=record.src_ip,
                        dst_ip=record.dst_ip,
                        artifact_id=pending_art.id,
                        raw_offset=disambiguated_offset,
                        normalized_json=record.normalized_json,
                        raw_preview=record.raw_preview,
                    )
                )
                delta = self._extractor.extract_from_record(
                    case_id=case_id,
                    artifact_id=pending_art.id,
                    ev_id=ev_id,
                    record=record,
                )
                event_entities.extend(delta.event_entities)
                for ent in delta.entities:
                    if ent.id in merged_entities:
                        merged_entities[ent.id] = _merge_entity(merged_entities[ent.id], ent)
                    else:
                        merged_entities[ent.id] = ent
                for edge in delta.edges:
                    if edge.id not in deduped_edges:
                        deduped_edges[edge.id] = edge

            events_inserted = handle.timeline.replace_artifact_events(
                pending_art.id,
                events,
                event_entities,
                clock_skew_ms=pending_art.clock_skew_ms,
            )
            normalized_art = handle.repo.commit_artifact_normalization(
                case_id,
                pending_art.id,
                list(merged_entities.values()),
                list(deduped_edges.values()),
                normalizer_version=norm_ver,
            )
        except Exception as exc:
            handle.repo.update_artifact_status(
                pending_art.id,
                IngestStatus.FAILED,
                normalizer_version=norm_ver,
                metadata_patch={"ingest_error": str(exc)},
            )
            handle.audit.append(
                case_id,
                actor_id,
                "artifact_ingest_failed",
                payload={
                    "artifact_id": pending_art.id,
                    "sha256": pending_art.sha256,
                    "normalizer": norm_ver,
                    "error": str(exc),
                },
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            if isinstance(exc, IngestionError):
                raise
            raise IngestionError(f"Failed ingesting artifact {pending_art.id}: {exc}") from exc

        return (
            normalized_art,
            events_inserted,
            len(merged_entities),
            len(deduped_edges),
        )

    def _ingest_sealed(
        self,
        handle: CaseHandle,
        sealed: object,
        *,
        format_name: str | None = None,
        mapping_path: Path | None = None,
        mapping_yaml: str | None = None,
        assumed_tz: str = "UTC",
        clock_skew_ms: int = 0,
        tlp_level: TLPLevel | None = None,
        source_tool: str = "",
        force: bool = False,
        actor_id: str = "analyst",
    ) -> IngestResult:
        from pivot_ir.core.models import SealedArtifact

        assert isinstance(sealed, SealedArtifact)  # noqa: S101
        case_id = handle.case.id
        existing = handle.repo.get_artifact_by_sha256(case_id, sealed.sha256)
        if (
            existing is not None
            and existing.ingest_status == IngestStatus.NORMALIZED
            and not force
        ):
            norm_name = (
                existing.normalizer_version.split(":", 1)[0]
                if existing.normalizer_version
                else "unknown"
            )
            return IngestResult(
                case_id=case_id,
                artifact=existing,
                normalizer_name=norm_name,
                normalizer_version=existing.normalizer_version,
                events_inserted=0,
                entities_extracted=0,
                edges_created=0,
                deduplicated=True,
            )

        effective_tlp = tlp_level or handle.case.tlp_level
        artifact = Artifact(
            id=existing.id if existing is not None else new_prefixed_id("art"),
            case_id=case_id,
            sha256=sealed.sha256,
            original_name=sealed.original_name,
            stored_relpath=sealed.stored_relpath,
            size_bytes=sealed.size_bytes,
            source_tool=source_tool or (existing.source_tool if existing else ""),
            tlp_level=effective_tlp,
            ingest_status=IngestStatus.PENDING,
            normalizer_version="",
            clock_skew_ms=clock_skew_ms,
            metadata=dict(existing.metadata) if existing else {},
            external_refs=dict(existing.external_refs) if existing else {},
        )
        # Register PENDING early so Step-2 detection failures (e.g. 4-layer archive bombs)
        # are still tracked as FAILED in SQLite and audit_log.
        artifact = handle.repo.upsert_artifact(artifact)
        sealed_path = handle.case_dir / artifact.stored_relpath

        # Step 2: Resolve normalizer
        try:
            normalizer = self._resolve_normalizer(
                sealed_path,
                original_name=artifact.original_name,
                format_name=format_name,
                mapping_path=mapping_path,
                mapping_yaml=mapping_yaml,
            )
        except Exception as exc:
            handle.repo.update_artifact_status(
                artifact.id,
                IngestStatus.FAILED,
                metadata_patch={"ingest_error": str(exc)},
            )
            handle.audit.append(
                case_id,
                actor_id,
                "artifact_ingest_failed",
                payload={
                    "artifact_id": artifact.id,
                    "sha256": artifact.sha256,
                    "error": str(exc),
                },
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            if isinstance(exc, IngestionError):
                raise
            raise IngestionError(f"Normalizer resolution failed: {exc}") from exc

        # Steps 3–5
        normalized_art, events_inserted, entities_extracted, edges_created = (
            self._run_normalization_pipeline(
                handle,
                artifact,
                normalizer,
                assumed_tz=assumed_tz,
                actor_id=actor_id,
            )
        )

        # Step 6: Cross-store finding citation integrity check
        broken = handle.repo.verify_finding_citations(case_id, handle.timeline)
        if broken:
            handle.audit.append(
                case_id,
                actor_id,
                "finding_citations_broken",
                payload={"finding_ids": broken, "artifact_id": normalized_art.id},
            )

        # Step 7: Audit & head anchor
        handle.audit.append(
            case_id,
            actor_id,
            "artifact_ingested",
            payload={
                "artifact_id": normalized_art.id,
                "sha256": normalized_art.sha256,
                "normalizer": normalized_art.normalizer_version,
                "events_inserted": events_inserted,
                "entities_extracted": entities_extracted,
                "edges_created": edges_created,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)

        return IngestResult(
            case_id=case_id,
            artifact=normalized_art,
            normalizer_name=normalizer.name,
            normalizer_version=normalized_art.normalizer_version,
            events_inserted=events_inserted,
            entities_extracted=entities_extracted,
            edges_created=edges_created,
            deduplicated=False,
            broken_finding_ids=broken,
        )

    def ingest_file(
        self,
        handle: CaseHandle,
        source_path: Path,
        *,
        format_name: str | None = None,
        mapping_path: Path | None = None,
        mapping_yaml: str | None = None,
        assumed_tz: str = "UTC",
        clock_skew_ms: int = 0,
        tlp_level: TLPLevel | None = None,
        source_tool: str = "",
        force: bool = False,
        actor_id: str = "analyst",
    ) -> IngestResult:
        """Execute the 7-step crash-safe ingestion pipeline on `source_path`."""
        sealed = handle.artifacts.stage_and_seal(source_path)
        return self._ingest_sealed(
            handle,
            sealed,
            format_name=format_name,
            mapping_path=mapping_path,
            mapping_yaml=mapping_yaml,
            assumed_tz=assumed_tz,
            clock_skew_ms=clock_skew_ms,
            tlp_level=tlp_level,
            source_tool=source_tool,
            force=force,
            actor_id=actor_id,
        )

    def ingest_stream(
        self,
        handle: CaseHandle,
        stream: BinaryIO,
        *,
        original_name: str,
        format_name: str | None = None,
        mapping_path: Path | None = None,
        mapping_yaml: str | None = None,
        assumed_tz: str = "UTC",
        clock_skew_ms: int = 0,
        tlp_level: TLPLevel | None = None,
        source_tool: str = "",
        force: bool = False,
        actor_id: str = "analyst",
    ) -> IngestResult:
        """Stream an uploaded artifact directly through the 7-step ingestion pipeline."""
        safe_name = _sanitize_upload_name(original_name)
        sealed = handle.artifacts.stage_and_seal(stream, original_name=safe_name)
        return self._ingest_sealed(
            handle,
            sealed,
            format_name=format_name,
            mapping_path=mapping_path,
            mapping_yaml=mapping_yaml,
            assumed_tz=assumed_tz,
            clock_skew_ms=clock_skew_ms,
            tlp_level=tlp_level,
            source_tool=source_tool,
            force=force,
            actor_id=actor_id,
        )

    def reindex(
        self,
        handle: CaseHandle,
        *,
        artifact_id: str | None = None,
        format_name: str | None = None,
        mapping_path: Path | None = None,
        mapping_yaml: str | None = None,
        assumed_tz: str = "UTC",
        actor_id: str = "analyst",
    ) -> ReindexResult:
        """Deterministically reindex one or all sealed artifacts in a case."""
        case_id = handle.case.id
        modes = sum(
            1 for opt in (format_name, mapping_path, mapping_yaml) if opt is not None
        )
        if modes > 1:
            raise IngestionError(
                "Specify at most one of format_name, mapping_path, or mapping_yaml."
            )

        if artifact_id is not None:
            target = handle.repo.get_artifact(artifact_id)
            if target is None or target.case_id != case_id:
                raise CaseIntegrityError(
                    f"Artifact {artifact_id!r} not found in case {case_id!r}."
                )
            targets = [target]
        else:
            targets = handle.repo.list_artifacts(case_id)

        if mapping_yaml is not None:
            preloaded_mapping: Normalizer | None = load_mapping_normalizer_yaml(mapping_yaml)
        elif mapping_path is not None:
            preloaded_mapping = load_mapping_normalizer(mapping_path)
        else:
            preloaded_mapping = None

        results: list[IngestResult] = []
        processed = 0
        failed = 0
        total_events = 0
        total_entities = 0
        total_edges = 0

        for art in targets:
            # Skip raw non-timeline OSINT / MCP JSON sidecar blobs during full-case reindex.
            if (
                artifact_id is None
                and format_name is None
                and mapping_path is None
                and mapping_yaml is None
                and art.metadata.get("artifact_role") in {"osint_response", "mcp_raw_output"}
            ):
                continue

            if not handle.artifacts.verify_artifact_file(art.stored_relpath, art.sha256):
                raise CaseIntegrityError(
                    f"Sealed artifact file missing or tampered: {art.id} ({art.stored_relpath})"
                )
            sealed_path = handle.case_dir / art.stored_relpath

            # Preserve provenance-backed STIX 2.1 bundle entities and edges during reindex.
            if (
                format_name is None
                and mapping_path is None
                and art.normalizer_version.startswith("stix_bundle:")
            ):
                from pivot_ir.integrations.exporters.stix import reindex_stix_artifact

                try:
                    norm_art, ent_cnt, edg_cnt = reindex_stix_artifact(
                        handle,
                        art,
                        actor_id=actor_id,
                    )
                except IngestionError:
                    failed += 1
                    if artifact_id is not None:
                        raise
                    continue
                processed += 1
                total_entities += ent_cnt
                total_edges += edg_cnt
                results.append(
                    IngestResult(
                        case_id=case_id,
                        artifact=norm_art,
                        normalizer_name="stix_bundle",
                        normalizer_version=norm_art.normalizer_version,
                        events_inserted=0,
                        entities_extracted=ent_cnt,
                        edges_created=edg_cnt,
                        deduplicated=False,
                    )
                )
                continue

            fallback_norm = (
                art.normalizer_version.split(":", 1)[0]
                if art.normalizer_version
                else None
            )
            if preloaded_mapping is not None:
                norm: Normalizer = preloaded_mapping
            else:
                norm = self._resolve_normalizer(
                    sealed_path,
                    original_name=art.original_name,
                    format_name=format_name,
                    fallback_norm_name=fallback_norm if format_name is None else None,
                )

            try:
                norm_art, ev_cnt, ent_cnt, edg_cnt = self._run_normalization_pipeline(
                    handle,
                    art,
                    norm,
                    assumed_tz=assumed_tz,
                    actor_id=actor_id,
                )
            except IngestionError:
                failed += 1
                if artifact_id is not None:
                    raise
                continue

            processed += 1
            total_events += ev_cnt
            total_entities += ent_cnt
            total_edges += edg_cnt
            results.append(
                IngestResult(
                    case_id=case_id,
                    artifact=norm_art,
                    normalizer_name=norm.name,
                    normalizer_version=norm_art.normalizer_version,
                    events_inserted=ev_cnt,
                    entities_extracted=ent_cnt,
                    edges_created=edg_cnt,
                    deduplicated=False,
                )
            )

        broken = handle.repo.verify_finding_citations(case_id, handle.timeline)
        if broken:
            handle.audit.append(
                case_id,
                actor_id,
                "finding_citations_broken",
                payload={"finding_ids": broken, "artifact_id": artifact_id},
            )

        handle.audit.append(
            case_id,
            actor_id,
            "artifact_reindexed",
            payload={
                "artifact_id": artifact_id,
                "artifacts_processed": processed,
                "artifacts_failed": failed,
                "events_inserted": total_events,
                "entities_extracted": total_entities,
                "edges_created": total_edges,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)

        return ReindexResult(
            case_id=case_id,
            artifacts_processed=processed,
            artifacts_failed=failed,
            events_inserted=total_events,
            entities_extracted=total_entities,
            edges_created=total_edges,
            broken_finding_ids=broken,
            results=results,
        )

    def set_artifact_skew(
        self,
        handle: CaseHandle,
        artifact_id: str,
        clock_skew_ms: int,
        *,
        actor_id: str = "analyst",
    ) -> SkewUpdateResult:
        """Apply non-destructive `clock_skew_ms` adjustment across SQLite and DuckDB."""
        case_id = handle.case.id
        art = handle.repo.get_artifact(artifact_id)
        if art is None or art.case_id != case_id:
            raise CaseIntegrityError(
                f"Artifact {artifact_id!r} not found in case {case_id!r}."
            )
        old_skew = art.clock_skew_ms
        handle.repo.update_artifact_skew(artifact_id, clock_skew_ms)
        handle.timeline.set_artifact_skew(artifact_id, clock_skew_ms)
        handle.audit.append(
            case_id,
            actor_id,
            "artifact_skew_updated",
            payload={
                "artifact_id": artifact_id,
                "old_clock_skew_ms": old_skew,
                "new_clock_skew_ms": clock_skew_ms,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)
        return SkewUpdateResult(
            case_id=case_id,
            artifact_id=artifact_id,
            old_clock_skew_ms=old_skew,
            new_clock_skew_ms=clock_skew_ms,
        )
