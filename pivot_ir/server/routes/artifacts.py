"""Artifact listing, streaming multipart ingestion, preview, and reindex routes."""

from __future__ import annotations

import os
import stat
from typing import Literal

import anyio
from fastapi import APIRouter, Depends, File, Form, Query, UploadFile

from pivot_ir.core.errors import ArtifactError, CaseIntegrityError, CaseNotFoundError
from pivot_ir.core.models import IngestResult, ReindexResult, TLPLevel
from pivot_ir.integrations.exporters.stix import STIXImportResult, import_stix_bundle
from pivot_ir.integrations.exporters.timesketch import import_timesketch as _import_timesketch
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import ServerState, get_state, require_actor
from pivot_ir.server.schemas import (
    ArtifactListResponse,
    ArtifactPreviewResponse,
    ReindexRequest,
)

router = APIRouter(prefix="/api/v1/cases/{case_id}", tags=["artifacts"])


@router.get("/artifacts", response_model=ArtifactListResponse)
async def list_artifacts(
    case_id: str,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> ArtifactListResponse:
    """List all archived artifacts for `case_id`."""
    state.permissions.authorize(actor, "artifact:read", case_id=case_id)

    def _op() -> ArtifactListResponse:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            arts = entry.handle.repo.list_artifacts(entry.case_id)
        return ArtifactListResponse(case_id=entry.case_id, artifacts=arts)

    return await anyio.to_thread.run_sync(_op)


@router.post("/artifacts", response_model=IngestResult)
async def upload_artifact(
    case_id: str,
    file: UploadFile = File(...),  # noqa: B008
    format_name: str | None = Form(default=None),
    mapping_yaml: str | None = Form(default=None),
    assumed_tz: str = Form(default="UTC"),
    clock_skew_ms: int = Form(default=0),
    tlp_level: str | None = Form(default=None),
    source_tool: str = Form(default=""),
    force: bool = Form(default=False),
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> IngestResult:
    """Stream an uploaded artifact directly through the 7-step ingestion pipeline."""
    state.permissions.authorize(actor, "artifact:ingest", case_id=case_id)
    parsed_tlp = TLPLevel(tlp_level.upper()) if tlp_level else None

    def _op() -> IngestResult:
        entry = state.pool.get_entry(case_id)
        max_bytes = state.max_upload_bytes
        with entry.mutation_lock:
            prev_max = entry.handle.artifacts._max_artifact_bytes
            entry.handle.artifacts._max_artifact_bytes = max_bytes
            try:
                file.file.seek(0)
                result = state.ingestion.ingest_stream(
                    entry.handle,
                    file.file,
                    original_name=file.filename or "upload.bin",
                    format_name=format_name or None,
                    mapping_yaml=mapping_yaml or None,
                    assumed_tz=assumed_tz,
                    clock_skew_ms=clock_skew_ms,
                    tlp_level=parsed_tlp,
                    source_tool=source_tool,
                    force=force,
                    actor_id=actor.actor_id,
                )
            finally:
                entry.handle.artifacts._max_artifact_bytes = prev_max
        state.broker.publish(
            entry.case_id,
            "artifact_ingested",
            {
                "artifact_id": result.artifact.id,
                "sha256": result.artifact.sha256,
                "events_inserted": result.events_inserted,
                "entities_extracted": result.entities_extracted,
                "deduplicated": result.deduplicated,
            },
        )
        return result

    return await anyio.to_thread.run_sync(_op)


@router.get("/artifacts/{artifact_id}/preview", response_model=ArtifactPreviewResponse)
async def preview_artifact(
    case_id: str,
    artifact_id: str,
    offset: int = Query(default=0, ge=0),
    max_bytes: int = Query(default=16384, ge=1, le=65536),
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> ArtifactPreviewResponse:
    """Verify SHA-256 integrity and return a bounded UTF-8 slice of a sealed artifact."""
    state.permissions.authorize(actor, "artifact:read", case_id=case_id)

    def _op() -> ArtifactPreviewResponse:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            art = entry.handle.repo.get_artifact(artifact_id)
            if art is None or art.case_id != entry.case_id:
                raise CaseNotFoundError(
                    f"Artifact {artifact_id!r} not found in case {entry.case_id!r}."
                )
            if not entry.handle.artifacts.verify_artifact_file(art.stored_relpath, art.sha256):
                raise CaseIntegrityError(
                    f"Artifact integrity check failed for {artifact_id!r}."
                )
            sealed_path = entry.handle.case_dir / art.stored_relpath
            st = os.lstat(sealed_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ArtifactError(f"Sealed artifact path is unsafe: {art.stored_relpath}")
            with sealed_path.open("rb") as fh:
                fh.seek(offset)
                raw_chunk = fh.read(max_bytes + 1)
            truncated = len(raw_chunk) > max_bytes
            chunk = raw_chunk[:max_bytes]
            text = chunk.decode("utf-8", errors="replace").replace("\x00", "")
            return ArtifactPreviewResponse(
                artifact_id=art.id,
                sha256=art.sha256,
                original_name=art.original_name,
                offset=offset,
                max_bytes=max_bytes,
                total_size_bytes=st.st_size,
                truncated=truncated,
                content=text,
            )

    return await anyio.to_thread.run_sync(_op)


@router.post("/reindex", response_model=ReindexResult)
async def reindex_case(
    case_id: str,
    payload: ReindexRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> ReindexResult:
    """Deterministically reindex one or all sealed artifacts in `case_id`."""
    state.permissions.authorize(actor, "artifact:reindex", case_id=case_id)

    def _op() -> ReindexResult:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            result = state.ingestion.reindex(
                entry.handle,
                artifact_id=payload.artifact_id,
                format_name=payload.format_name,
                mapping_yaml=payload.mapping_yaml,
                assumed_tz=payload.assumed_tz,
                actor_id=actor.actor_id,
            )
        state.broker.publish(
            entry.case_id,
            "artifact_reindexed",
            {
                "artifacts_processed": result.artifacts_processed,
                "events_inserted": result.events_inserted,
                "broken_finding_ids": result.broken_finding_ids,
            },
        )
        return result

    return await anyio.to_thread.run_sync(_op)


@router.post("/imports", response_model=STIXImportResult | IngestResult)
async def import_bundle(
    case_id: str,
    file: UploadFile = File(...),  # noqa: B008
    format: Literal["stix", "timesketch"] = Form(...),
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> STIXImportResult | IngestResult:
    """Stream-import a STIX 2.1 bundle or Timesketch CSV/JSONL into `case_id`."""
    state.permissions.authorize(actor, "artifact:import", case_id=case_id)

    def _op() -> STIXImportResult | IngestResult:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            file.file.seek(0)
            if format == "stix":
                stix_res = import_stix_bundle(
                    entry.handle,
                    file.file,
                    original_name=file.filename or "stix_bundle.json",
                    max_bytes=state.max_upload_bytes,
                    actor_id=actor.actor_id,
                )
                state.broker.publish(
                    entry.case_id,
                    "stix_imported",
                    {
                        "artifact_id": stix_res.artifact_id,
                        "entities_imported": stix_res.entities_imported,
                        "edges_imported": stix_res.edges_imported,
                    },
                )
                return stix_res
            # Timesketch stream import directly via IngestionService
            _ = _import_timesketch
            ts_res = state.ingestion.ingest_stream(
                entry.handle,
                file.file,
                original_name=file.filename or "timesketch.jsonl",
                format_name="timesketch",
                source_tool="timesketch_import",
                actor_id=actor.actor_id,
            )
            state.broker.publish(
                entry.case_id,
                "timesketch_imported",
                {
                    "artifact_id": ts_res.artifact.id,
                    "events_inserted": ts_res.events_inserted,
                },
            )
            return ts_res

    return await anyio.to_thread.run_sync(_op)
