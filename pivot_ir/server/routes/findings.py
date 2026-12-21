"""Findings, citations, confined `0o600` notes, and report/STIX/Timesketch export routes."""

from __future__ import annotations

import os
import stat
import tempfile
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Final, Literal

import anyio
from fastapi import APIRouter, Depends, Query
from fastapi.responses import FileResponse

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.errors import CaseIntegrityError, CaseNotFoundError, ExportError
from pivot_ir.core.models import (
    CitationTargetType,
    Finding,
    FindingCitation,
    FindingStatus,
    NoteReport,
    NoteReportKind,
)
from pivot_ir.core.sqlite_store import validate_confined_relpath
from pivot_ir.integrations.exporters import atomic_write_bytes
from pivot_ir.integrations.exporters.report import export_report
from pivot_ir.integrations.exporters.stix import export_stix_bundle
from pivot_ir.integrations.exporters.timesketch import export_timesketch
from pivot_ir.server.auth import ActorContext
from pivot_ir.server.dependencies import (
    ServerState,
    get_state,
    require_actor,
    sanitize_filename_only,
)
from pivot_ir.server.schemas import (
    AddCitationRequest,
    CreateFindingRequest,
    ExportRequest,
    ExportResponse,
    FindingDetailDTO,
    FindingStatusRequest,
    NoteContentResponse,
    UpdateFindingRequest,
    WriteNoteRequest,
)

router = APIRouter(prefix="/api/v1/cases/{case_id}", tags=["findings"])

_MAX_NOTE_BYTES: Final[int] = 1_048_576


def _fsync_dir(dir_path: Path) -> None:
    try:
        fd = os.open(dir_path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _finding_detail(state: ServerState, case_id: str, finding: Finding) -> FindingDetailDTO:
    entry = state.pool.get_entry(case_id)
    citations = entry.handle.repo.list_finding_citations(finding.id)
    entity_ids = entry.handle.repo.list_finding_entity_ids(finding.id)
    return FindingDetailDTO(finding=finding, citations=citations, entity_ids=entity_ids)


@router.get("/findings", response_model=list[FindingDetailDTO])
async def list_findings(
    case_id: str,
    status: FindingStatus | None = Query(default=None),  # noqa: B008
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> list[FindingDetailDTO]:
    """List findings with their citations and linked entity IDs."""
    state.permissions.authorize(actor, "finding:read", case_id=case_id)

    def _op() -> list[FindingDetailDTO]:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            rows = entry.handle.repo.list_findings(entry.case_id, status=status)
            return [_finding_detail(state, entry.case_id, f) for f in rows]

    return await anyio.to_thread.run_sync(_op)


@router.post("/findings", response_model=FindingDetailDTO, status_code=201)
async def create_finding(
    case_id: str,
    payload: CreateFindingRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> FindingDetailDTO:
    """Create a new `open` investigation finding."""
    state.permissions.authorize(actor, "finding:write", case_id=case_id)

    def _op() -> FindingDetailDTO:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            finding = entry.handle.repo.create_finding(
                Finding(
                    case_id=entry.case_id,
                    title=payload.title,
                    summary=payload.summary,
                    status=FindingStatus.OPEN,
                    confidence=payload.confidence,
                    mitre_techniques=payload.mitre_techniques,
                    supporting_queries=payload.supporting_queries,
                    created_by=actor.actor_id,
                )
            )
            for eid in payload.entity_ids:
                entry.handle.repo.link_finding_entity(finding.id, eid)
            entry.handle.audit.append(
                entry.case_id,
                actor.actor_id,
                "finding_created",
                payload={"finding_id": finding.id, "title": finding.title},
            )
            entry.handle.manifest = load_case_manifest(entry.handle.case_dir)
            detail = _finding_detail(state, entry.case_id, finding)
        state.broker.publish(
            entry.case_id,
            "finding_updated",
            {"finding_id": finding.id, "status": finding.status.value},
        )
        return detail

    return await anyio.to_thread.run_sync(_op)


@router.patch("/findings/{finding_id}", response_model=FindingDetailDTO)
async def update_finding(
    case_id: str,
    finding_id: str,
    payload: UpdateFindingRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> FindingDetailDTO:
    """Update editable finding metadata (never mutates `status`)."""
    state.permissions.authorize(actor, "finding:write", case_id=case_id)

    def _op() -> FindingDetailDTO:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            existing = entry.handle.repo.get_finding(finding_id)
            if existing is None or existing.case_id != entry.case_id:
                raise CaseNotFoundError(
                    f"Finding {finding_id!r} not found in case {entry.case_id!r}."
                )
            updated = entry.handle.repo.update_finding(
                finding_id,
                title=payload.title,
                summary=payload.summary,
                confidence=payload.confidence,
                mitre_techniques=payload.mitre_techniques,
                supporting_queries=payload.supporting_queries,
            )
            entry.handle.audit.append(
                entry.case_id,
                actor.actor_id,
                "finding_updated",
                payload={"finding_id": updated.id},
            )
            entry.handle.manifest = load_case_manifest(entry.handle.case_dir)
            detail = _finding_detail(state, entry.case_id, updated)
        state.broker.publish(
            entry.case_id,
            "finding_updated",
            {"finding_id": updated.id, "status": updated.status.value},
        )
        return detail

    return await anyio.to_thread.run_sync(_op)


@router.post("/findings/{finding_id}/status", response_model=FindingDetailDTO)
async def set_finding_status(
    case_id: str,
    finding_id: str,
    payload: FindingStatusRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> FindingDetailDTO:
    """Apply a non-confirm finding status transition (`confirmed` requires `/confirm`)."""
    state.permissions.authorize(actor, "finding:write", case_id=case_id)

    def _op() -> FindingDetailDTO:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            existing = entry.handle.repo.get_finding(finding_id)
            if existing is None or existing.case_id != entry.case_id:
                raise CaseNotFoundError(
                    f"Finding {finding_id!r} not found in case {entry.case_id!r}."
                )
            updated = entry.handle.repo.set_finding_status(finding_id, payload.status)
            entry.handle.audit.append(
                entry.case_id,
                actor.actor_id,
                "finding_status_updated",
                payload={"finding_id": updated.id, "status": updated.status.value},
            )
            entry.handle.manifest = load_case_manifest(entry.handle.case_dir)
            detail = _finding_detail(state, entry.case_id, updated)
        state.broker.publish(
            entry.case_id,
            "finding_updated",
            {"finding_id": updated.id, "status": updated.status.value},
        )
        return detail

    return await anyio.to_thread.run_sync(_op)


@router.post("/findings/{finding_id}/citations", response_model=FindingDetailDTO)
async def add_citation(
    case_id: str,
    finding_id: str,
    payload: AddCitationRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> FindingDetailDTO:
    """Attach an event or artifact citation to a finding."""
    state.permissions.authorize(actor, "finding:write", case_id=case_id)

    def _op() -> FindingDetailDTO:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            existing = entry.handle.repo.get_finding(finding_id)
            if existing is None or existing.case_id != entry.case_id:
                raise CaseNotFoundError(
                    f"Finding {finding_id!r} not found in case {entry.case_id!r}."
                )
            cit = FindingCitation(
                finding_id=finding_id,
                target_type=CitationTargetType(payload.target_type),
                target_id=payload.target_id,
                excerpt=payload.excerpt,
            )
            entry.handle.repo.add_finding_citation(cit)
            entry.handle.audit.append(
                entry.case_id,
                actor.actor_id,
                "finding_citation_added",
                payload={
                    "finding_id": finding_id,
                    "target_type": payload.target_type,
                    "target_id": payload.target_id,
                },
            )
            entry.handle.manifest = load_case_manifest(entry.handle.case_dir)
            detail = _finding_detail(state, entry.case_id, existing)
        return detail

    return await anyio.to_thread.run_sync(_op)


@router.post("/findings/{finding_id}/confirm", response_model=FindingDetailDTO)
async def confirm_finding(
    case_id: str,
    finding_id: str,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> FindingDetailDTO:
    """Confirm a finding only if it holds at least one store-verified citation (`409` if not)."""
    state.permissions.authorize(actor, "finding:confirm", case_id=case_id)

    def _op() -> FindingDetailDTO:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            existing = entry.handle.repo.get_finding(finding_id)
            if existing is None or existing.case_id != entry.case_id:
                raise CaseNotFoundError(
                    f"Finding {finding_id!r} not found in case {entry.case_id!r}."
                )
            confirmed = entry.handle.repo.confirm_finding(finding_id, entry.handle.timeline)
            entry.handle.audit.append(
                entry.case_id,
                actor.actor_id,
                "finding_confirmed",
                payload={"finding_id": confirmed.id},
            )
            entry.handle.manifest = load_case_manifest(entry.handle.case_dir)
            detail = _finding_detail(state, entry.case_id, confirmed)
        state.broker.publish(
            entry.case_id,
            "finding_updated",
            {"finding_id": confirmed.id, "status": confirmed.status.value},
        )
        return detail

    return await anyio.to_thread.run_sync(_op)


@router.get("/notes", response_model=list[NoteReport])
async def list_notes(
    case_id: str,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> list[NoteReport]:
    """List case notes and generated report records."""
    state.permissions.authorize(actor, "note:read", case_id=case_id)

    def _op() -> list[NoteReport]:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            return entry.handle.repo.list_notes_reports(entry.case_id)

    return await anyio.to_thread.run_sync(_op)


@router.get("/notes/{note_id}", response_model=NoteContentResponse)
async def get_note(
    case_id: str,
    note_id: str,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> NoteContentResponse:
    """Read a note or report file confined strictly inside `notes/` or `reports/`."""
    state.permissions.authorize(actor, "note:read", case_id=case_id)

    def _op() -> NoteContentResponse:
        entry = state.pool.get_entry(case_id)
        with entry.mutation_lock:
            note = entry.handle.repo.get_note_report(note_id)
            if note is None or note.case_id != entry.case_id:
                raise CaseNotFoundError(f"Note {note_id!r} not found in case {entry.case_id!r}.")
            prefix = "notes" if note.kind == NoteReportKind.NOTE else "reports"
            checked = validate_confined_relpath(
                note.relpath,
                allowed_prefixes=(prefix,),
                case_dir=entry.handle.case_dir,
            )
            target = entry.handle.case_dir / checked
            if not target.exists() or target.is_symlink() or not target.is_file():
                raise CaseNotFoundError(f"Note file missing on disk: {checked}")
            content = target.read_text(encoding="utf-8", errors="replace")
            return NoteContentResponse(note=note, content=content)

    return await anyio.to_thread.run_sync(_op)


def _write_note_impl(
    state: ServerState,
    case_id: str,
    payload: WriteNoteRequest,
    actor_id: str,
) -> NoteReport:
    raw_rel = payload.relpath.strip().replace("\\", "/")
    if "\x00" in raw_rel or raw_rel.startswith("/") or ".." in PurePosixPath(raw_rel).parts:
        raise CaseIntegrityError(f"Unsafe note relpath: {payload.relpath!r}")
    if not raw_rel.startswith("notes/"):
        raw_rel = f"notes/{raw_rel}"
    if not raw_rel.lower().endswith(".md"):
        raise CaseIntegrityError("Note relpath must end with '.md'.")

    content = payload.content.replace("\x00", "")
    encoded = content.encode("utf-8")
    if len(encoded) > _MAX_NOTE_BYTES:
        raise CaseIntegrityError(f"Note content exceeds {_MAX_NOTE_BYTES} bytes limit.")

    entry = state.pool.get_entry(case_id)
    with entry.mutation_lock:
        relpath = validate_confined_relpath(
            raw_rel,
            allowed_prefixes=("notes",),
            case_dir=entry.handle.case_dir,
        )
        target_path = entry.handle.case_dir / relpath
        posix = PurePosixPath(relpath)
        current_dir = entry.handle.case_dir
        for part in posix.parts[:-1]:
            current_dir = current_dir / part
            if current_dir.exists() or current_dir.is_symlink():
                st = os.lstat(current_dir)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    raise CaseIntegrityError(f"Unsafe parent directory: {current_dir}")
            else:
                current_dir.mkdir(mode=0o700, exist_ok=False)

        if target_path.exists() or target_path.is_symlink():
            st = os.lstat(target_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise CaseIntegrityError(f"Target note path is not a regular file: {relpath}")

        tmp_path = target_path.parent / f".{target_path.name}.tmp.{uuid.uuid4().hex}"
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(encoded)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target_path)
            _fsync_dir(target_path.parent)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

        existing_notes = entry.handle.repo.list_notes_reports(entry.case_id)
        existing_match = next((n for n in existing_notes if n.relpath == relpath), None)
        note_kwargs: dict[str, Any] = {
            "case_id": entry.case_id,
            "kind": NoteReportKind.NOTE,
            "title": payload.title or target_path.stem,
            "relpath": relpath,
            "created_by": actor_id,
        }
        if existing_match is not None:
            note_kwargs["id"] = existing_match.id
        note = entry.handle.repo.upsert_note_report(NoteReport(**note_kwargs))
        entry.handle.audit.append(
            entry.case_id,
            actor_id,
            "note_written",
            payload={"note_id": note.id, "relpath": relpath, "bytes": len(encoded)},
        )
        entry.handle.manifest = load_case_manifest(entry.handle.case_dir)
    state.broker.publish(
        entry.case_id,
        "note_written",
        {"note_id": note.id, "relpath": relpath},
    )
    return note


@router.put("/notes", response_model=NoteReport)
async def put_note(
    case_id: str,
    payload: WriteNoteRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> NoteReport:
    """Create or update a Markdown note atomically (`0o600`) under `notes/*.md`."""
    state.permissions.authorize(actor, "note:write", case_id=case_id)
    return await anyio.to_thread.run_sync(
        lambda: _write_note_impl(state, case_id, payload, actor.actor_id)
    )


@router.post("/notes", response_model=NoteReport)
async def post_note(
    case_id: str,
    payload: WriteNoteRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> NoteReport:
    """Alias for `PUT /notes` creating/updating a Markdown note atomically (`0o600`)."""
    state.permissions.authorize(actor, "note:write", case_id=case_id)
    return await anyio.to_thread.run_sync(
        lambda: _write_note_impl(state, case_id, payload, actor.actor_id)
    )


@router.post("/exports", response_model=ExportResponse)
async def create_export(
    case_id: str,
    payload: ExportRequest,
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> ExportResponse:
    """Compile MD/HTML/STIX/Timesketch exports confined to `reports/` (or inline for CLI)."""
    state.permissions.authorize(actor, "export:create", case_id=case_id)

    ext_map = {
        "md": "md",
        "html": "html",
        "stix": "json",
        "timesketch-csv": "csv",
        "timesketch-jsonl": "jsonl",
    }
    ext = ext_map[payload.format]
    safe_filename = (
        sanitize_filename_only(payload.filename)
        if payload.filename is not None
        else f"export_{payload.format.replace('-', '_')}_{case_id}.{ext}"
    )

    def _op() -> ExportResponse:
        entry = state.pool.get_entry(case_id)
        _ = atomic_write_bytes
        with entry.mutation_lock:
            if payload.persist_to_reports:
                target_path: Path = entry.handle.case_dir / "reports" / safe_filename
                tmp_ctx = None
            else:
                tmp_ctx = tempfile.TemporaryDirectory(prefix="pivot_export_")
                target_path = Path(tmp_ctx.name) / safe_filename

            try:
                if payload.format in {"md", "html"}:
                    rep_fmt: Literal["md", "html"] = "html" if payload.format == "html" else "md"
                    rep_res = export_report(
                        entry.handle,
                        fmt=rep_fmt,
                        output_path=target_path,
                        title=payload.title,
                        defang_iocs=payload.defang_iocs,
                        strict_citations=payload.strict_citations,
                        mitre_index=state.mitre_index,
                        actor_id=actor.actor_id,
                    )
                    content_out = (
                        target_path.read_text(encoding="utf-8")
                        if not payload.persist_to_reports
                        else None
                    )
                    res = ExportResponse(
                        case_id=entry.case_id,
                        format=payload.format,
                        relpath=rep_res.relpath,
                        filename=safe_filename,
                        size_bytes=rep_res.size_bytes,
                        content=content_out,
                        metadata=rep_res.model_dump(mode="json"),
                    )
                elif payload.format == "stix":
                    stix_res = export_stix_bundle(
                        entry.handle,
                        output_path=target_path,
                        mitre_index=state.mitre_index,
                        actor_id=actor.actor_id,
                    )
                    content_out = (
                        target_path.read_text(encoding="utf-8")
                        if not payload.persist_to_reports
                        else None
                    )
                    res = ExportResponse(
                        case_id=entry.case_id,
                        format=payload.format,
                        relpath=stix_res.relpath,
                        filename=safe_filename,
                        size_bytes=stix_res.size_bytes,
                        content=content_out,
                        metadata=stix_res.model_dump(mode="json"),
                    )
                else:
                    ts_fmt: Literal["jsonl", "csv"] = (
                        "csv" if payload.format == "timesketch-csv" else "jsonl"
                    )
                    ts_res = export_timesketch(
                        entry.handle,
                        output_path=target_path,
                        fmt=ts_fmt,
                        actor_id=actor.actor_id,
                    )
                    content_out = (
                        target_path.read_text(encoding="utf-8")
                        if not payload.persist_to_reports
                        else None
                    )
                    res = ExportResponse(
                        case_id=entry.case_id,
                        format=payload.format,
                        relpath=ts_res.relpath,
                        filename=safe_filename,
                        size_bytes=ts_res.size_bytes,
                        content=content_out,
                        metadata=ts_res.model_dump(mode="json"),
                    )
            finally:
                if tmp_ctx is not None:
                    tmp_ctx.cleanup()

        state.broker.publish(
            entry.case_id,
            "export_created",
            {"format": res.format, "relpath": res.relpath, "filename": res.filename},
        )
        return res

    return await anyio.to_thread.run_sync(_op)


@router.get("/exports/download")
async def download_export(
    case_id: str,
    relpath: str = Query(..., min_length=1, max_length=256),
    actor: ActorContext = Depends(require_actor),  # noqa: B008
    state: ServerState = Depends(get_state),  # noqa: B008
) -> FileResponse:
    """Download a report from `reports/` strictly as sandboxed `application/octet-stream`."""
    state.permissions.authorize(actor, "export:read", case_id=case_id)

    def _resolve() -> tuple[Path, str]:
        entry = state.pool.get_entry(case_id)
        try:
            checked = validate_confined_relpath(
                relpath,
                allowed_prefixes=("reports",),
                case_dir=entry.handle.case_dir,
            )
        except CaseIntegrityError as exc:
            raise ExportError(str(exc)) from exc
        target = entry.handle.case_dir / checked
        if not target.exists() and not target.is_symlink():
            raise CaseNotFoundError(f"Export not found: {checked}")
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ExportError(f"Refusing to serve unsafe export file: {checked}")
        return target, Path(checked).name

    target_path, dl_name = await anyio.to_thread.run_sync(_resolve)
    safe_dl = dl_name.replace('"', "").replace("\r", "").replace("\n", "")
    return FileResponse(
        path=target_path,
        media_type="application/octet-stream",
        filename=safe_dl,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_dl}"',
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "X-Content-Type-Options": "nosniff",
        },
    )
