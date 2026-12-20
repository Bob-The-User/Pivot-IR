"""Atomic SHA-256-pinned `ProposalPromoter` with mandatory fresh re-validation."""

from __future__ import annotations

import difflib
import os
import re
import stat
import uuid
from pathlib import Path
from typing import Final

import yaml

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import CrystallizationError, PackError
from pivot_ir.core.models import (
    Proposal,
    ProposalKind,
    ProposalStatus,
    StrictModel,
    utc_now,
)
from pivot_ir.crystallize.validator import (
    DefaultProposalValidator,
    ProposalValidationReport,
    ProposalValidator,
)
from pivot_ir.packs.loader import (
    PackLoader,
    _assert_not_untrusted_case_dir,
    compute_pack_files_manifest,
    verify_pack_manifest,
)
from pivot_ir.packs.schemas import PackManifest

_PACK_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_KIND_TO_SUBDIR: Final[dict[ProposalKind, str]] = {
    ProposalKind.SQL_HUNT: "hunts",
    ProposalKind.YAML_PIPELINE: "pipelines",
    ProposalKind.CLI_WRAPPER: "wrappers",
    ProposalKind.MAPPING_NORMALIZER: "normalizers",
}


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


def _atomic_write_text(path: Path, text: str) -> None:
    if path.exists() or path.is_symlink():
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise CrystallizationError(f"Refusing to overwrite non-regular/symlink path: {path}")
    tmp_path = path.parent / f".{path.name}.tmp.{uuid.uuid4().hex}"
    data = text.encode("utf-8")
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
        _fsync_dir(path.parent)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _ensure_safe_dir(path: Path) -> None:
    if path.exists() or path.is_symlink():
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise CrystallizationError(
                f"Pack path must be a regular non-symlink directory: {path}"
            )
    else:
        path.mkdir(parents=True, mode=0o755, exist_ok=True)


class ProposalDiff(StrictModel):
    """Unified diff preview and live validation report for a quarantined proposal."""

    proposal_id: str
    target_pack_name: str
    target_relpath: str
    existing_content: str
    proposed_content: str
    unified_diff: str
    validation_report: ProposalValidationReport


class PromotionResult(StrictModel):
    """Outcome of promoting a freshly validated proposal into a pinned user Pack."""

    proposal: Proposal
    pack_name: str
    pack_dir: Path
    written_relpath: str
    pack_hash: str
    validation_report: ProposalValidationReport


class ProposalPromoter:
    """Safely diffs, rejects, and promotes proposals into SHA-256-pinned user Packs."""

    def __init__(
        self,
        config: GlobalConfig,
        *,
        validator: ProposalValidator | None = None,
    ) -> None:
        self._config = config
        self._validator = validator

    def _build_fresh_validator(self) -> ProposalValidator:
        if self._validator is not None:
            return self._validator
        registry = PackLoader(self._config).load()
        return DefaultProposalValidator(registry=registry, config=self._config)

    def _validate_target_pack_name(self, target_pack_name: str) -> None:
        if not _PACK_NAME_RE.fullmatch(target_pack_name):
            raise CrystallizationError(
                f"Invalid target pack name {target_pack_name!r}; "
                "expected ^[a-z0-9][a-z0-9_-]{0,63}$."
            )
        if target_pack_name == "core":
            raise CrystallizationError(
                "Refusing to promote proposals into reserved built-in pack 'core'."
            )

    def _resolve_target_relpath(self, proposal: Proposal) -> str:
        subdir = _KIND_TO_SUBDIR.get(proposal.kind)
        if subdir is None:
            raise CrystallizationError(
                f"Proposal kind {proposal.kind.value!r} cannot be promoted into a pack."
            )
        return f"{subdir}/{proposal.name}.yaml"

    def diff(
        self,
        handle: CaseHandle,
        proposal_id: str,
        *,
        target_pack_name: str = "crystallized",
    ) -> ProposalDiff:
        """Compute a unified diff and fresh validation report without writing pack files."""
        self._validate_target_pack_name(target_pack_name)
        proposal = handle.repo.get_proposal(proposal_id)
        if proposal is None or proposal.case_id != handle.case.id:
            raise CrystallizationError(
                f"Proposal {proposal_id!r} not found in case {handle.case.id!r}."
            )
        report = self._build_fresh_validator().validate(proposal)
        subdir = _KIND_TO_SUBDIR.get(proposal.kind, "unsupported")
        relpath = f"{subdir}/{proposal.name}.yaml"
        target_path = self._config.config_dir / "packs" / target_pack_name / relpath
        existing_content = ""
        if target_path.exists() and not target_path.is_symlink() and target_path.is_file():
            existing_content = target_path.read_text(encoding="utf-8", errors="replace")

        diff_lines = difflib.unified_diff(
            existing_content.splitlines(keepends=True),
            proposal.content_yaml.splitlines(keepends=True),
            fromfile=f"a/{target_pack_name}/{relpath}",
            tofile=f"b/{target_pack_name}/{relpath}",
        )
        return ProposalDiff(
            proposal_id=proposal.id,
            target_pack_name=target_pack_name,
            target_relpath=relpath,
            existing_content=existing_content,
            proposed_content=proposal.content_yaml,
            unified_diff="".join(diff_lines),
            validation_report=report,
        )

    def reject(
        self,
        handle: CaseHandle,
        proposal_id: str,
        *,
        decided_by: str = "analyst",
        reason: str = "",
    ) -> Proposal:
        """Reject a quarantined proposal and log the decision in `audit_log`."""
        proposal = handle.repo.get_proposal(proposal_id)
        if proposal is None or proposal.case_id != handle.case.id:
            raise CrystallizationError(
                f"Proposal {proposal_id!r} not found in case {handle.case.id!r}."
            )
        if proposal.status == ProposalStatus.PROMOTED:
            raise CrystallizationError(f"Proposal {proposal.id} is already promoted.")
        updated = handle.repo.update_proposal(
            proposal.id,
            status=ProposalStatus.REJECTED,
            decided_by=decided_by,
            decided_at=utc_now(),
        )
        handle.audit.append(
            handle.case.id,
            decided_by,
            "proposal_rejected",
            payload={
                "proposal_id": updated.id,
                "kind": updated.kind.value,
                "name": updated.name,
                "reason": reason,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)
        return updated

    def promote(
        self,
        handle: CaseHandle,
        proposal_id: str,
        *,
        target_pack_name: str = "crystallized",
        decided_by: str = "analyst",
    ) -> PromotionResult:
        """Unconditionally re-validate and atomically promote a proposal into a pinned Pack."""
        # Gate 1: Target pack name guard
        self._validate_target_pack_name(target_pack_name)

        # Gate 2: Load proposal and enforce lifecycle eligibility
        proposal = handle.repo.get_proposal(proposal_id)
        if proposal is None or proposal.case_id != handle.case.id:
            raise CrystallizationError(
                f"Proposal {proposal_id!r} not found in case {handle.case.id!r}."
            )
        if proposal.status in {ProposalStatus.PROMOTED, ProposalStatus.REJECTED}:
            raise CrystallizationError(
                f"Proposal {proposal.id} cannot be promoted from status {proposal.status.value!r}."
            )

        # Gate 3: MANDATORY fresh re-validation on raw content_yaml (never trust cached status!)
        report = self._build_fresh_validator().validate(proposal)
        if not report.valid:
            handle.repo.update_proposal(
                proposal.id,
                status=ProposalStatus.VALIDATION_FAILED,
                validation_report=report.model_dump(mode="json"),
                decided_by=decided_by,
                decided_at=utc_now(),
            )
            handle.audit.append(
                handle.case.id,
                decided_by,
                "proposal_promotion_rejected",
                payload={
                    "proposal_id": proposal.id,
                    "kind": proposal.kind.value,
                    "name": proposal.name,
                    "target_pack_name": target_pack_name,
                    "issues": [i.model_dump(mode="json") for i in report.issues],
                },
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            issue_summary = "; ".join(f"{i.code}: {i.message}" for i in report.issues)
            raise CrystallizationError(
                f"Proposal {proposal.id} failed fresh pre-promotion validation: {issue_summary}"
            )

        # Gate 4: Confinement, non-symlink, and duplicate-stem conflict guards
        relpath = self._resolve_target_relpath(proposal)
        subdir_name = relpath.split("/", 1)[0]
        packs_root = self._config.config_dir / "packs"
        pack_dir = packs_root / target_pack_name
        try:
            _assert_not_untrusted_case_dir(pack_dir, self._config)
        except PackError as exc:
            raise CrystallizationError(str(exc)) from exc

        _ensure_safe_dir(packs_root)
        _ensure_safe_dir(pack_dir)
        target_subdir = pack_dir / subdir_name
        _ensure_safe_dir(target_subdir)

        target_file = pack_dir / relpath
        # Guard against duplicate-stem extension conflicts (e.g., foo.sql vs foo.yaml).
        for entry in target_subdir.iterdir():
            if entry.stem == proposal.name and entry.name != target_file.name:
                raise CrystallizationError(
                    f"Duplicate-stem conflict in {target_pack_name}/{subdir_name}: "
                    f"existing {entry.name!r} conflicts with {target_file.name!r}."
                )

        # Gate 5: Atomic file write + pack.yaml SHA-256 re-pin + immediate verify_pack_manifest
        _atomic_write_text(target_file, proposal.content_yaml)

        manifest_path = pack_dir / "pack.yaml"
        existing_meta: dict[str, object] = {}
        if manifest_path.exists():
            if manifest_path.is_symlink():
                raise CrystallizationError(f"pack.yaml cannot be a symlink: {manifest_path}")
            loaded = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing_meta = dict(loaded)

        files_map = compute_pack_files_manifest(pack_dir)
        manifest = PackManifest(
            name=target_pack_name,
            version=str(existing_meta.get("version") or "0.1.0"),
            description=str(
                existing_meta.get("description")
                or f"Crystallized Pivot-IR user pack ({target_pack_name})."
            ),
            author=str(existing_meta.get("author") or "Pivot-IR Analyst"),
            license=str(existing_meta.get("license") or "Apache-2.0"),
            files=files_map,
        )
        _atomic_write_text(
            manifest_path,
            yaml.safe_dump(manifest.model_dump(mode="json"), sort_keys=False, allow_unicode=True),
        )
        try:
            _verified_manifest, pack_hash = verify_pack_manifest(pack_dir)
        except PackError as exc:
            raise CrystallizationError(
                f"Promoted pack {target_pack_name!r} failed SHA-256 verification: {exc}"
            ) from exc

        # Gate 6: Update SQLite proposal + hash-chained audit entry + refresh manifest
        updated = handle.repo.update_proposal(
            proposal.id,
            status=ProposalStatus.PROMOTED,
            promoted_pack_name=target_pack_name,
            decided_by=decided_by,
            decided_at=utc_now(),
            validation_report=report.model_dump(mode="json"),
        )
        handle.audit.append(
            handle.case.id,
            decided_by,
            "proposal_promoted",
            risk_tier=proposal.declared_risk_tier,
            payload={
                "proposal_id": updated.id,
                "kind": updated.kind.value,
                "name": updated.name,
                "target_pack_name": target_pack_name,
                "written_relpath": relpath,
                "pack_hash": pack_hash,
                "content_sha256": updated.content_sha256,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)
        return PromotionResult(
            proposal=updated,
            pack_name=target_pack_name,
            pack_dir=pack_dir,
            written_relpath=relpath,
            pack_hash=pack_hash,
            validation_report=report,
        )
