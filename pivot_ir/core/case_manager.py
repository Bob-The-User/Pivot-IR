"""Case lifecycle orchestrator coordinating validation, dual stores, artifacts, and audit."""

from __future__ import annotations

import os
import shutil
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pivot_ir.core.artifacts import ArtifactManager
from pivot_ir.core.audit import AuditLogger, load_case_manifest, write_case_manifest_atomic
from pivot_ir.core.canonicalize import audit_genesis_hash
from pivot_ir.core.case_validator import CaseValidator
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.duckdb_store import DuckDBTimelineStore
from pivot_ir.core.errors import (
    AuditVerificationError,
    CaseIntegrityError,
    CaseNotFoundError,
    PolicyDeniedError,
)
from pivot_ir.core.models import (
    POLICY_BOOL_SETTING_KEYS,
    AuditVerificationResult,
    Case,
    CaseManifest,
    TLPLevel,
    ValidationReport,
    format_utc_iso,
    new_case_id,
    utc_now,
)
from pivot_ir.core.sqlite_store import CURRENT_SQLITE_SCHEMA_VERSION, SQLiteCaseRepository


@dataclass
class CaseHandle:
    """Open, validated handle to a Pivot-IR case directory and its backing stores."""

    case: Case
    manifest: CaseManifest
    case_dir: Path
    repo: SQLiteCaseRepository
    timeline: DuckDBTimelineStore
    artifacts: ArtifactManager
    audit: AuditLogger
    validation: ValidationReport | None = None

    def close(self) -> None:
        """Close both SQLite and DuckDB store connections."""
        try:
            self.timeline.close()
        finally:
            self.repo.close()

    def __enter__(self) -> CaseHandle:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class CaseManager:
    """High-level service for creating, validating, opening, and inspecting cases."""

    def __init__(self, config: GlobalConfig) -> None:
        self._config = config
        self._validator = CaseValidator()

    @property
    def config(self) -> GlobalConfig:
        """Return the active `GlobalConfig`."""
        return self._config

    def resolve_case_dir(
        self,
        case_ref: str | Path,
        *,
        cases_dir: Path | None = None,
    ) -> Path:
        """Resolve a case ID, case name, or directory path to its concrete case directory."""
        base_dir = (cases_dir or self._config.cases_dir).expanduser()
        ref_str = str(case_ref)

        # Direct path reference (contains separator or matches existing dir directly)
        direct = Path(case_ref).expanduser()
        if (os.sep in ref_str or ref_str.startswith(".")) and (
            direct.exists() or direct.is_symlink()
        ):
            return direct

        candidate = base_dir / ref_str
        if candidate.exists() or candidate.is_symlink():
            return candidate

        if direct.exists() or direct.is_symlink():
            return direct

        # Fallback: match unique CaseManifest.name inside base_dir
        if base_dir.is_dir():
            matches: list[Path] = []
            for entry in sorted(base_dir.iterdir(), key=lambda p: p.name):
                try:
                    st = os.lstat(entry)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    continue
                if not (entry / "case.json").exists():
                    continue
                try:
                    manifest = load_case_manifest(entry)
                except AuditVerificationError:
                    continue
                if manifest.name == ref_str:
                    matches.append(entry)
            if len(matches) == 1:
                return matches[0]

        raise CaseNotFoundError(f"Case not found: {case_ref!r} (searched {base_dir})")

    def init_case(
        self,
        name: str,
        *,
        cases_dir: Path | None = None,
        tlp_level: TLPLevel | None = None,
        offline_only: bool | None = None,
        sanitization_enabled: bool = False,
        description: str = "",
        actor_id: str = "analyst",
    ) -> CaseHandle:
        """Initialize a new portable case directory with SQLite, DuckDB, and genesis audit."""
        clean_name = name.strip()
        if not clean_name:
            raise CaseIntegrityError("Case name cannot be empty.")

        base_dir = (cases_dir or self._config.cases_dir).expanduser()
        base_dir.mkdir(parents=True, exist_ok=True)

        case_id = new_case_id(clean_name)
        case_dir = base_dir / case_id
        if case_dir.exists() or case_dir.is_symlink():
            raise CaseIntegrityError(f"Case directory already exists: {case_dir}")

        effective_tlp = tlp_level if tlp_level is not None else self._config.default_tlp
        effective_offline = (
            offline_only if offline_only is not None else self._config.default_offline_only
        )
        now = utc_now()
        now_iso = format_utc_iso(now)
        genesis_hash = audit_genesis_hash(case_id, now_iso)

        repo: SQLiteCaseRepository | None = None
        timeline: DuckDBTimelineStore | None = None
        try:
            case_dir.mkdir(parents=False, exist_ok=False)
            for subdir in ("artifacts", "notes", "reports"):
                (case_dir / subdir).mkdir(mode=0o755)

            case_obj = Case(
                id=case_id,
                name=clean_name,
                description=description,
                tlp_level=effective_tlp,
                offline_only=effective_offline,
                sanitization_enabled=sanitization_enabled,
                settings={},
                external_refs={},
                created_at=now,
                updated_at=now,
            )
            repo = SQLiteCaseRepository(case_dir / "case.db", case_dir=case_dir)
            repo.create_case(case_obj)

            timeline = DuckDBTimelineStore(case_dir / "analytics.duckdb")

            manifest = CaseManifest(
                case_id=case_id,
                name=clean_name,
                description=description,
                schema_version=CURRENT_SQLITE_SCHEMA_VERSION,
                tlp_level=effective_tlp,
                offline_only=effective_offline,
                sanitization_enabled=sanitization_enabled,
                settings={},
                external_refs={},
                audit_head_seq=0,
                audit_head_hash=genesis_hash,
                created_at=now,
                updated_at=now,
            )
            write_case_manifest_atomic(case_dir, manifest)

            audit = AuditLogger(repo, case_dir)
            audit.append(
                case_id,
                actor_id,
                "case_created",
                payload={
                    "name": clean_name,
                    "tlp_level": effective_tlp.value,
                    "offline_only": effective_offline,
                    "sanitization_enabled": sanitization_enabled,
                },
            )
            final_manifest = load_case_manifest(case_dir)
            artifacts = ArtifactManager(
                case_dir,
                max_artifact_bytes=self._config.max_artifact_bytes,
            )
            return CaseHandle(
                case=case_obj,
                manifest=final_manifest,
                case_dir=case_dir,
                repo=repo,
                timeline=timeline,
                artifacts=artifacts,
                audit=audit,
                validation=None,
            )
        except Exception:
            if timeline is not None:
                timeline.close()
            if repo is not None:
                repo.close()
            shutil.rmtree(case_dir, ignore_errors=True)
            raise

    def open_case(
        self,
        case_ref: str | Path,
        *,
        cases_dir: Path | None = None,
        reset_proposals: bool = True,
    ) -> CaseHandle:
        """Validate and open an existing portable case directory."""
        case_dir = self.resolve_case_dir(case_ref, cases_dir=cases_dir)
        report = self._validator.validate(case_dir, reset_proposals=reset_proposals)

        repo = SQLiteCaseRepository(case_dir / "case.db", case_dir=case_dir)
        timeline: DuckDBTimelineStore | None = None
        try:
            timeline = DuckDBTimelineStore(case_dir / "analytics.duckdb")
            case_obj = repo.get_case(report.case_id)
            if case_obj is None:
                raise CaseIntegrityError(f"Case row missing in SQLite for {report.case_id}.")
            manifest = load_case_manifest(case_dir)
            artifacts = ArtifactManager(
                case_dir,
                max_artifact_bytes=self._config.max_artifact_bytes,
            )
            audit = AuditLogger(repo, case_dir)
            return CaseHandle(
                case=case_obj,
                manifest=manifest,
                case_dir=case_dir,
                repo=repo,
                timeline=timeline,
                artifacts=artifacts,
                audit=audit,
                validation=report,
            )
        except Exception:
            if timeline is not None:
                timeline.close()
            repo.close()
            raise

    def list_cases(self, *, cases_dir: Path | None = None) -> list[CaseManifest]:
        """List valid case manifests inside `cases_dir`."""
        base_dir = (cases_dir or self._config.cases_dir).expanduser()
        if not base_dir.exists() or not base_dir.is_dir():
            return []

        manifests: list[CaseManifest] = []
        for entry in sorted(base_dir.iterdir(), key=lambda p: p.name):
            try:
                st = os.lstat(entry)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                continue
            manifest_path = entry / "case.json"
            if not manifest_path.exists():
                continue
            try:
                manifests.append(load_case_manifest(entry))
            except AuditVerificationError:
                continue
        manifests.sort(key=lambda m: (m.created_at, m.case_id), reverse=True)
        return manifests

    def get_case_info(
        self,
        case_ref: str | Path,
        *,
        cases_dir: Path | None = None,
    ) -> dict[str, Any]:
        """Open a validated case and return summary counts and metadata."""
        with self.open_case(case_ref, cases_dir=cases_dir, reset_proposals=False) as handle:
            case_id = handle.case.id
            artifacts = handle.repo.list_artifacts(case_id)
            entities = handle.repo.list_entities(case_id)
            edges = handle.repo.list_edges(case_id)
            findings = handle.repo.list_findings(case_id)
            event_count = handle.timeline.count_events(case_id)
            warnings = handle.validation.warnings if handle.validation is not None else []
            return {
                "case_id": handle.case.id,
                "name": handle.case.name,
                "description": handle.case.description,
                "tlp_level": handle.case.tlp_level.value,
                "offline_only": handle.case.offline_only,
                "sanitization_enabled": handle.case.sanitization_enabled,
                "schema_version": handle.manifest.schema_version,
                "case_dir": str(handle.case_dir.resolve()),
                "artifact_count": len(artifacts),
                "entity_count": len(entities),
                "edge_count": len(edges),
                "finding_count": len(findings),
                "event_count": event_count,
                "audit_head_seq": handle.manifest.audit_head_seq,
                "audit_head_hash": handle.manifest.audit_head_hash,
                "warnings": warnings,
                "created_at": format_utc_iso(handle.case.created_at),
                "updated_at": format_utc_iso(handle.case.updated_at),
            }

    def update_case_settings(
        self,
        handle: CaseHandle,
        settings_patch: Mapping[str, Any],
        *,
        actor_id: str = "analyst",
    ) -> Case:
        """Validate and dual-write case policy settings to SQLite, manifest, and audit."""
        for key, value in settings_patch.items():
            if key in POLICY_BOOL_SETTING_KEYS and type(value) is not bool:
                raise PolicyDeniedError(
                    f"Policy setting {key!r} must be a strict boolean, got {type(value).__name__}."
                )

        with handle.repo.lock:
            old_settings = dict(handle.case.settings)
            new_settings = dict(old_settings)
            changed: dict[str, dict[str, Any]] = {}
            for key, value in settings_patch.items():
                if old_settings.get(key) != value or key not in old_settings:
                    changed[key] = {"old": old_settings.get(key), "new": value}
                new_settings[key] = value

            for key in POLICY_BOOL_SETTING_KEYS:
                if key in new_settings and type(new_settings[key]) is not bool:
                    raise PolicyDeniedError(
                        f"Existing policy setting {key!r} must be a strict boolean, "
                        f"got {type(new_settings[key]).__name__}."
                    )

            updated_case = handle.repo.update_case_settings(handle.case.id, new_settings)
            current_manifest = load_case_manifest(handle.case_dir)
            updated_manifest = current_manifest.model_copy(
                update={
                    "settings": dict(updated_case.settings),
                    "updated_at": updated_case.updated_at,
                }
            )
            write_case_manifest_atomic(handle.case_dir, updated_manifest)
            handle.audit.append(
                handle.case.id,
                actor_id,
                "case_settings_updated",
                payload={"changed": changed},
            )
            handle.case = updated_case
            handle.manifest = load_case_manifest(handle.case_dir)
            return updated_case

    def validate_case(
        self,
        case_ref: str | Path,
        *,
        cases_dir: Path | None = None,
        reset_proposals: bool = True,
    ) -> ValidationReport:
        """Run `CaseValidator.validate()` against a case directory."""
        case_dir = self.resolve_case_dir(case_ref, cases_dir=cases_dir)
        return self._validator.validate(case_dir, reset_proposals=reset_proposals)

    def verify_audit(
        self,
        case_ref: str | Path,
        *,
        cases_dir: Path | None = None,
    ) -> AuditVerificationResult:
        """Verify the cryptographic `audit_log` hash chain and `case.json` head anchor."""
        case_dir = self.resolve_case_dir(case_ref, cases_dir=cases_dir)
        manifest = load_case_manifest(case_dir)
        db_path = case_dir / "case.db"
        if not db_path.exists() or db_path.is_symlink():
            raise AuditVerificationError(f"Invalid or missing case.db: {db_path}")
        repo = SQLiteCaseRepository(db_path, case_dir=case_dir)
        try:
            return AuditLogger(repo, case_dir).verify_chain(manifest.case_id)
        finally:
            repo.close()
