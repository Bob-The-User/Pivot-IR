"""Single-writer `CasePool` with strict confinement, two-tier locking, and run guard."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.case_manager import CaseHandle, CaseManager
from pivot_ir.core.case_validator import CaseValidator
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import CaseIntegrityError, CaseNotFoundError, RunConflictError
from pivot_ir.core.models import CASE_ID_RE, CaseManifest, TLPLevel


def _validate_confined_case_dir(cases_dir: Path, case_id: str) -> Path:
    if not CASE_ID_RE.fullmatch(case_id):
        raise CaseIntegrityError(
            f"Invalid case_id {case_id!r}; expected lowercase [a-z0-9][a-z0-9_-]{{0,127}}."
        )
    root_resolved = cases_dir.expanduser().resolve()
    candidate = root_resolved / case_id
    if candidate.is_symlink():
        raise CaseIntegrityError(f"Case directory cannot be a symlink: {candidate}")
    if not candidate.exists():
        raise CaseNotFoundError(f"Case not found: {case_id}")
    resolved = candidate.resolve()
    if resolved.parent != root_resolved or not resolved.is_dir():
        raise CaseIntegrityError(f"Case directory escapes cases_dir: {case_id}")
    return resolved


@dataclass(slots=True)
class CasePoolEntry:
    """Pooled single-writer handle with decoupled mutation lock and active-run guard."""

    handle: CaseHandle
    mutation_lock: threading.RLock = field(default_factory=threading.RLock)
    _runs_lock: threading.Lock = field(default_factory=threading.Lock)
    _active_run_ids: set[str] = field(default_factory=set)

    @property
    def case_id(self) -> str:
        """Return the case ID owned by this pool entry."""
        return self.handle.case.id

    def claim_run(self, run_id: str) -> None:
        """Atomically reserve `run_id` as active, raising `RunConflictError` on double-resume."""
        with self._runs_lock:
            if run_id in self._active_run_ids:
                raise RunConflictError(f"Run {run_id!r} is already executing.")
            self._active_run_ids.add(run_id)

    def release_run(self, run_id: str) -> None:
        """Release an active run reservation."""
        with self._runs_lock:
            self._active_run_ids.discard(run_id)

    def is_run_active(self, run_id: str) -> bool:
        """Return True if `run_id` is currently executing in this pool entry."""
        with self._runs_lock:
            return run_id in self._active_run_ids


class CasePool:
    """Thread-safe pool maintaining at most one live DuckDB/SQLite `CaseHandle` per case."""

    def __init__(
        self,
        config: GlobalConfig,
        *,
        cases_dir: Path | None = None,
        case_manager: CaseManager | None = None,
        validator: CaseValidator | None = None,
    ) -> None:
        self._config = config
        self._cases_dir = (cases_dir or config.cases_dir).expanduser().resolve()
        self._cases_dir.mkdir(parents=True, exist_ok=True)
        self._validator = validator or CaseValidator()
        self._manager = case_manager or CaseManager(config)
        self._pool_lock = threading.RLock()
        self._entries: dict[str, CasePoolEntry] = {}

    @property
    def cases_dir(self) -> Path:
        """Return the resolved root directory managed by this pool."""
        return self._cases_dir

    @property
    def case_manager(self) -> CaseManager:
        """Return the underlying `CaseManager`."""
        return self._manager

    def list_manifests(self) -> list[CaseManifest]:
        """List validated case manifests directly inside `cases_dir` (skipping symlinks)."""
        if not self._cases_dir.exists():
            return []
        manifests: list[CaseManifest] = []
        for entry in sorted(self._cases_dir.iterdir(), key=lambda p: p.name):
            if entry.is_symlink() or not entry.is_dir():
                continue
            if not CASE_ID_RE.fullmatch(entry.name):
                continue
            manifest_path = entry / "case.json"
            if not manifest_path.exists() or manifest_path.is_symlink():
                continue
            try:
                manifest = load_case_manifest(entry)
            except Exception as exc:
                logging.getLogger("pivot_ir.server").debug(
                    "Skipping invalid case manifest in %s: %s", entry.name, exc
                )
                continue
            if manifest.case_id != entry.name:
                continue
            manifests.append(manifest)
        manifests.sort(key=lambda m: m.updated_at, reverse=True)
        return manifests

    def get_entry(self, case_id: str) -> CasePoolEntry:
        """Return an open `CasePoolEntry` for `case_id`, validating on first open."""
        case_dir = _validate_confined_case_dir(self._cases_dir, case_id)
        with self._pool_lock:
            existing = self._entries.get(case_id)
            if existing is not None:
                return existing
            handle = self._manager.open_case(case_dir, cases_dir=self._cases_dir)
            pool_entry = CasePoolEntry(handle=handle)
            self._entries[case_id] = pool_entry
            return pool_entry

    def create_case(
        self,
        name: str,
        *,
        description: str = "",
        tlp_level: TLPLevel | None = None,
        offline_only: bool | None = None,
        sanitization_enabled: bool = True,
        case_id: str | None = None,
        actor_id: str = "analyst",
        **kwargs: Any,
    ) -> CasePoolEntry:
        """Create a new case and register its returned `CaseHandle` without leaking handles."""
        if case_id is not None and not CASE_ID_RE.fullmatch(case_id):
            raise CaseIntegrityError(
                f"Invalid case_id {case_id!r}; expected lowercase [a-z0-9][a-z0-9_-]{{0,127}}."
            )
        with self._pool_lock:
            if case_id is not None:
                # CaseManager.init_case generates a unique case_id; reject explicit collisions.
                raise CaseIntegrityError(
                    "Explicit case_id is not supported by CaseManager.init_case()."
                )
            handle = self._manager.init_case(
                name,
                description=description,
                tlp_level=tlp_level,
                offline_only=offline_only,
                sanitization_enabled=sanitization_enabled,
                cases_dir=self._cases_dir,
                actor_id=actor_id,
                **kwargs,
            )
            pool_entry = CasePoolEntry(handle=handle)
            self._entries[handle.case.id] = pool_entry
            return pool_entry

    def close_entry(self, case_id: str) -> None:
        """Close and evict a single cached case handle."""
        with self._pool_lock:
            entry = self._entries.pop(case_id, None)
        if entry is not None:
            with entry.mutation_lock:
                entry.handle.close()

    def close_all(self) -> None:
        """Close all open DuckDB/SQLite handles cleanly during daemon shutdown."""
        with self._pool_lock:
            entries = list(self._entries.values())
            self._entries.clear()
        for entry in entries:
            try:
                with entry.mutation_lock:
                    entry.handle.close()
            except Exception as exc:
                logging.getLogger("pivot_ir.server").debug(
                    "Error closing case handle %s: %s", entry.case_id, exc
                )
