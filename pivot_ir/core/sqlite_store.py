"""Thread-safe SQLite WAL repository for case state, entity graph, approvals, and audit log."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Final

from pivot_ir.core.canonicalize import canonical_json
from pivot_ir.core.errors import (
    CaseIntegrityError,
    CaseNotFoundError,
    CitationIntegrityError,
    PolicyDeniedError,
    SchemaMigrationError,
)
from pivot_ir.core.models import (
    AgentRun,
    Approval,
    ApprovalStatus,
    Artifact,
    AuditEntry,
    Case,
    CitationTargetType,
    Edge,
    Entity,
    EntityVerdict,
    Finding,
    FindingCitation,
    FindingStatus,
    IngestStatus,
    NoteReport,
    NoteReportKind,
    PipelineRun,
    PolicyDecision,
    Proposal,
    ProposalKind,
    ProposalStatus,
    RiskTier,
    RunStatus,
    TLPLevel,
    format_utc_iso,
    normalize_utc_datetime,
    parse_utc_iso,
    utc_now,
)
from pivot_ir.core.protocols import TimelineStore

CURRENT_SQLITE_SCHEMA_VERSION: Final[int] = 1
CANONICAL_AUDIT_TRIGGERS: Final[frozenset[str]] = frozenset(
    {"audit_log_no_update", "audit_log_no_delete"}
)
CANONICAL_SQLITE_TABLES: Final[frozenset[str]] = frozenset(
    {
        "cases",
        "artifacts",
        "entities",
        "edges",
        "findings",
        "finding_citations",
        "finding_entities",
        "notes_reports",
        "agent_runs",
        "pipeline_runs",
        "proposals",
        "approvals",
        "audit_log",
    }
)

_WHITESPACE_RE: Final[re.Pattern[str]] = re.compile(r"\s+")
_ALIAS_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"^\[\[PIVOT_ALIAS:[A-Z0-9]+_[0-9]{4,}\]\]$"
)
_TRIGGER_DDL_PATTERNS: Final[dict[str, re.Pattern[str]]] = {
    "audit_log_no_update": re.compile(
        r"^CREATE TRIGGER \"?AUDIT_LOG_NO_UPDATE\"? BEFORE UPDATE ON \"?AUDIT_LOG\"? "
        r"(?:FOR EACH ROW )?BEGIN SELECT RAISE\s*\(\s*ABORT\s*,\s*'[^']*'\s*\)\s*; END$"
    ),
    "audit_log_no_delete": re.compile(
        r"^CREATE TRIGGER \"?AUDIT_LOG_NO_DELETE\"? BEFORE DELETE ON \"?AUDIT_LOG\"? "
        r"(?:FOR EACH ROW )?BEGIN SELECT RAISE\s*\(\s*ABORT\s*,\s*'[^']*'\s*\)\s*; END$"
    ),
}


def verify_audit_trigger_ddl(name: str, tbl_name: str, sql: str | None) -> bool:
    """Verify an `audit_log` append-only trigger DDL matches the canonical abort pattern."""
    if name not in CANONICAL_AUDIT_TRIGGERS or tbl_name != "audit_log" or not sql:
        return False
    if "--" in sql or "/*" in sql or "*/" in sql:
        return False
    normalized = _WHITESPACE_RE.sub(" ", sql).strip().upper()
    if " WHEN " in normalized:
        return False
    pattern = _TRIGGER_DDL_PATTERNS.get(name)
    if pattern is None:
        return False
    return pattern.fullmatch(normalized) is not None

_MIGRATION_V1_STATEMENTS: Final[tuple[str, ...]] = (
    """
    CREATE TABLE IF NOT EXISTS cases (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        tlp_level TEXT NOT NULL CHECK (
            tlp_level IN ('RED', 'AMBER+STRICT', 'AMBER', 'GREEN', 'CLEAR')
        ),
        offline_only INTEGER NOT NULL DEFAULT 0 CHECK (offline_only IN (0, 1)),
        sanitization_enabled INTEGER NOT NULL DEFAULT 0 CHECK (sanitization_enabled IN (0, 1)),
        settings_json TEXT NOT NULL DEFAULT '{}',
        external_refs_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS artifacts (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        sha256 TEXT NOT NULL,
        original_name TEXT NOT NULL,
        stored_relpath TEXT NOT NULL,
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        media_type TEXT NOT NULL DEFAULT 'application/octet-stream',
        source_tool TEXT NOT NULL DEFAULT '',
        tlp_level TEXT NOT NULL CHECK (
            tlp_level IN ('RED', 'AMBER+STRICT', 'AMBER', 'GREEN', 'CLEAR')
        ),
        ingest_status TEXT NOT NULL CHECK (ingest_status IN ('pending', 'normalized', 'failed')),
        normalizer_version TEXT NOT NULL DEFAULT '',
        clock_skew_ms INTEGER NOT NULL DEFAULT 0,
        collected_by TEXT NOT NULL DEFAULT '',
        collected_at TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        external_refs_json TEXT NOT NULL DEFAULT '{}',
        UNIQUE(case_id, sha256)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS entities (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        global_entity_key TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (length(trim(kind)) > 0),
        canonical_value TEXT NOT NULL,
        display_value TEXT NOT NULL,
        alias_token TEXT,
        verdict TEXT NOT NULL DEFAULT 'unknown' CHECK (
            verdict IN ('unknown', 'benign', 'suspicious', 'malicious', 'internal')
        ),
        enrichment_json TEXT NOT NULL DEFAULT '{}',
        external_refs_json TEXT NOT NULL DEFAULT '{}',
        first_seen TEXT,
        last_seen TEXT,
        UNIQUE(case_id, kind, canonical_value)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_entities_global_key ON entities(global_entity_key)",
    (
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_entities_case_alias "
        "ON entities(case_id, alias_token) WHERE alias_token IS NOT NULL"
    ),
    """
    CREATE TABLE IF NOT EXISTS edges (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        source_entity_id TEXT NOT NULL REFERENCES entities(id),
        relation_type TEXT NOT NULL CHECK (length(trim(relation_type)) > 0),
        target_entity_id TEXT NOT NULL REFERENCES entities(id),
        supporting_event_id TEXT,
        supporting_artifact_id TEXT REFERENCES artifacts(id),
        confidence REAL NOT NULL DEFAULT 1.0 CHECK (confidence BETWEEN 0.0 AND 1.0),
        created_at TEXT NOT NULL,
        CHECK (supporting_event_id IS NOT NULL OR supporting_artifact_id IS NOT NULL)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_edges_supporting_artifact ON edges(supporting_artifact_id)",
    "CREATE INDEX IF NOT EXISTS idx_edges_case_source ON edges(case_id, source_entity_id)",
    "CREATE INDEX IF NOT EXISTS idx_edges_case_target ON edges(case_id, target_entity_id)",
    """
    CREATE TABLE IF NOT EXISTS findings (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        title TEXT NOT NULL,
        summary TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'open' CHECK (
            status IN ('open', 'confirmed', 'refuted', 'citation_broken')
        ),
        confidence REAL NOT NULL DEFAULT 0.5 CHECK (confidence BETWEEN 0.0 AND 1.0),
        mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
        supporting_queries_json TEXT NOT NULL DEFAULT '[]',
        external_refs_json TEXT NOT NULL DEFAULT '{}',
        created_by TEXT NOT NULL DEFAULT 'analyst',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS finding_citations (
        finding_id TEXT NOT NULL REFERENCES findings(id),
        target_type TEXT NOT NULL CHECK (target_type IN ('event', 'artifact')),
        target_id TEXT NOT NULL,
        excerpt TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (finding_id, target_type, target_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS finding_entities (
        finding_id TEXT NOT NULL REFERENCES findings(id),
        entity_id TEXT NOT NULL REFERENCES entities(id),
        PRIMARY KEY (finding_id, entity_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS notes_reports (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        kind TEXT NOT NULL CHECK (kind IN ('note', 'report')),
        title TEXT NOT NULL,
        relpath TEXT NOT NULL,
        external_refs_json TEXT NOT NULL DEFAULT '{}',
        created_by TEXT NOT NULL DEFAULT 'analyst',
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS agent_runs (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        parent_run_id TEXT REFERENCES agent_runs(id),
        role TEXT NOT NULL,
        pack_name TEXT NOT NULL DEFAULT '',
        pack_hash TEXT NOT NULL DEFAULT '',
        model_id TEXT NOT NULL DEFAULT '',
        temperature REAL,
        seed INTEGER,
        input_artifact_hashes_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'running' CHECK (
            status IN ('running', 'succeeded', 'failed', 'cancelled', 'awaiting_approval')
        ),
        prompt TEXT NOT NULL DEFAULT '',
        token_usage_json TEXT NOT NULL DEFAULT '{}',
        started_at TEXT NOT NULL,
        ended_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS pipeline_runs (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        pipeline_name TEXT NOT NULL,
        pipeline_sha256 TEXT NOT NULL DEFAULT '',
        params_json TEXT NOT NULL DEFAULT '{}',
        input_artifact_hashes_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'running' CHECK (
            status IN ('running', 'succeeded', 'failed', 'cancelled', 'awaiting_approval')
        ),
        steps_summary_json TEXT NOT NULL DEFAULT '[]',
        actor_id TEXT NOT NULL DEFAULT 'analyst',
        started_at TEXT NOT NULL,
        ended_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS proposals (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        kind TEXT NOT NULL CHECK (
            kind IN ('sql_hunt', 'yaml_pipeline', 'cli_wrapper', 'mapping_normalizer')
        ),
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        source_run_ids_json TEXT NOT NULL DEFAULT '[]',
        content_yaml TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        validation_report_json TEXT NOT NULL DEFAULT '{}',
        declared_risk_tier TEXT NOT NULL DEFAULT 'local_read' CHECK (
            declared_risk_tier IN (
                'local_read',
                'local_sandbox',
                'internal_query',
                'external_osint',
                'active_collection',
                'containment'
            )
        ),
        status TEXT NOT NULL DEFAULT 'staged' CHECK (
            status IN ('staged', 'validated', 'validation_failed', 'promoted', 'rejected')
        ),
        promoted_pack_name TEXT,
        decided_by TEXT,
        created_at TEXT NOT NULL,
        decided_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS approvals (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL REFERENCES cases(id),
        agent_run_id TEXT REFERENCES agent_runs(id),
        pipeline_run_id TEXT REFERENCES pipeline_runs(id),
        tool_name TEXT NOT NULL,
        tool_schema_hash TEXT NOT NULL DEFAULT '',
        risk_tier TEXT NOT NULL CHECK (
            risk_tier IN (
                'local_read',
                'local_sandbox',
                'internal_query',
                'external_osint',
                'active_collection',
                'containment'
            )
        ),
        proposed_args_json TEXT NOT NULL DEFAULT '{}',
        edited_args_json TEXT,
        policy_reason TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'pending' CHECK (
            status IN ('pending', 'approved', 'edited', 'denied', 'expired')
        ),
        decided_by TEXT,
        created_at TEXT NOT NULL,
        decided_at TEXT,
        CHECK ((agent_run_id IS NOT NULL) + (pipeline_run_id IS NOT NULL) <= 1)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL REFERENCES cases(id),
        timestamp_utc TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        action_type TEXT NOT NULL,
        tool_name TEXT,
        risk_tier TEXT,
        policy_decision TEXT,
        payload_json TEXT NOT NULL DEFAULT '{}',
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_audit_log_case_seq ON audit_log(case_id, seq)",
    """
    CREATE TRIGGER IF NOT EXISTS audit_log_no_update
    BEFORE UPDATE ON audit_log
    BEGIN
        SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE forbidden');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
    BEFORE DELETE ON audit_log
    BEGIN
        SELECT RAISE(ABORT, 'audit_log is append-only: DELETE forbidden');
    END
    """,
)


def validate_confined_relpath(
    relpath: str,
    *,
    allowed_prefixes: tuple[str, ...],
    case_dir: Path | None = None,
) -> str:
    """Validate that a stored relative path is strictly confined within an allowed subdir."""
    if not relpath or "\\" in relpath or relpath.startswith("/"):
        raise CaseIntegrityError(f"Invalid relative path: {relpath!r}")
    posix = PurePosixPath(relpath)
    if posix.is_absolute() or ".." in posix.parts or "." in posix.parts:
        raise CaseIntegrityError(f"Path traversal or dot-segment not allowed: {relpath!r}")
    if len(posix.parts) < 2 or posix.parts[0] not in allowed_prefixes:
        raise CaseIntegrityError(
            f"Relative path {relpath!r} must reside under one of {allowed_prefixes}."
        )
    if case_dir is not None:
        base_root = case_dir.resolve()
        subdir_root = (base_root / posix.parts[0]).resolve()
        candidate = (base_root / relpath).resolve()
        if not candidate.is_relative_to(subdir_root) or candidate == subdir_root:
            raise CaseIntegrityError(f"Resolved path escapes allowed directory: {relpath!r}")
    return posix.as_posix()


class SQLiteCaseRepository:
    """Thread-safe SQLite WAL implementation of `CaseRepository`."""

    def __init__(self, db_path: Path, case_dir: Path | None = None) -> None:
        self._db_path = db_path
        self._case_dir = case_dir
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        try:
            self._configure_pragmas()
            self._run_migrations()
        except Exception:
            self._conn.close()
            raise

    @property
    def lock(self) -> threading.RLock:
        """Return the internal repository re-entrant lock for atomic cross-module transactions."""
        return self._lock

    @property
    def connection(self) -> sqlite3.Connection:
        """Return the underlying SQLite connection (must be accessed under `self.lock`)."""
        return self._conn

    def _configure_pragmas(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA trusted_schema = OFF")
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA synchronous = FULL")
            self._conn.execute("PRAGMA busy_timeout = 5000")

    def _run_migrations(self) -> None:
        with self._lock:
            row = self._conn.execute("PRAGMA user_version").fetchone()
            version = int(row[0]) if row is not None else 0
            if version > CURRENT_SQLITE_SCHEMA_VERSION:
                raise SchemaMigrationError(
                    f"Unsupported SQLite schema version {version}; "
                    f"maximum supported is {CURRENT_SQLITE_SCHEMA_VERSION}."
                )
            if version < 1:
                with self.transaction():
                    for stmt in _MIGRATION_V1_STATEMENTS:
                        self._conn.execute(stmt)
                    self._conn.execute(f"PRAGMA user_version = {CURRENT_SQLITE_SCHEMA_VERSION}")

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Execute statements inside an explicit `BEGIN IMMEDIATE` transaction under lock."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        """Close the SQLite connection."""
        with self._lock:
            self._conn.close()

    def create_case(self, case: Case) -> Case:
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO cases (
                    id, name, description, tlp_level, offline_only, sanitization_enabled,
                    settings_json, external_refs_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case.id,
                    case.name,
                    case.description,
                    case.tlp_level.value,
                    int(case.offline_only),
                    int(case.sanitization_enabled),
                    canonical_json(case.settings),
                    canonical_json(case.external_refs),
                    format_utc_iso(case.created_at),
                    format_utc_iso(case.updated_at),
                ),
            )
        return case

    def get_case(self, case_id: str) -> Case | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            return None
        return self._row_to_case(row)

    def update_case_settings(self, case_id: str, settings: dict[str, Any]) -> Case:
        now_iso = format_utc_iso(utc_now())
        with self.transaction():
            cur = self._conn.execute(
                "UPDATE cases SET settings_json = ?, updated_at = ? WHERE id = ?",
                (canonical_json(settings), now_iso, case_id),
            )
            if cur.rowcount == 0:
                raise CaseNotFoundError(f"Case not found: {case_id}")
            row = self._conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            raise CaseNotFoundError(f"Case not found: {case_id}")
        return self._row_to_case(row)

    def upsert_artifact(self, artifact: Artifact) -> Artifact:
        relpath = validate_confined_relpath(
            artifact.stored_relpath,
            allowed_prefixes=("artifacts",),
            case_dir=self._case_dir,
        )
        normalized = artifact.model_copy(update={"stored_relpath": relpath})
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO artifacts (
                    id, case_id, sha256, original_name, stored_relpath, size_bytes,
                    media_type, source_tool, tlp_level, ingest_status, normalizer_version,
                    clock_skew_ms, collected_by, collected_at, metadata_json, external_refs_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    original_name = excluded.original_name,
                    stored_relpath = excluded.stored_relpath,
                    size_bytes = excluded.size_bytes,
                    media_type = excluded.media_type,
                    source_tool = excluded.source_tool,
                    tlp_level = excluded.tlp_level,
                    ingest_status = excluded.ingest_status,
                    normalizer_version = excluded.normalizer_version,
                    clock_skew_ms = excluded.clock_skew_ms,
                    collected_by = excluded.collected_by,
                    collected_at = excluded.collected_at,
                    metadata_json = excluded.metadata_json,
                    external_refs_json = excluded.external_refs_json
                """,
                (
                    normalized.id,
                    normalized.case_id,
                    normalized.sha256,
                    normalized.original_name,
                    normalized.stored_relpath,
                    normalized.size_bytes,
                    normalized.media_type,
                    normalized.source_tool,
                    normalized.tlp_level.value,
                    normalized.ingest_status.value,
                    normalized.normalizer_version,
                    normalized.clock_skew_ms,
                    normalized.collected_by,
                    format_utc_iso(normalized.collected_at)
                    if normalized.collected_at is not None
                    else None,
                    canonical_json(normalized.metadata),
                    canonical_json(normalized.external_refs),
                ),
            )
        return normalized

    def get_artifact(self, artifact_id: str) -> Artifact | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
        return self._row_to_artifact(row) if row is not None else None

    def get_artifact_by_sha256(self, case_id: str, sha256: str) -> Artifact | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM artifacts WHERE case_id = ? AND sha256 = ?",
                (case_id, sha256.lower()),
            ).fetchone()
        return self._row_to_artifact(row) if row is not None else None

    def list_artifacts(self, case_id: str) -> list[Artifact]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM artifacts WHERE case_id = ? ORDER BY id ASC",
                (case_id,),
            ).fetchall()
        return [self._row_to_artifact(r) for r in rows]

    def update_artifact_status(
        self,
        artifact_id: str,
        status: IngestStatus,
        *,
        normalizer_version: str | None = None,
        metadata_patch: dict[str, Any] | None = None,
    ) -> Artifact:
        with self.transaction():
            row = self._conn.execute(
                "SELECT * FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
            if row is None:
                raise CaseIntegrityError(f"Artifact not found: {artifact_id}")
            current = self._row_to_artifact(row)
            merged_meta = dict(current.metadata)
            if metadata_patch:
                merged_meta.update(metadata_patch)
            new_norm_ver = (
                normalizer_version
                if normalizer_version is not None
                else current.normalizer_version
            )
            self._conn.execute(
                """
                UPDATE artifacts
                SET ingest_status = ?, normalizer_version = ?, metadata_json = ?
                WHERE id = ?
                """,
                (status.value, new_norm_ver, canonical_json(merged_meta), artifact_id),
            )
            updated = self._conn.execute(
                "SELECT * FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
        if updated is None:
            raise CaseIntegrityError(f"Artifact disappeared during update: {artifact_id}")
        return self._row_to_artifact(updated)

    def update_artifact_skew(self, artifact_id: str, clock_skew_ms: int) -> Artifact:
        with self.transaction():
            cur = self._conn.execute(
                "UPDATE artifacts SET clock_skew_ms = ? WHERE id = ?",
                (clock_skew_ms, artifact_id),
            )
            if cur.rowcount == 0:
                raise CaseIntegrityError(f"Artifact not found: {artifact_id}")
            row = self._conn.execute(
                "SELECT * FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
        if row is None:
            raise CaseIntegrityError(f"Artifact disappeared during skew update: {artifact_id}")
        return self._row_to_artifact(row)

    def _upsert_entity_in_tx(self, entity: Entity) -> Entity:
        existing_row = self._conn.execute(
            """
            SELECT * FROM entities
            WHERE case_id = ? AND kind = ? AND canonical_value = ?
            """,
            (entity.case_id, entity.kind, entity.canonical_value),
        ).fetchone()
        if existing_row is None:
            self._conn.execute(
                """
                INSERT INTO entities (
                    id, case_id, global_entity_key, kind, canonical_value, display_value,
                    alias_token, verdict, enrichment_json, external_refs_json,
                    first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entity.id,
                    entity.case_id,
                    entity.global_entity_key,
                    entity.kind,
                    entity.canonical_value,
                    entity.display_value,
                    entity.alias_token,
                    entity.verdict.value,
                    canonical_json(entity.enrichment),
                    canonical_json(entity.external_refs),
                    format_utc_iso(entity.first_seen) if entity.first_seen else None,
                    format_utc_iso(entity.last_seen) if entity.last_seen else None,
                ),
            )
            return entity

        existing = self._row_to_entity(existing_row)
        merged_first = _min_dt(existing.first_seen, entity.first_seen)
        merged_last = _max_dt(existing.last_seen, entity.last_seen)
        merged_alias = (
            existing.alias_token if existing.alias_token is not None else entity.alias_token
        )
        merged_enrichment = {**existing.enrichment, **entity.enrichment}
        merged_refs = {**existing.external_refs, **entity.external_refs}
        merged_verdict = (
            entity.verdict
            if entity.verdict != EntityVerdict.UNKNOWN
            else existing.verdict
        )

        self._conn.execute(
            """
            UPDATE entities
            SET display_value = ?,
                alias_token = ?,
                verdict = ?,
                enrichment_json = ?,
                external_refs_json = ?,
                first_seen = ?,
                last_seen = ?
            WHERE id = ?
            """,
            (
                entity.display_value or existing.display_value,
                merged_alias,
                merged_verdict.value,
                canonical_json(merged_enrichment),
                canonical_json(merged_refs),
                format_utc_iso(merged_first) if merged_first else None,
                format_utc_iso(merged_last) if merged_last else None,
                existing.id,
            ),
        )
        updated = self._conn.execute(
            "SELECT * FROM entities WHERE id = ?",
            (existing.id,),
        ).fetchone()
        if updated is None:
            raise CaseIntegrityError(f"Entity disappeared during upsert: {existing.id}")
        return self._row_to_entity(updated)

    def upsert_entity(self, entity: Entity) -> Entity:
        with self.transaction():
            return self._upsert_entity_in_tx(entity)

    def get_entity(self, entity_id: str) -> Entity | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM entities WHERE id = ?", (entity_id,)).fetchone()
        return self._row_to_entity(row) if row is not None else None

    def list_entities(self, case_id: str, *, kind: str | None = None) -> list[Entity]:
        with self._lock:
            if kind is None:
                rows = self._conn.execute(
                    """
                    SELECT * FROM entities
                    WHERE case_id = ?
                    ORDER BY kind ASC, canonical_value ASC
                    """,
                    (case_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM entities
                    WHERE case_id = ? AND kind = ?
                    ORDER BY canonical_value ASC
                    """,
                    (case_id, kind),
                ).fetchall()
        return [self._row_to_entity(r) for r in rows]

    def assign_entity_alias(self, case_id: str, entity_id: str, alias_token: str) -> Entity:
        if not _ALIAS_TOKEN_RE.fullmatch(alias_token):
            raise CaseIntegrityError(
                f"Invalid entity alias_token format: {alias_token!r}"
            )
        with self.transaction():
            row = self._conn.execute(
                "SELECT * FROM entities WHERE id = ? AND case_id = ?",
                (entity_id, case_id),
            ).fetchone()
            if row is None:
                raise CaseIntegrityError(
                    f"Entity {entity_id!r} not found in case {case_id!r}."
                )
            existing = self._row_to_entity(row)
            if existing.alias_token is not None:
                if not _ALIAS_TOKEN_RE.fullmatch(existing.alias_token):
                    raise CaseIntegrityError(
                        f"Existing entity alias_token is malformed: {existing.alias_token!r}"
                    )
                return existing
            self._conn.execute(
                "UPDATE entities SET alias_token = ? WHERE id = ? AND case_id = ?",
                (alias_token, entity_id, case_id),
            )
            updated = self._conn.execute(
                "SELECT * FROM entities WHERE id = ? AND case_id = ?",
                (entity_id, case_id),
            ).fetchone()
        if updated is None:
            raise CaseIntegrityError(f"Entity disappeared during alias update: {entity_id}")
        return self._row_to_entity(updated)

    def create_edge(self, edge: Edge) -> Edge:
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO edges (
                    id, case_id, source_entity_id, relation_type, target_entity_id,
                    supporting_event_id, supporting_artifact_id, confidence, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    edge.id,
                    edge.case_id,
                    edge.source_entity_id,
                    edge.relation_type,
                    edge.target_entity_id,
                    edge.supporting_event_id,
                    edge.supporting_artifact_id,
                    edge.confidence,
                    format_utc_iso(edge.created_at),
                ),
            )
        return edge

    def _replace_artifact_edges_in_tx(
        self,
        case_id: str,
        artifact_id: str,
        edges: Sequence[Edge],
    ) -> list[Edge]:
        self._conn.execute(
            "DELETE FROM edges WHERE case_id = ? AND supporting_artifact_id = ?",
            (case_id, artifact_id),
        )
        for edge in edges:
            self._conn.execute(
                """
                INSERT INTO edges (
                    id, case_id, source_entity_id, relation_type, target_entity_id,
                    supporting_event_id, supporting_artifact_id, confidence, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    edge.id,
                    edge.case_id,
                    edge.source_entity_id,
                    edge.relation_type,
                    edge.target_entity_id,
                    edge.supporting_event_id,
                    edge.supporting_artifact_id,
                    edge.confidence,
                    format_utc_iso(edge.created_at),
                ),
            )
        return list(edges)

    def replace_artifact_edges(
        self,
        case_id: str,
        artifact_id: str,
        edges: Sequence[Edge],
    ) -> list[Edge]:
        with self.transaction():
            return self._replace_artifact_edges_in_tx(case_id, artifact_id, edges)

    def commit_artifact_normalization(
        self,
        case_id: str,
        artifact_id: str,
        entities: Sequence[Entity],
        edges: Sequence[Edge],
        *,
        normalizer_version: str,
        metadata_patch: dict[str, Any] | None = None,
    ) -> Artifact:
        with self.transaction():
            art_row = self._conn.execute(
                "SELECT * FROM artifacts WHERE id = ? AND case_id = ?",
                (artifact_id, case_id),
            ).fetchone()
            if art_row is None:
                raise CaseIntegrityError(
                    f"Artifact {artifact_id!r} not found in case {case_id!r}."
                )
            current = self._row_to_artifact(art_row)
            merged_meta = dict(current.metadata)
            merged_meta.pop("ingest_error", None)
            if metadata_patch:
                merged_meta.update(metadata_patch)

            for entity in entities:
                self._upsert_entity_in_tx(entity)
            self._replace_artifact_edges_in_tx(case_id, artifact_id, edges)

            self._conn.execute(
                """
                UPDATE artifacts
                SET ingest_status = ?, normalizer_version = ?, metadata_json = ?
                WHERE id = ? AND case_id = ?
                """,
                (
                    IngestStatus.NORMALIZED.value,
                    normalizer_version,
                    canonical_json(merged_meta),
                    artifact_id,
                    case_id,
                ),
            )
            updated_row = self._conn.execute(
                "SELECT * FROM artifacts WHERE id = ? AND case_id = ?",
                (artifact_id, case_id),
            ).fetchone()
        if updated_row is None:
            raise CaseIntegrityError(
                f"Artifact {artifact_id!r} disappeared during normalization commit."
            )
        return self._row_to_artifact(updated_row)

    def list_edges(self, case_id: str, *, entity_id: str | None = None) -> list[Edge]:
        with self._lock:
            if entity_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM edges WHERE case_id = ? ORDER BY created_at ASC, id ASC",
                    (case_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM edges
                    WHERE case_id = ? AND (source_entity_id = ? OR target_entity_id = ?)
                    ORDER BY created_at ASC, id ASC
                    """,
                    (case_id, entity_id, entity_id),
                ).fetchall()
        return [self._row_to_edge(r) for r in rows]

    def create_finding(self, finding: Finding) -> Finding:
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO findings (
                    id, case_id, title, summary, status, confidence,
                    mitre_techniques_json, supporting_queries_json, external_refs_json,
                    created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding.id,
                    finding.case_id,
                    finding.title,
                    finding.summary,
                    finding.status.value,
                    finding.confidence,
                    canonical_json(finding.mitre_techniques),
                    canonical_json(finding.supporting_queries),
                    canonical_json(finding.external_refs),
                    finding.created_by,
                    format_utc_iso(finding.created_at),
                    format_utc_iso(finding.updated_at),
                ),
            )
        return finding

    def get_finding(self, finding_id: str) -> Finding | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
        return self._row_to_finding(row) if row is not None else None

    def list_findings(
        self,
        case_id: str,
        *,
        status: FindingStatus | None = None,
    ) -> list[Finding]:
        with self._lock:
            if status is None:
                rows = self._conn.execute(
                    "SELECT * FROM findings WHERE case_id = ? ORDER BY created_at ASC, id ASC",
                    (case_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM findings
                    WHERE case_id = ? AND status = ?
                    ORDER BY created_at ASC, id ASC
                    """,
                    (case_id, status.value),
                ).fetchall()
        return [self._row_to_finding(r) for r in rows]

    def add_finding_citation(self, citation: FindingCitation) -> FindingCitation:
        with self.transaction():
            self._conn.execute(
                """
                INSERT OR REPLACE INTO finding_citations (
                    finding_id, target_type, target_id, excerpt
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    citation.finding_id,
                    citation.target_type.value,
                    citation.target_id,
                    citation.excerpt,
                ),
            )
        return citation

    def list_finding_citations(self, finding_id: str) -> list[FindingCitation]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM finding_citations
                WHERE finding_id = ?
                ORDER BY target_type ASC, target_id ASC
                """,
                (finding_id,),
            ).fetchall()
        return [
            FindingCitation(
                finding_id=str(r["finding_id"]),
                target_type=CitationTargetType(str(r["target_type"])),
                target_id=str(r["target_id"]),
                excerpt=str(r["excerpt"]),
            )
            for r in rows
        ]

    def link_finding_entity(self, finding_id: str, entity_id: str) -> None:
        with self.transaction():
            self._conn.execute(
                "INSERT OR IGNORE INTO finding_entities (finding_id, entity_id) VALUES (?, ?)",
                (finding_id, entity_id),
            )

    def list_finding_entity_ids(self, finding_id: str) -> list[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT entity_id FROM finding_entities "
                "WHERE finding_id = ? ORDER BY entity_id ASC",
                (finding_id,),
            ).fetchall()
        return [str(r["entity_id"]) for r in rows]

    def _citation_exists(
        self,
        case_id: str,
        citation: FindingCitation,
        timeline_store: TimelineStore,
    ) -> bool:
        if citation.target_type == CitationTargetType.ARTIFACT:
            row = self._conn.execute(
                "SELECT 1 FROM artifacts WHERE id = ? AND case_id = ?",
                (citation.target_id, case_id),
            ).fetchone()
            return row is not None
        return timeline_store.event_exists(case_id, citation.target_id)

    def confirm_finding(self, finding_id: str, timeline_store: TimelineStore) -> Finding:
        with self.transaction():
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
            if row is None:
                raise CitationIntegrityError(f"Finding not found: {finding_id}")
            finding = self._row_to_finding(row)
            citations = self.list_finding_citations(finding_id)
            if not citations:
                raise CitationIntegrityError(
                    f"Cannot confirm finding {finding_id} without at least one verified citation."
                )

            missing = [
                c.target_id
                for c in citations
                if not self._citation_exists(finding.case_id, c, timeline_store)
            ]
            if missing:
                raise CitationIntegrityError(
                    f"Cannot confirm finding {finding_id}; unverified citation target(s): {missing}"
                )

            now_iso = format_utc_iso(utc_now())
            self._conn.execute(
                "UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
                (FindingStatus.CONFIRMED.value, now_iso, finding_id),
            )
            updated = self._conn.execute(
                "SELECT * FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
        if updated is None:
            raise CitationIntegrityError(f"Finding disappeared during confirmation: {finding_id}")
        return self._row_to_finding(updated)

    def verify_finding_citations(self, case_id: str, timeline_store: TimelineStore) -> list[str]:
        broken_ids: list[str] = []
        with self.transaction():
            confirmed_rows = self._conn.execute(
                "SELECT * FROM findings WHERE case_id = ? AND status = ?",
                (case_id, FindingStatus.CONFIRMED.value),
            ).fetchall()
            artifact_ids = {
                str(r["id"])
                for r in self._conn.execute(
                    "SELECT id FROM artifacts WHERE case_id = ?",
                    (case_id,),
                ).fetchall()
            }

            event_targets: list[str] = []
            citations_by_finding: dict[str, list[FindingCitation]] = {}
            for row in confirmed_rows:
                fid = str(row["id"])
                cits = self.list_finding_citations(fid)
                citations_by_finding[fid] = cits
                for c in cits:
                    if c.target_type == CitationTargetType.EVENT:
                        event_targets.append(c.target_id)

            existing_events = (
                timeline_store.existing_event_ids(case_id, event_targets)
                if event_targets
                else set()
            )
            now_iso = format_utc_iso(utc_now())

            for fid, cits in citations_by_finding.items():
                is_broken = len(cits) == 0 or any(
                    (
                        c.target_type == CitationTargetType.ARTIFACT
                        and c.target_id not in artifact_ids
                    )
                    or (
                        c.target_type == CitationTargetType.EVENT
                        and c.target_id not in existing_events
                    )
                    for c in cits
                )
                if is_broken:
                    self._conn.execute(
                        "UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
                        (FindingStatus.CITATION_BROKEN.value, now_iso, fid),
                    )
                    broken_ids.append(fid)
        return broken_ids

    def set_finding_status(self, finding_id: str, status: FindingStatus) -> Finding:
        if status == FindingStatus.CONFIRMED:
            raise CitationIntegrityError(
                "Use confirm_finding() with a TimelineStore to transition a finding to 'confirmed'."
            )
        now_iso = format_utc_iso(utc_now())
        with self.transaction():
            cur = self._conn.execute(
                "UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
                (status.value, now_iso, finding_id),
            )
            if cur.rowcount == 0:
                raise CaseIntegrityError(f"Finding not found: {finding_id}")
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
        if row is None:
            raise CaseIntegrityError(f"Finding disappeared during status update: {finding_id}")
        return self._row_to_finding(row)

    def update_finding(
        self,
        finding_id: str,
        *,
        title: str | None = None,
        summary: str | None = None,
        confidence: float | None = None,
        mitre_techniques: Sequence[str] | None = None,
        supporting_queries: Sequence[str] | None = None,
    ) -> Finding:
        if confidence is not None and not (0.0 <= confidence <= 1.0):
            raise CaseIntegrityError(
                f"Finding confidence must be between 0.0 and 1.0, got {confidence}."
            )
        now_iso = format_utc_iso(utc_now())
        with self.transaction():
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
            if row is None:
                raise CaseIntegrityError(f"Finding not found: {finding_id}")
            current = self._row_to_finding(row)
            new_title = title if title is not None else current.title
            new_summary = summary if summary is not None else current.summary
            new_confidence = confidence if confidence is not None else current.confidence
            new_mitre = (
                list(mitre_techniques)
                if mitre_techniques is not None
                else list(current.mitre_techniques)
            )
            new_queries = (
                list(supporting_queries)
                if supporting_queries is not None
                else list(current.supporting_queries)
            )
            self._conn.execute(
                """
                UPDATE findings
                SET title = ?, summary = ?, confidence = ?,
                    mitre_techniques_json = ?, supporting_queries_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    new_title,
                    new_summary,
                    new_confidence,
                    canonical_json(new_mitre),
                    canonical_json(new_queries),
                    now_iso,
                    finding_id,
                ),
            )
            updated = self._conn.execute(
                "SELECT * FROM findings WHERE id = ?",
                (finding_id,),
            ).fetchone()
        if updated is None:
            raise CaseIntegrityError(f"Finding disappeared during update: {finding_id}")
        return self._row_to_finding(updated)

    def upsert_note_report(self, note_report: NoteReport) -> NoteReport:
        allowed_prefix = "notes" if note_report.kind == NoteReportKind.NOTE else "reports"
        relpath = validate_confined_relpath(
            note_report.relpath,
            allowed_prefixes=(allowed_prefix,),
            case_dir=self._case_dir,
        )
        normalized = note_report.model_copy(update={"relpath": relpath})
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO notes_reports (
                    id, case_id, kind, title, relpath, external_refs_json, created_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    kind = excluded.kind,
                    title = excluded.title,
                    relpath = excluded.relpath,
                    external_refs_json = excluded.external_refs_json,
                    created_by = excluded.created_by,
                    updated_at = excluded.updated_at
                """,
                (
                    normalized.id,
                    normalized.case_id,
                    normalized.kind.value,
                    normalized.title,
                    normalized.relpath,
                    canonical_json(normalized.external_refs),
                    normalized.created_by,
                    format_utc_iso(normalized.updated_at),
                ),
            )
        return normalized

    def get_note_report(self, note_id: str) -> NoteReport | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM notes_reports WHERE id = ?",
                (note_id,),
            ).fetchone()
        if row is None:
            return None
        return NoteReport(
            id=str(row["id"]),
            case_id=str(row["case_id"]),
            kind=NoteReportKind(str(row["kind"])),
            title=str(row["title"]),
            relpath=str(row["relpath"]),
            external_refs=json.loads(str(row["external_refs_json"])),
            created_by=str(row["created_by"]),
            updated_at=parse_utc_iso(str(row["updated_at"])),
        )

    def list_notes_reports(self, case_id: str) -> list[NoteReport]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM notes_reports WHERE case_id = ? ORDER BY updated_at ASC, id ASC",
                (case_id,),
            ).fetchall()
        return [
            NoteReport(
                id=str(r["id"]),
                case_id=str(r["case_id"]),
                kind=NoteReportKind(str(r["kind"])),
                title=str(r["title"]),
                relpath=str(r["relpath"]),
                external_refs=json.loads(str(r["external_refs_json"])),
                created_by=str(r["created_by"]),
                updated_at=parse_utc_iso(str(r["updated_at"])),
            )
            for r in rows
        ]

    def create_agent_run(self, run: AgentRun) -> AgentRun:
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO agent_runs (
                    id, case_id, parent_run_id, role, pack_name, pack_hash, model_id,
                    temperature, seed, input_artifact_hashes_json, status, prompt,
                    token_usage_json, started_at, ended_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run.id,
                    run.case_id,
                    run.parent_run_id,
                    run.role,
                    run.pack_name,
                    run.pack_hash,
                    run.model_id,
                    run.temperature,
                    run.seed,
                    canonical_json(run.input_artifact_hashes),
                    run.status.value,
                    run.prompt,
                    canonical_json(run.token_usage),
                    format_utc_iso(run.started_at),
                    format_utc_iso(run.ended_at) if run.ended_at else None,
                ),
            )
        return run

    def update_agent_run(
        self,
        run_id: str,
        *,
        status: RunStatus | None = None,
        token_usage: dict[str, Any] | None = None,
        ended_at: datetime | None = None,
    ) -> AgentRun:
        with self.transaction():
            row = self._conn.execute("SELECT * FROM agent_runs WHERE id = ?", (run_id,)).fetchone()
            if row is None:
                raise CaseIntegrityError(f"AgentRun not found: {run_id}")
            current = self._row_to_agent_run(row)
            new_status = status if status is not None else current.status
            new_usage = token_usage if token_usage is not None else current.token_usage
            new_ended = ended_at if ended_at is not None else current.ended_at
            self._conn.execute(
                """
                UPDATE agent_runs
                SET status = ?, token_usage_json = ?, ended_at = ?
                WHERE id = ?
                """,
                (
                    new_status.value,
                    canonical_json(new_usage),
                    format_utc_iso(new_ended) if new_ended else None,
                    run_id,
                ),
            )
            updated = self._conn.execute(
                "SELECT * FROM agent_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
        if updated is None:
            raise CaseIntegrityError(f"AgentRun disappeared during update: {run_id}")
        return self._row_to_agent_run(updated)

    def get_agent_run(self, run_id: str) -> AgentRun | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM agent_runs WHERE id = ?", (run_id,)).fetchone()
        return self._row_to_agent_run(row) if row is not None else None

    def list_agent_runs(
        self,
        case_id: str,
        *,
        status: RunStatus | None = None,
        parent_run_id: str | None = None,
    ) -> list[AgentRun]:
        clauses = ["case_id = ?"]
        params: list[Any] = [case_id]
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if parent_run_id is not None:
            clauses.append("parent_run_id = ?")
            params.append(parent_run_id)
        where_sql = " AND ".join(clauses)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM agent_runs WHERE {where_sql} ORDER BY started_at ASC, id ASC",  # noqa: S608
                tuple(params),
            ).fetchall()
        return [self._row_to_agent_run(r) for r in rows]

    def create_pipeline_run(self, run: PipelineRun) -> PipelineRun:
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO pipeline_runs (
                    id, case_id, pipeline_name, pipeline_sha256, params_json,
                    input_artifact_hashes_json, status, steps_summary_json,
                    actor_id, started_at, ended_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run.id,
                    run.case_id,
                    run.pipeline_name,
                    run.pipeline_sha256,
                    canonical_json(run.params),
                    canonical_json(run.input_artifact_hashes),
                    run.status.value,
                    canonical_json(run.steps_summary),
                    run.actor_id,
                    format_utc_iso(run.started_at),
                    format_utc_iso(run.ended_at) if run.ended_at else None,
                ),
            )
        return run

    def update_pipeline_run(
        self,
        run_id: str,
        *,
        status: RunStatus | None = None,
        steps_summary: list[dict[str, Any]] | None = None,
        ended_at: datetime | None = None,
    ) -> PipelineRun:
        with self.transaction():
            row = self._conn.execute(
                "SELECT * FROM pipeline_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
            if row is None:
                raise CaseIntegrityError(f"PipelineRun not found: {run_id}")
            current = self._row_to_pipeline_run(row)
            new_status = status if status is not None else current.status
            new_steps = steps_summary if steps_summary is not None else current.steps_summary
            new_ended = ended_at if ended_at is not None else current.ended_at
            self._conn.execute(
                """
                UPDATE pipeline_runs
                SET status = ?, steps_summary_json = ?, ended_at = ?
                WHERE id = ?
                """,
                (
                    new_status.value,
                    canonical_json(new_steps),
                    format_utc_iso(new_ended) if new_ended else None,
                    run_id,
                ),
            )
            updated = self._conn.execute(
                "SELECT * FROM pipeline_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
        if updated is None:
            raise CaseIntegrityError(f"PipelineRun disappeared during update: {run_id}")
        return self._row_to_pipeline_run(updated)

    def get_pipeline_run(self, run_id: str) -> PipelineRun | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM pipeline_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
        return self._row_to_pipeline_run(row) if row is not None else None

    def list_pipeline_runs(
        self,
        case_id: str,
        *,
        status: RunStatus | None = None,
    ) -> list[PipelineRun]:
        with self._lock:
            if status is None:
                rows = self._conn.execute(
                    "SELECT * FROM pipeline_runs WHERE case_id = ? ORDER BY started_at ASC, id ASC",
                    (case_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM pipeline_runs
                    WHERE case_id = ? AND status = ?
                    ORDER BY started_at ASC, id ASC
                    """,
                    (case_id, status.value),
                ).fetchall()
        return [self._row_to_pipeline_run(r) for r in rows]

    def create_proposal(self, proposal: Proposal) -> Proposal:
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO proposals (
                    id, case_id, kind, name, description, source_run_ids_json,
                    content_yaml, content_sha256, validation_report_json,
                    declared_risk_tier, status, promoted_pack_name, decided_by,
                    created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    proposal.id,
                    proposal.case_id,
                    proposal.kind.value,
                    proposal.name,
                    proposal.description,
                    canonical_json(proposal.source_run_ids),
                    proposal.content_yaml,
                    proposal.content_sha256,
                    canonical_json(proposal.validation_report),
                    proposal.declared_risk_tier.value,
                    proposal.status.value,
                    proposal.promoted_pack_name,
                    proposal.decided_by,
                    format_utc_iso(proposal.created_at),
                    format_utc_iso(proposal.decided_at) if proposal.decided_at else None,
                ),
            )
        return proposal

    def get_proposal(self, proposal_id: str) -> Proposal | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM proposals WHERE id = ?",
                (proposal_id,),
            ).fetchone()
        return self._row_to_proposal(row) if row is not None else None

    def list_proposals(
        self,
        case_id: str,
        *,
        status: ProposalStatus | None = None,
    ) -> list[Proposal]:
        with self._lock:
            if status is None:
                rows = self._conn.execute(
                    "SELECT * FROM proposals WHERE case_id = ? ORDER BY created_at ASC, id ASC",
                    (case_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM proposals
                    WHERE case_id = ? AND status = ?
                    ORDER BY created_at ASC, id ASC
                    """,
                    (case_id, status.value),
                ).fetchall()
        return [self._row_to_proposal(r) for r in rows]

    def reset_validated_proposals(self, case_id: str | None = None) -> int:
        with self.transaction():
            if case_id is None:
                cur = self._conn.execute(
                    "UPDATE proposals SET status = ? WHERE status = ?",
                    (ProposalStatus.STAGED.value, ProposalStatus.VALIDATED.value),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE proposals SET status = ? WHERE case_id = ? AND status = ?",
                    (ProposalStatus.STAGED.value, case_id, ProposalStatus.VALIDATED.value),
                )
            return int(cur.rowcount)

    def update_proposal(
        self,
        proposal_id: str,
        *,
        status: ProposalStatus | None = None,
        validation_report: dict[str, Any] | None = None,
        promoted_pack_name: str | None = None,
        decided_by: str | None = None,
        decided_at: datetime | None = None,
    ) -> Proposal:
        with self.transaction():
            row = self._conn.execute(
                "SELECT * FROM proposals WHERE id = ?",
                (proposal_id,),
            ).fetchone()
            if row is None:
                raise CaseIntegrityError(f"Proposal not found: {proposal_id}")
            current = self._row_to_proposal(row)
            new_status = status if status is not None else current.status
            new_report = (
                validation_report
                if validation_report is not None
                else current.validation_report
            )
            new_pack = (
                promoted_pack_name
                if promoted_pack_name is not None
                else current.promoted_pack_name
            )
            new_decided_by = decided_by if decided_by is not None else current.decided_by
            new_decided_at = decided_at if decided_at is not None else current.decided_at
            self._conn.execute(
                """
                UPDATE proposals
                SET status = ?, validation_report_json = ?, promoted_pack_name = ?,
                    decided_by = ?, decided_at = ?
                WHERE id = ?
                """,
                (
                    new_status.value,
                    canonical_json(new_report),
                    new_pack,
                    new_decided_by,
                    format_utc_iso(new_decided_at) if new_decided_at else None,
                    proposal_id,
                ),
            )
            updated = self._conn.execute(
                "SELECT * FROM proposals WHERE id = ?",
                (proposal_id,),
            ).fetchone()
        if updated is None:
            raise CaseIntegrityError(f"Proposal disappeared during update: {proposal_id}")
        return self._row_to_proposal(updated)

    def create_approval(self, approval: Approval) -> Approval:
        with self.transaction():
            self._conn.execute(
                """
                INSERT INTO approvals (
                    id, case_id, agent_run_id, pipeline_run_id, tool_name,
                    tool_schema_hash, risk_tier, proposed_args_json, edited_args_json,
                    policy_reason, status, decided_by, created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval.id,
                    approval.case_id,
                    approval.agent_run_id,
                    approval.pipeline_run_id,
                    approval.tool_name,
                    approval.tool_schema_hash,
                    approval.risk_tier.value,
                    canonical_json(approval.proposed_args),
                    canonical_json(approval.edited_args)
                    if approval.edited_args is not None
                    else None,
                    approval.policy_reason,
                    approval.status.value,
                    approval.decided_by,
                    format_utc_iso(approval.created_at),
                    format_utc_iso(approval.decided_at) if approval.decided_at else None,
                ),
            )
        return approval

    def get_approval(self, approval_id: str) -> Approval | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
        return self._row_to_approval(row) if row is not None else None

    def list_approvals(
        self,
        case_id: str,
        *,
        status: ApprovalStatus | None = None,
        pipeline_run_id: str | None = None,
        agent_run_id: str | None = None,
    ) -> list[Approval]:
        clauses = ["case_id = ?"]
        params: list[Any] = [case_id]
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if pipeline_run_id is not None:
            clauses.append("pipeline_run_id = ?")
            params.append(pipeline_run_id)
        if agent_run_id is not None:
            clauses.append("agent_run_id = ?")
            params.append(agent_run_id)
        where_sql = " AND ".join(clauses)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM approvals WHERE {where_sql} ORDER BY created_at ASC, id ASC",  # noqa: S608
                tuple(params),
            ).fetchall()
        return [self._row_to_approval(r) for r in rows]

    def decide_approval(
        self,
        approval_id: str,
        *,
        status: ApprovalStatus,
        decided_by: str,
        edited_args: dict[str, Any] | None = None,
    ) -> Approval:
        if status == ApprovalStatus.PENDING:
            raise PolicyDeniedError("Cannot decide an approval back to 'pending'.")
        decided_iso = format_utc_iso(utc_now())
        with self.transaction():
            existing_row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if existing_row is None:
                raise CaseIntegrityError(f"Approval not found: {approval_id}")
            current = self._row_to_approval(existing_row)
            if current.status != ApprovalStatus.PENDING:
                raise PolicyDeniedError(
                    f"Approval {approval_id} has already been decided "
                    f"(current status: {current.status.value})."
                )
            self._conn.execute(
                """
                UPDATE approvals
                SET status = ?, decided_by = ?, edited_args_json = ?, decided_at = ?
                WHERE id = ?
                """,
                (
                    status.value,
                    decided_by,
                    canonical_json(edited_args) if edited_args is not None else None,
                    decided_iso,
                    approval_id,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
        if row is None:
            raise CaseIntegrityError(f"Approval disappeared during decision: {approval_id}")
        return self._row_to_approval(row)

    def list_audit_entries(self, case_id: str) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log WHERE case_id = ? ORDER BY seq ASC",
                (case_id,),
            ).fetchall()
        return [self._row_to_audit_entry(r) for r in rows]

    def list_audit_entries_page(
        self,
        case_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
        action_type: str | None = None,
        actor_id: str | None = None,
        policy_decision: PolicyDecision | None = None,
        descending: bool = True,
    ) -> tuple[list[AuditEntry], int]:
        clauses: list[str] = ["case_id = ?"]
        params: list[Any] = [case_id]
        if action_type is not None:
            clauses.append("action_type = ?")
            params.append(action_type)
        if actor_id is not None:
            clauses.append("actor_id = ?")
            params.append(actor_id)
        if policy_decision is not None:
            clauses.append("policy_decision = ?")
            params.append(policy_decision.value)
        where_sql = " AND ".join(clauses)
        order_sql = "DESC" if descending else "ASC"
        safe_limit = max(1, min(limit, 1000))
        safe_offset = max(0, offset)
        with self._lock:
            count_row = self._conn.execute(
                f"SELECT COUNT(*) FROM audit_log WHERE {where_sql}",  # noqa: S608
                params,
            ).fetchone()
            total = int(count_row[0]) if count_row is not None else 0
            rows = self._conn.execute(
                f"SELECT * FROM audit_log WHERE {where_sql} "  # noqa: S608
                f"ORDER BY seq {order_sql} LIMIT ? OFFSET ?",
                [*params, safe_limit, safe_offset],
            ).fetchall()
        return [self._row_to_audit_entry(r) for r in rows], total

    @staticmethod
    def _row_to_audit_entry(r: sqlite3.Row) -> AuditEntry:
        return AuditEntry(
            seq=int(r["seq"]),
            case_id=str(r["case_id"]),
            timestamp_utc=parse_utc_iso(str(r["timestamp_utc"])),
            actor_id=str(r["actor_id"]),
            action_type=str(r["action_type"]),
            tool_name=str(r["tool_name"]) if r["tool_name"] is not None else None,
            risk_tier=RiskTier(str(r["risk_tier"])) if r["risk_tier"] is not None else None,
            policy_decision=(
                PolicyDecision(str(r["policy_decision"]))
                if r["policy_decision"] is not None
                else None
            ),
            payload=json.loads(str(r["payload_json"])),
            prev_hash=str(r["prev_hash"]),
            entry_hash=str(r["entry_hash"]),
        )

    @staticmethod
    def _row_to_case(row: sqlite3.Row) -> Case:
        return Case(
            id=str(row["id"]),
            name=str(row["name"]),
            description=str(row["description"]),
            tlp_level=TLPLevel(str(row["tlp_level"])),
            offline_only=bool(row["offline_only"]),
            sanitization_enabled=bool(row["sanitization_enabled"]),
            settings=json.loads(str(row["settings_json"])),
            external_refs=json.loads(str(row["external_refs_json"])),
            created_at=parse_utc_iso(str(row["created_at"])),
            updated_at=parse_utc_iso(str(row["updated_at"])),
        )

    @staticmethod
    def _row_to_artifact(row: sqlite3.Row) -> Artifact:
        return Artifact(
            id=str(row["id"]),
            case_id=str(row["case_id"]),
            sha256=str(row["sha256"]),
            original_name=str(row["original_name"]),
            stored_relpath=str(row["stored_relpath"]),
            size_bytes=int(row["size_bytes"]),
            media_type=str(row["media_type"]),
            source_tool=str(row["source_tool"]),
            tlp_level=TLPLevel(str(row["tlp_level"])),
            ingest_status=IngestStatus(str(row["ingest_status"])),
            normalizer_version=str(row["normalizer_version"]),
            clock_skew_ms=int(row["clock_skew_ms"]),
            collected_by=str(row["collected_by"]),
            collected_at=parse_utc_iso(str(row["collected_at"])) if row["collected_at"] else None,
            metadata=json.loads(str(row["metadata_json"])),
            external_refs=json.loads(str(row["external_refs_json"])),
        )

    @staticmethod
    def _row_to_entity(row: sqlite3.Row) -> Entity:
        return Entity(
            id=str(row["id"]),
            case_id=str(row["case_id"]),
            global_entity_key=str(row["global_entity_key"]),
            kind=str(row["kind"]),
            canonical_value=str(row["canonical_value"]),
            display_value=str(row["display_value"]),
            alias_token=str(row["alias_token"]) if row["alias_token"] is not None else None,
            verdict=EntityVerdict(str(row["verdict"])),
            enrichment=json.loads(str(row["enrichment_json"])),
            external_refs=json.loads(str(row["external_refs_json"])),
            first_seen=parse_utc_iso(str(row["first_seen"])) if row["first_seen"] else None,
            last_seen=parse_utc_iso(str(row["last_seen"])) if row["last_seen"] else None,
        )

    @staticmethod
    def _row_to_edge(row: sqlite3.Row) -> Edge:
        return Edge(
            id=str(row["id"]),
            case_id=str(row["case_id"]),
            source_entity_id=str(row["source_entity_id"]),
            relation_type=str(row["relation_type"]),
            target_entity_id=str(row["target_entity_id"]),
            supporting_event_id=(
                str(row["supporting_event_id"]) if row["supporting_event_id"] is not None else None
            ),
            supporting_artifact_id=(
                str(row["supporting_artifact_id"])
                if row["supporting_artifact_id"] is not None
                else None
            ),
            confidence=float(row["confidence"]),
            created_at=parse_utc_iso(str(row["created_at"])),
        )

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> Finding:
        return Finding(
            id=str(row["id"]),
            case_id=str(row["case_id"]),
            title=str(row["title"]),
            summary=str(row["summary"]),
            status=FindingStatus(str(row["status"])),
            confidence=float(row["confidence"]),
            mitre_techniques=json.loads(str(row["mitre_techniques_json"])),
            supporting_queries=json.loads(str(row["supporting_queries_json"])),
            external_refs=json.loads(str(row["external_refs_json"])),
            created_by=str(row["created_by"]),
            created_at=parse_utc_iso(str(row["created_at"])),
            updated_at=parse_utc_iso(str(row["updated_at"])),
        )

    @staticmethod
    def _row_to_agent_run(row: sqlite3.Row) -> AgentRun:
        return AgentRun(
            id=str(row["id"]),
            case_id=str(row["case_id"]),
            parent_run_id=(
                str(row["parent_run_id"]) if row["parent_run_id"] is not None else None
            ),
            role=str(row["role"]),
            pack_name=str(row["pack_name"]),
            pack_hash=str(row["pack_hash"]),
            model_id=str(row["model_id"]),
            temperature=float(row["temperature"]) if row["temperature"] is not None else None,
            seed=int(row["seed"]) if row["seed"] is not None else None,
            input_artifact_hashes=json.loads(str(row["input_artifact_hashes_json"])),
            status=RunStatus(str(row["status"])),
            prompt=str(row["prompt"]),
            token_usage=json.loads(str(row["token_usage_json"])),
            started_at=parse_utc_iso(str(row["started_at"])),
            ended_at=parse_utc_iso(str(row["ended_at"])) if row["ended_at"] else None,
        )

    @staticmethod
    def _row_to_pipeline_run(row: sqlite3.Row) -> PipelineRun:
        return PipelineRun(
            id=str(row["id"]),
            case_id=str(row["case_id"]),
            pipeline_name=str(row["pipeline_name"]),
            pipeline_sha256=str(row["pipeline_sha256"]),
            params=json.loads(str(row["params_json"])),
            input_artifact_hashes=json.loads(str(row["input_artifact_hashes_json"])),
            status=RunStatus(str(row["status"])),
            steps_summary=json.loads(str(row["steps_summary_json"])),
            actor_id=str(row["actor_id"]),
            started_at=parse_utc_iso(str(row["started_at"])),
            ended_at=parse_utc_iso(str(row["ended_at"])) if row["ended_at"] else None,
        )

    @staticmethod
    def _row_to_proposal(row: sqlite3.Row) -> Proposal:
        return Proposal(
            id=str(row["id"]),
            case_id=str(row["case_id"]),
            kind=ProposalKind(str(row["kind"])),
            name=str(row["name"]),
            description=str(row["description"]),
            source_run_ids=json.loads(str(row["source_run_ids_json"])),
            content_yaml=str(row["content_yaml"]),
            content_sha256=str(row["content_sha256"]),
            validation_report=json.loads(str(row["validation_report_json"])),
            declared_risk_tier=RiskTier(str(row["declared_risk_tier"])),
            status=ProposalStatus(str(row["status"])),
            promoted_pack_name=(
                str(row["promoted_pack_name"]) if row["promoted_pack_name"] is not None else None
            ),
            decided_by=str(row["decided_by"]) if row["decided_by"] is not None else None,
            created_at=parse_utc_iso(str(row["created_at"])),
            decided_at=parse_utc_iso(str(row["decided_at"])) if row["decided_at"] else None,
        )

    @staticmethod
    def _row_to_approval(row: sqlite3.Row) -> Approval:
        return Approval(
            id=str(row["id"]),
            case_id=str(row["case_id"]),
            agent_run_id=str(row["agent_run_id"]) if row["agent_run_id"] is not None else None,
            pipeline_run_id=(
                str(row["pipeline_run_id"]) if row["pipeline_run_id"] is not None else None
            ),
            tool_name=str(row["tool_name"]),
            tool_schema_hash=str(row["tool_schema_hash"]),
            risk_tier=RiskTier(str(row["risk_tier"])),
            proposed_args=json.loads(str(row["proposed_args_json"])),
            edited_args=(
                json.loads(str(row["edited_args_json"]))
                if row["edited_args_json"] is not None
                else None
            ),
            policy_reason=str(row["policy_reason"]),
            status=ApprovalStatus(str(row["status"])),
            decided_by=str(row["decided_by"]) if row["decided_by"] is not None else None,
            created_at=parse_utc_iso(str(row["created_at"])),
            decided_at=parse_utc_iso(str(row["decided_at"])) if row["decided_at"] else None,
        )


def _min_dt(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return normalize_utc_datetime(b) if b is not None else None
    if b is None:
        return normalize_utc_datetime(a)
    na, nb = normalize_utc_datetime(a), normalize_utc_datetime(b)
    return na if na <= nb else nb


def _max_dt(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return normalize_utc_datetime(b) if b is not None else None
    if b is None:
        return normalize_utc_datetime(a)
    na, nb = normalize_utc_datetime(a), normalize_utc_datetime(b)
    return na if na >= nb else nb
