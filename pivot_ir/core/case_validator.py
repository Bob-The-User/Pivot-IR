"""Fail-closed 4-stage validator for portable Pivot-IR case directories."""

from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path
from typing import Final

import duckdb

from pivot_ir.core.audit import AuditLogger, load_case_manifest
from pivot_ir.core.duckdb_store import (
    CURRENT_DUCKDB_SCHEMA_VERSION,
    EFFECTIVE_EVENTS_VIEW_SQL,
    HARDENED_DUCKDB_CONFIG,
)
from pivot_ir.core.errors import AuditVerificationError, CaseIntegrityError
from pivot_ir.core.models import CaseManifest, ProposalStatus, ValidationReport, parse_utc_iso
from pivot_ir.core.sqlite_store import (
    CANONICAL_AUDIT_TRIGGERS,
    CURRENT_SQLITE_SCHEMA_VERSION,
    SQLiteCaseRepository,
    validate_confined_relpath,
)

_UNTRUSTED_CUSTOMIZATION_DIRS: Final[frozenset[str]] = frozenset(
    {"rules", "skills", "agents", "pipelines", "wrappers", "hunts"}
)
_REQUIRED_CASE_FILES: Final[tuple[str, ...]] = ("case.json", "case.db", "analytics.duckdb")
_REQUIRED_CASE_DIRS: Final[tuple[str, ...]] = ("artifacts", "notes", "reports")
_REQUIRED_DUCKDB_TABLES: Final[frozenset[str]] = frozenset(
    {"events", "event_entities", "artifact_skew", "schema_meta"}
)
_ALLOWED_DUCKDB_OBJECTS: Final[frozenset[str]] = _REQUIRED_DUCKDB_TABLES | {"effective_events"}


class CaseValidator:
    """Validates portable case bundles against tampering, symlinks, and hostile DB payloads."""

    def validate(
        self,
        case_dir: Path,
        *,
        reset_proposals: bool = True,
        repair_view: bool = True,
    ) -> ValidationReport:
        """Run all 4 fail-closed validation stages before mounting a case directory."""
        warnings, manifest = self._stage1_filesystem_and_manifest(case_dir)
        proposals_reset = self._stage2_sqlite_audit_and_split_brain(
            case_dir,
            manifest,
            reset_proposals=reset_proposals,
        )
        self._stage3_duckdb_audit(case_dir, repair_view=repair_view)
        self._stage4_audit_chain(case_dir, manifest)

        return ValidationReport(
            case_dir=case_dir,
            case_id=manifest.case_id,
            valid=True,
            schema_version=manifest.schema_version,
            proposals_reset=proposals_reset,
            warnings=warnings,
        )

    def _stage1_filesystem_and_manifest(
        self,
        case_dir: Path,
    ) -> tuple[list[str], CaseManifest]:
        if not case_dir.exists() and not case_dir.is_symlink():
            raise CaseIntegrityError(f"Case directory does not exist: {case_dir}")
        root_stat = os.lstat(case_dir)
        if stat.S_ISLNK(root_stat.st_mode) or not stat.S_ISDIR(root_stat.st_mode):
            raise CaseIntegrityError(f"Case root must be a non-symlink directory: {case_dir}")

        for dirpath, dirnames, filenames in os.walk(case_dir, followlinks=False):
            parent = Path(dirpath)
            for name in (*dirnames, *filenames):
                entry = parent / name
                try:
                    st = os.lstat(entry)
                except OSError as exc:
                    raise CaseIntegrityError(f"Unable to lstat case entry {entry}: {exc}") from exc
                if stat.S_ISLNK(st.st_mode):
                    raise CaseIntegrityError(f"Symlink prohibited inside case directory: {entry}")
                if stat.S_ISFIFO(st.st_mode) or stat.S_ISSOCK(st.st_mode):
                    raise CaseIntegrityError(f"Special pipe/socket prohibited in case: {entry}")
                if stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
                    raise CaseIntegrityError(f"Device node prohibited in case: {entry}")
                if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                    raise CaseIntegrityError(f"Unsupported file type inside case: {entry}")

        for req_file in _REQUIRED_CASE_FILES:
            p = case_dir / req_file
            if not p.exists():
                raise CaseIntegrityError(f"Missing required case file: {p}")
            if not stat.S_ISREG(os.lstat(p).st_mode):
                raise CaseIntegrityError(f"Required case entry must be a regular file: {p}")

        for req_dir in _REQUIRED_CASE_DIRS:
            p = case_dir / req_dir
            if not p.exists():
                raise CaseIntegrityError(f"Missing required case directory: {p}")
            if not stat.S_ISDIR(os.lstat(p).st_mode):
                raise CaseIntegrityError(f"Required case entry must be a directory: {p}")

        warnings: list[str] = []
        for entry in sorted(case_dir.iterdir(), key=lambda x: x.name):
            if entry.name in _UNTRUSTED_CUSTOMIZATION_DIRS:
                warnings.append(
                    f"Ignored untrusted customization directory inside portable case: {entry.name}/"
                )

        try:
            manifest = load_case_manifest(case_dir)
        except AuditVerificationError as exc:
            raise CaseIntegrityError(str(exc)) from exc

        if manifest.schema_version < 1 or manifest.schema_version > CURRENT_SQLITE_SCHEMA_VERSION:
            raise CaseIntegrityError(
                f"Unsupported case manifest schema_version={manifest.schema_version}."
            )
        return warnings, manifest

    def _stage2_sqlite_audit_and_split_brain(
        self,
        case_dir: Path,
        manifest: CaseManifest,
        *,
        reset_proposals: bool,
    ) -> int:
        db_path = case_dir / "case.db"
        conn = sqlite3.connect(str(db_path), isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA trusted_schema = OFF")
            conn.execute("PRAGMA foreign_keys = ON")

            integrity_row = conn.execute("PRAGMA integrity_check").fetchone()
            if integrity_row is None or str(integrity_row[0]).lower() != "ok":
                raise CaseIntegrityError(f"SQLite integrity_check failed for {db_path}")

            ver_row = conn.execute("PRAGMA user_version").fetchone()
            user_ver = int(ver_row[0]) if ver_row is not None else 0
            if user_ver < 1 or user_ver > CURRENT_SQLITE_SCHEMA_VERSION:
                raise CaseIntegrityError(f"Unsupported SQLite user_version={user_ver} in {db_path}")

            master_rows = conn.execute(
                "SELECT type, name, tbl_name, sql FROM sqlite_master"
            ).fetchall()

            found_triggers: set[str] = set()
            for row in master_rows:
                obj_type = str(row["type"])
                name = str(row["name"])
                tbl_name = str(row["tbl_name"])
                sql_upper = str(row["sql"] or "").upper()

                if obj_type == "view":
                    raise CaseIntegrityError(f"Unexpected SQLite VIEW in case.db: {name!r}")
                if obj_type == "table" and "CREATE VIRTUAL TABLE" in sql_upper:
                    raise CaseIntegrityError(
                        f"Unexpected SQLite VIRTUAL TABLE in case.db: {name!r}"
                    )
                if obj_type == "trigger":
                    if name not in CANONICAL_AUDIT_TRIGGERS:
                        raise CaseIntegrityError(f"Unexpected SQLite trigger in case.db: {name!r}")
                    if tbl_name != "audit_log" or "RAISE(ABORT" not in sql_upper:
                        raise CaseIntegrityError(
                            f"Neutered or misbound audit trigger in case.db: {name!r}"
                        )
                    found_triggers.add(name)

            if found_triggers != CANONICAL_AUDIT_TRIGGERS:
                raise CaseIntegrityError(
                    f"Missing required audit triggers in case.db: "
                    f"{sorted(CANONICAL_AUDIT_TRIGGERS - found_triggers)}"
                )

            case_rows = conn.execute("SELECT * FROM cases").fetchall()
            if len(case_rows) != 1:
                raise CaseIntegrityError(
                    f"Expected exactly 1 row in cases table, found {len(case_rows)}."
                )
            crow = case_rows[0]
            if (
                str(crow["id"]) != manifest.case_id
                or str(crow["name"]) != manifest.name
                or str(crow["tlp_level"]) != manifest.tlp_level.value
                or bool(crow["offline_only"]) != manifest.offline_only
                or bool(crow["sanitization_enabled"]) != manifest.sanitization_enabled
                or parse_utc_iso(str(crow["created_at"])) != manifest.created_at
            ):
                raise CaseIntegrityError(
                    "Split-brain metadata mismatch between case.json and case.db cases table."
                )

            for art_row in conn.execute("SELECT stored_relpath FROM artifacts").fetchall():
                validate_confined_relpath(
                    str(art_row["stored_relpath"]),
                    allowed_prefixes=("artifacts",),
                    case_dir=case_dir,
                )

            for nr_row in conn.execute("SELECT kind, relpath FROM notes_reports").fetchall():
                expected_prefix = "notes" if str(nr_row["kind"]) == "note" else "reports"
                validate_confined_relpath(
                    str(nr_row["relpath"]),
                    allowed_prefixes=(expected_prefix,),
                    case_dir=case_dir,
                )

            proposals_reset = 0
            if reset_proposals:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    cur = conn.execute(
                        "UPDATE proposals SET status = ? WHERE status = ?",
                        (ProposalStatus.STAGED.value, ProposalStatus.VALIDATED.value),
                    )
                    proposals_reset = int(cur.rowcount)
                    conn.execute("COMMIT")
                except Exception:
                    conn.execute("ROLLBACK")
                    raise
            return proposals_reset
        finally:
            conn.close()

    def _stage3_duckdb_audit(self, case_dir: Path, *, repair_view: bool) -> None:
        duck_path = case_dir / "analytics.duckdb"
        try:
            conn = duckdb.connect(str(duck_path), config=dict(HARDENED_DUCKDB_CONFIG))
        except duckdb.Error as exc:
            raise CaseIntegrityError(f"Failed to open DuckDB store {duck_path}: {exc}") from exc

        try:
            tables = conn.execute(
                """
                SELECT table_name, table_type
                FROM information_schema.tables
                WHERE table_schema = 'main'
                """
            ).fetchall()
            found: dict[str, str] = {str(r[0]): str(r[1]) for r in tables}

            for required in _REQUIRED_DUCKDB_TABLES:
                if found.get(required) != "BASE TABLE":
                    raise CaseIntegrityError(
                        f"DuckDB table {required!r} must be BASE TABLE, "
                        f"got {found.get(required)!r}."
                    )

            unexpected = set(found.keys()) - _ALLOWED_DUCKDB_OBJECTS
            if unexpected:
                raise CaseIntegrityError(
                    f"Unexpected DuckDB tables or views in analytics.duckdb: {sorted(unexpected)}"
                )

            if "effective_events" in found and found["effective_events"] != "VIEW":
                raise CaseIntegrityError("DuckDB object 'effective_events' must be a VIEW.")

            ver_row = conn.execute("SELECT MAX(schema_version) FROM schema_meta").fetchone()
            duck_ver = int(ver_row[0]) if ver_row is not None and ver_row[0] is not None else 0
            if duck_ver < 1 or duck_ver > CURRENT_DUCKDB_SCHEMA_VERSION:
                raise CaseIntegrityError(
                    f"Unsupported DuckDB schema_version={duck_ver} in {duck_path}."
                )

            macros = conn.execute(
                """
                SELECT database_name, function_name, function_type
                FROM duckdb_functions()
                WHERE database_name = current_database()
                """
            ).fetchall()
            if macros:
                names = [str(r[1]) for r in macros]
                raise CaseIntegrityError(
                    f"Untrusted user-defined DuckDB functions/macros detected: {names}"
                )

            if repair_view:
                conn.execute(EFFECTIVE_EVENTS_VIEW_SQL)
        except CaseIntegrityError:
            raise
        except duckdb.Error as exc:
            raise CaseIntegrityError(f"DuckDB validation error for {duck_path}: {exc}") from exc
        finally:
            conn.close()

    def _stage4_audit_chain(self, case_dir: Path, manifest: CaseManifest) -> None:
        repo = SQLiteCaseRepository(case_dir / "case.db", case_dir=case_dir)
        try:
            AuditLogger(repo, case_dir).verify_chain(manifest.case_id)
        except AuditVerificationError as exc:
            raise CaseIntegrityError(f"Audit chain verification failed: {exc}") from exc
        finally:
            repo.close()
