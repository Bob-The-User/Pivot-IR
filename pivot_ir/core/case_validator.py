"""Fail-closed 4-stage validator for portable Pivot-IR case directories."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from pathlib import Path
from typing import Final

import duckdb

from pivot_ir.core.audit import AuditLogger, load_case_manifest
from pivot_ir.core.canonicalize import canonical_json
from pivot_ir.core.duckdb_store import (
    CURRENT_DUCKDB_SCHEMA_VERSION,
    EFFECTIVE_EVENTS_VIEW_SQL,
    HARDENED_DUCKDB_CONFIG,
)
from pivot_ir.core.errors import AuditVerificationError, CaseIntegrityError
from pivot_ir.core.models import (
    CASE_ID_RE,
    POLICY_BOOL_SETTING_KEYS,
    CaseManifest,
    ProposalStatus,
    ValidationReport,
    parse_utc_iso,
)
from pivot_ir.core.sqlite_store import (
    CANONICAL_AUDIT_TRIGGERS,
    CANONICAL_SQLITE_TABLES,
    CURRENT_SQLITE_SCHEMA_VERSION,
    SQLiteCaseRepository,
    validate_confined_relpath,
    verify_audit_trigger_ddl,
)

_UNTRUSTED_CUSTOMIZATION_DIRS: Final[frozenset[str]] = frozenset(
    {"rules", "skills", "agents", "pipelines", "wrappers", "hunts", "normalizers"}
)
_ALIAS_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"^\[\[PIVOT_ALIAS:[A-Z0-9]+_[0-9]{4,}\]\]$"
)
_REQUIRED_CASE_FILES: Final[tuple[str, ...]] = ("case.json", "case.db", "analytics.duckdb")
_REQUIRED_CASE_DIRS: Final[tuple[str, ...]] = ("artifacts", "notes", "reports")
_REQUIRED_DUCKDB_TABLES: Final[frozenset[str]] = frozenset(
    {"events", "event_entities", "artifact_skew", "schema_meta"}
)
_ALLOWED_DUCKDB_OBJECTS: Final[frozenset[str]] = _REQUIRED_DUCKDB_TABLES | {"effective_events"}
_VIRTUAL_TABLE_RE: Final[re.Pattern[str]] = re.compile(r"\bVIRTUAL\s+TABLE\b")


class CaseValidator:
    """Validates portable case bundles against tampering, symlinks, and hostile DB payloads."""

    def validate(
        self,
        case_dir: Path,
        *,
        reset_proposals: bool = True,
        repair_view: bool = True,
        duckdb_conn: duckdb.DuckDBPyConnection | None = None,
    ) -> ValidationReport:
        """Run all 4 fail-closed validation stages before mounting a case directory."""
        warnings, manifest = self._stage1_filesystem_and_manifest(case_dir)
        proposals_reset = self._stage2_sqlite_audit_and_split_brain(
            case_dir,
            manifest,
            reset_proposals=reset_proposals,
        )
        self._stage3_duckdb_audit(
            case_dir,
            repair_view=repair_view,
            expected_case_id=manifest.case_id,
            duckdb_conn=duckdb_conn,
        )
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

        if not CASE_ID_RE.fullmatch(manifest.case_id):
            raise CaseIntegrityError(f"Invalid case_id in manifest: {manifest.case_id!r}")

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

            fk_rows = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_rows:
                raise CaseIntegrityError(
                    f"SQLite foreign_key_check failed for {db_path}: {len(fk_rows)} violation(s)."
                )

            ver_row = conn.execute("PRAGMA user_version").fetchone()
            user_ver = int(ver_row[0]) if ver_row is not None else 0
            if user_ver < 1 or user_ver > CURRENT_SQLITE_SCHEMA_VERSION:
                raise CaseIntegrityError(f"Unsupported SQLite user_version={user_ver} in {db_path}")

            master_rows = conn.execute(
                "SELECT type, name, tbl_name, sql FROM sqlite_master"
            ).fetchall()

            found_triggers: set[str] = set()
            found_tables: set[str] = set()
            for row in master_rows:
                obj_type = str(row["type"])
                name = str(row["name"])
                tbl_name = str(row["tbl_name"])
                raw_sql = str(row["sql"]) if row["sql"] is not None else None
                sql_upper = (raw_sql or "").upper()

                if obj_type == "view":
                    raise CaseIntegrityError(f"Unexpected SQLite VIEW in case.db: {name!r}")
                if obj_type == "table":
                    if _VIRTUAL_TABLE_RE.search(sql_upper) is not None:
                        raise CaseIntegrityError(
                            f"Unexpected SQLite VIRTUAL TABLE in case.db: {name!r}"
                        )
                    found_tables.add(name)
                if obj_type == "trigger":
                    if name not in CANONICAL_AUDIT_TRIGGERS:
                        raise CaseIntegrityError(f"Unexpected SQLite trigger in case.db: {name!r}")
                    if not verify_audit_trigger_ddl(name, tbl_name, raw_sql):
                        raise CaseIntegrityError(
                            f"Neutered or misbound audit trigger in case.db: {name!r}"
                        )
                    found_triggers.add(name)

            extra_tables = found_tables - (CANONICAL_SQLITE_TABLES | {"sqlite_sequence"})
            if extra_tables:
                raise CaseIntegrityError(
                    f"Unexpected SQLite table(s) in case.db: {sorted(extra_tables)}"
                )
            missing_tables = CANONICAL_SQLITE_TABLES - found_tables
            if missing_tables:
                raise CaseIntegrityError(
                    f"Missing required SQLite table(s) in case.db: {sorted(missing_tables)}"
                )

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

            try:
                db_settings = json.loads(str(crow["settings_json"]))
            except (json.JSONDecodeError, TypeError) as exc:
                raise CaseIntegrityError(
                    f"Malformed settings_json in case.db cases table: {exc}"
                ) from exc
            if not isinstance(db_settings, dict):
                raise CaseIntegrityError(
                    "Invalid settings_json in case.db cases table: expected JSON object."
                )
            if canonical_json(db_settings) != canonical_json(manifest.settings):
                raise CaseIntegrityError(
                    "Split-brain settings mismatch between case.json and case.db cases table."
                )
            for key in POLICY_BOOL_SETTING_KEYS:
                if key in db_settings and type(db_settings[key]) is not bool:
                    raise CaseIntegrityError(
                        f"Policy setting {key!r} must be a JSON boolean, "
                        f"got {type(db_settings[key]).__name__}."
                    )
                if key in manifest.settings and type(manifest.settings[key]) is not bool:
                    raise CaseIntegrityError(
                        f"Manifest policy setting {key!r} must be a JSON boolean, "
                        f"got {type(manifest.settings[key]).__name__}."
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

            for ent_row in conn.execute(
                "SELECT id, alias_token FROM entities WHERE alias_token IS NOT NULL"
            ).fetchall():
                alias_tok = str(ent_row["alias_token"])
                if not _ALIAS_TOKEN_RE.fullmatch(alias_tok):
                    raise CaseIntegrityError(
                        f"Invalid entity alias_token for {ent_row['id']!r}: {alias_tok!r}"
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
        except CaseIntegrityError:
            raise
        except sqlite3.DatabaseError as exc:
            raise CaseIntegrityError(
                f"SQLite validation error for {db_path}: {exc}"
            ) from exc
        finally:
            conn.close()

    def _stage3_duckdb_audit(
        self,
        case_dir: Path,
        *,
        repair_view: bool,
        expected_case_id: str | None = None,
        duckdb_conn: duckdb.DuckDBPyConnection | None = None,
    ) -> None:
        duck_path = case_dir / "analytics.duckdb"
        if duckdb_conn is not None:
            conn = duckdb_conn.cursor()
        else:
            try:
                conn = duckdb.connect(str(duck_path), config=dict(HARDENED_DUCKDB_CONFIG))
            except duckdb.Error as exc:
                raise CaseIntegrityError(f"Failed to open DuckDB store {duck_path}: {exc}") from exc

        try:
            tables = conn.execute(
                """
                SELECT table_schema, table_name, table_type
                FROM information_schema.tables
                WHERE table_catalog = current_database()
                  AND table_schema NOT IN ('information_schema', 'pg_catalog')
                """
            ).fetchall()
            found: dict[str, str] = {}
            for schema_name, table_name, table_type in tables:
                if str(schema_name) != "main":
                    raise CaseIntegrityError(
                        f"Unexpected non-main DuckDB schema {schema_name!r} "
                        f"(object {table_name!r}) in analytics.duckdb."
                    )
                found[str(table_name)] = str(table_type)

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

            if expected_case_id is not None:
                mismatch = conn.execute(
                    "SELECT COUNT(*) FROM events WHERE case_id != ?",
                    [expected_case_id],
                ).fetchone()
                if mismatch is not None and int(mismatch[0]) > 0:
                    raise CaseIntegrityError(
                        f"DuckDB events contain rows for unexpected case_id "
                        f"(expected {expected_case_id!r})."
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
