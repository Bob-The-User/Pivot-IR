"""Two-layer AST-sandboxed DuckDB SQL hunting and parameterized hunt runner."""

from __future__ import annotations

import base64
import math
import os
import re
import stat
from collections.abc import Mapping
from datetime import date, datetime, time, timedelta
from decimal import Decimal
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final
from uuid import UUID

import sqlglot
import yaml
from pydantic import ValidationError
from sqlglot import exp
from sqlglot.errors import ParseError

from pivot_ir.core.errors import SQLSandboxError
from pivot_ir.core.models import (
    SQLHuntDefinition,
    SQLQueryResult,
    format_utc_iso,
    parse_utc_iso,
)

if TYPE_CHECKING:
    from pivot_ir.core.protocols import TimelineStore

ALLOWED_HUNT_TABLES: Final[frozenset[str]] = frozenset(
    {"effective_events", "events", "event_entities", "artifact_skew"}
)

_MAX_SQL_LEN: Final[int] = 65536
_MAX_HUNT_FILE_BYTES: Final[int] = 1_048_576

_FORBIDDEN_CTE_NAME_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:sqlite_|duckdb_|pg_|pragma_|information_schema)"
)

_FORBIDDEN_FUNC_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:read_|parquet_|csv_|sqlite_|postgres_|mysql_|iceberg_|delta_|excel_|"
    r"st_read|duckdb_|pragma_|pg_|http|glob$|getenv$|current_setting$|"
    r"current_database$|current_schema$|current_catalog$|current_schemas$|"
    r"version$|query$|query_table$|sniff_csv$|write_log$|sleep_ms$|"
    r"txid_|setseed$|checkpoint$|force_checkpoint$|enable_|disable_|"
    r"json_(?:execute|deserialize|serialize))"
)

_FORBIDDEN_AST_NAMES: Final[tuple[str, ...]] = (
    "Insert",
    "Update",
    "Delete",
    "Create",
    "Drop",
    "Alter",
    "Command",
    "Pragma",
    "Set",
    "Copy",
    "Attach",
    "Detach",
    "Install",
    "Load",
    "Call",
    "Transaction",
    "Merge",
    "Grant",
    "Revoke",
    "Summarize",
    "Describe",
    "Pivot",
    "Export",
    "Into",
)

_FORBIDDEN_AST_TYPES: Final[tuple[type[exp.Expr], ...]] = tuple(
    cls for name in _FORBIDDEN_AST_NAMES if (cls := getattr(exp, name, None)) is not None
)


def _in_scope_ctes(table: exp.Table) -> set[str]:
    """Collect CTE aliases lexically visible to `table` along its ancestor chain."""
    in_scope: set[str] = set()
    curr: exp.Expr | None = table.parent
    child: exp.Expr = table
    came_from_cte: exp.CTE | None = None

    while curr is not None:
        if isinstance(curr, exp.CTE):
            came_from_cte = curr
        with_clause = curr.args.get("with_")
        if isinstance(with_clause, exp.With):
            ctes = [c for c in with_clause.expressions if isinstance(c, exp.CTE)]
            if child is with_clause:
                is_recursive = bool(with_clause.args.get("recursive"))
                if is_recursive:
                    for cte in ctes:
                        if cte.alias_or_name:
                            in_scope.add(cte.alias_or_name.lower())
                else:
                    for cte in ctes:
                        if cte is came_from_cte:
                            break
                        if cte.alias_or_name:
                            in_scope.add(cte.alias_or_name.lower())
            else:
                for cte in ctes:
                    if cte.alias_or_name:
                        in_scope.add(cte.alias_or_name.lower())
        child = curr
        curr = curr.parent

    return in_scope


def validate_hunt_sql(sql: str) -> str:
    """Validate that `sql` is a single, read-only DuckDB query against allowed hunt tables."""
    # Gate 1: size & non-empty
    if not isinstance(sql, str) or not sql.strip():
        raise SQLSandboxError("SQL query cannot be empty.")
    if len(sql) > _MAX_SQL_LEN:
        raise SQLSandboxError(f"SQL query exceeds maximum length of {_MAX_SQL_LEN} characters.")

    # Gate 2: single-statement DuckDB parse
    try:
        statements = sqlglot.parse(sql, read="duckdb")
    except ParseError as exc:
        raise SQLSandboxError(f"Invalid SQL syntax: {exc}") from exc

    if len(statements) != 1 or statements[0] is None:
        raise SQLSandboxError(
            f"SQL sandbox requires exactly 1 statement, got {len(statements)}."
        )

    root = statements[0]

    # Gate 3: root query type & forbidden AST nodes
    if not isinstance(root, (exp.Select, exp.SetOperation)):
        raise SQLSandboxError(
            f"Only SELECT / set-operation queries are permitted, got {type(root).__name__}."
        )
    for node in root.walk():
        if isinstance(node, _FORBIDDEN_AST_TYPES):
            raise SQLSandboxError(
                f"Forbidden SQL statement or clause detected: {type(node).__name__}."
            )

    # Gate 4: CTE alias hygiene
    for cte in root.find_all(exp.CTE):
        alias = cte.alias_or_name
        if not alias:
            raise SQLSandboxError("Unnamed CTE is not permitted.")
        lowered = alias.lower()
        if lowered == "schema_meta" or _FORBIDDEN_CTE_NAME_RE.match(lowered):
            raise SQLSandboxError(f"Forbidden CTE alias: {alias!r}.")

    # Gate 5: Lexically scoped table allowlist
    for table in root.find_all(exp.Table):
        if table.catalog or table.db:
            raise SQLSandboxError(
                f"Qualified table/schema references are not permitted: {table.sql('duckdb')!r}."
            )
        if not isinstance(table.this, exp.Identifier):
            raise SQLSandboxError(
                f"Table-valued functions or non-identifier sources are forbidden: "
                f"{table.sql('duckdb')!r}."
            )
        table_name = table.name.lower()
        allowed = ALLOWED_HUNT_TABLES | _in_scope_ctes(table)
        if table_name not in allowed:
            raise SQLSandboxError(
                f"Table or view {table.name!r} is not in the allowed hunt tables "
                f"{sorted(ALLOWED_HUNT_TABLES)} or in-scope CTEs."
            )

    # Gate 6: Dangerous DuckDB function blocklist
    for fn in root.find_all(exp.Func, exp.Anonymous):
        fname = (fn.name if isinstance(fn, exp.Anonymous) else fn.sql_name()).lower()
        if _FORBIDDEN_FUNC_RE.match(fname):
            raise SQLSandboxError(f"Forbidden DuckDB function: {fname!r}.")

    return sql.strip()


def normalize_cell_value(value: Any) -> Any:
    """Recursively convert DuckDB result cells into JSON-safe Python values."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        return None
    if isinstance(value, datetime):
        return format_utc_iso(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, time):
        return value.isoformat()
    if isinstance(value, timedelta):
        return value.total_seconds()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (list, tuple)):
        return [normalize_cell_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): normalize_cell_value(v) for k, v in value.items()}
    return str(value)


def _split_frontmatter(text: str) -> tuple[dict[str, Any], str] | None:
    """Parse leading YAML frontmatter (`--- ... ---`) from a `.sql` hunt file."""
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return None
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise SQLSandboxError("Unterminated YAML frontmatter in SQL hunt file.")
    yaml_block = "".join(lines[1:end_idx])
    sql_body = "".join(lines[end_idx + 1 :])
    try:
        loaded = yaml.safe_load(yaml_block)
    except yaml.YAMLError as exc:
        raise SQLSandboxError(f"Invalid YAML frontmatter in SQL hunt: {exc}") from exc
    if loaded is None:
        meta: dict[str, Any] = {}
    elif isinstance(loaded, dict):
        meta = dict(loaded)
    else:
        raise SQLSandboxError("SQL hunt YAML frontmatter must be a mapping.")
    return meta, sql_body


def parse_sql_hunt_text(text: str, *, fallback_name: str = "inline") -> SQLHuntDefinition:
    """Parse a parameterized `.sql` hunt string (with optional YAML frontmatter)."""
    split = _split_frontmatter(text)
    if split is None:
        return SQLHuntDefinition(name=fallback_name, sql=text)
    meta, sql_body = split
    meta.setdefault("name", fallback_name)
    meta["sql"] = sql_body
    try:
        return SQLHuntDefinition.model_validate(meta)
    except ValidationError as exc:
        raise SQLSandboxError(f"Invalid SQL hunt definition: {exc}") from exc


def parse_sql_hunt_file(path: Path) -> SQLHuntDefinition:
    """Safely load a `.sql` or `.yaml`/`.yml` hunt file with symlink and size guards."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SQLSandboxError(f"Cannot inspect SQL hunt file {path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise SQLSandboxError(f"SQL hunt file cannot be a symlink: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise SQLSandboxError(f"SQL hunt path must be a regular file: {path}")
    if st.st_size > _MAX_HUNT_FILE_BYTES:
        raise SQLSandboxError(
            f"SQL hunt file exceeds {_MAX_HUNT_FILE_BYTES} bytes: {path}"
        )

    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SQLSandboxError(f"Failed reading SQL hunt file {path}: {exc}") from exc

    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml"}:
        try:
            loaded = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise SQLSandboxError(f"Invalid YAML hunt file {path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise SQLSandboxError(f"YAML hunt file must contain a mapping: {path}")
        data = dict(loaded)
        data.setdefault("name", path.stem)
        try:
            return SQLHuntDefinition.model_validate(data)
        except ValidationError as exc:
            raise SQLSandboxError(f"Invalid YAML hunt definition in {path}: {exc}") from exc

    return parse_sql_hunt_text(text, fallback_name=path.stem)


def _coerce_hunt_param(name: str, expected_type: str, raw_val: Any) -> Any:
    if raw_val is None:
        return None
    if expected_type == "string":
        return str(raw_val)
    if expected_type == "int":
        if isinstance(raw_val, bool):
            raise SQLSandboxError(f"Hunt parameter {name!r} expects int, got bool.")
        try:
            return int(raw_val)
        except (ValueError, TypeError) as exc:
            raise SQLSandboxError(
                f"Hunt parameter {name!r} expects int, got {raw_val!r}."
            ) from exc
    if expected_type == "float":
        if isinstance(raw_val, bool):
            raise SQLSandboxError(f"Hunt parameter {name!r} expects float, got bool.")
        try:
            val = float(raw_val)
        except (ValueError, TypeError) as exc:
            raise SQLSandboxError(
                f"Hunt parameter {name!r} expects float, got {raw_val!r}."
            ) from exc
        if not math.isfinite(val):
            raise SQLSandboxError(f"Hunt parameter {name!r} must be a finite float.")
        return val
    if expected_type == "bool":
        if isinstance(raw_val, bool):
            return raw_val
        if isinstance(raw_val, str):
            lowered = raw_val.strip().lower()
            if lowered in {"true", "1", "yes"}:
                return True
            if lowered in {"false", "0", "no"}:
                return False
        raise SQLSandboxError(f"Hunt parameter {name!r} expects bool, got {raw_val!r}.")
    if expected_type == "timestamp":
        if isinstance(raw_val, datetime):
            return format_utc_iso(raw_val)
        try:
            return format_utc_iso(parse_utc_iso(str(raw_val)))
        except ValueError as exc:
            raise SQLSandboxError(
                f"Hunt parameter {name!r} expects ISO-8601 timestamp, got {raw_val!r}."
            ) from exc
    raise SQLSandboxError(f"Unsupported hunt parameter type: {expected_type!r}")


def run_sql_hunt(
    timeline: TimelineStore,
    hunt: SQLHuntDefinition,
    params: Mapping[str, Any] | None = None,
    *,
    case_id: str | None = None,
    max_rows: int | None = None,
    max_bytes: int = 2 * 1024 * 1024,
    timeout_seconds: float | None = None,
) -> SQLQueryResult:
    """Validate and execute a parameterized SQL hunt via `TimelineStore`."""
    validated_sql = validate_hunt_sql(hunt.sql)
    provided = dict(params or {})

    spec_by_name = {p.name: p for p in hunt.params}
    unknown = sorted(set(provided.keys()) - set(spec_by_name.keys()))
    if unknown:
        raise SQLSandboxError(f"Unknown hunt parameter(s): {unknown}")

    bound: dict[str, Any] = {}
    for spec in hunt.params:
        if spec.name in provided:
            raw_val = provided[spec.name]
        elif spec.name == "case_id" and case_id is not None:
            raw_val = case_id
        elif spec.default is not None:
            raw_val = spec.default
        elif spec.required:
            raise SQLSandboxError(f"Missing required hunt parameter: {spec.name!r}")
        else:
            bound[spec.name] = None
            continue

        bound[spec.name] = _coerce_hunt_param(spec.name, spec.type, raw_val)

    effective_limit = max_rows if max_rows is not None else hunt.default_limit
    effective_timeout = (
        timeout_seconds if timeout_seconds is not None else hunt.timeout_seconds
    )

    return timeline.execute_sandboxed_query(
        validated_sql,
        params=bound or None,
        timeout_seconds=effective_timeout,
        max_rows=effective_limit,
        max_bytes=max_bytes,
    )
