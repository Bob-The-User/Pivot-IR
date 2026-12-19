"""Strict YAML DAG schema, Kahn topological sort, and safe `${...}` template resolver."""

from __future__ import annotations

import heapq
import math
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, Literal

import yaml
from pydantic import Field, ValidationError, model_validator

from pivot_ir.core.canonicalize import canonical_json, sha256_tuple
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import PipelineError
from pivot_ir.core.models import StrictModel

_PIPELINE_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_PARAM_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_PLACEHOLDER_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\$\{([^{}]+)\}")
_PARAM_EXPR_RE: Final[re.Pattern[str]] = re.compile(r"^params\.([a-zA-Z_][a-zA-Z0-9_]*)$")
_STEP_EXPR_RE: Final[re.Pattern[str]] = re.compile(
    r"^steps\.([a-z0-9][a-z0-9_-]{0,63})\.([a-z_]+)$"
)
_MAX_PIPELINE_FILE_BYTES: Final[int] = 1_048_576

ALLOWED_STEP_OUTPUT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "artifact_id",
        "artifact_sha256",
        "events_inserted",
        "entities_extracted",
        "edges_created",
        "row_count",
    }
)


def _extract_placeholders(text: str) -> list[tuple[str, bool]]:
    """Return list of `(inner_expr, is_full_string)` pairs; reject unclosed `${`."""
    if "${" not in text:
        return []
    found: list[tuple[str, bool]] = []
    idx = 0
    while True:
        start = text.find("${", idx)
        if start == -1:
            break
        end = text.find("}", start + 2)
        if end == -1:
            raise ValueError(f"Unclosed template placeholder in {text!r}.")
        inner = text[start + 2 : end]
        nested = inner.find("${")
        if nested != -1:
            raise ValueError(f"Nested template placeholders are prohibited in {text!r}.")
        is_full = start == 0 and end == len(text) - 1
        found.append((inner, is_full))
        idx = end + 1
    return found


def _parse_placeholder_expr(expr: str) -> tuple[Literal["param", "step"], str, str | None]:
    """Parse a single `${...}` inner expression into a validated reference tuple."""
    param_match = _PARAM_EXPR_RE.fullmatch(expr)
    if param_match is not None:
        name = param_match.group(1)
        if name.startswith("__"):
            raise ValueError(f"Dunder template expression rejected: ${{{expr}}}")
        return ("param", name, None)
    step_match = _STEP_EXPR_RE.fullmatch(expr)
    if step_match is not None:
        step_id, field = step_match.group(1), step_match.group(2)
        if field not in ALLOWED_STEP_OUTPUT_FIELDS:
            raise ValueError(
                f"Disallowed step output field {field!r} in ${{{expr}}}; "
                f"allowed: {sorted(ALLOWED_STEP_OUTPUT_FIELDS)}."
            )
        return ("step", step_id, field)
    raise ValueError(
        f"Unsupported template expression ${{{expr}}}; "
        "only ${{params.<name>}} and ${{steps.<step_id>.<field>}} are permitted."
    )


def _iter_template_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        items: list[str] = []
        for v in value.values():
            items.extend(_iter_template_strings(v))
        return items
    if isinstance(value, list):
        items = []
        for v in value:
            items.extend(_iter_template_strings(v))
        return items
    return []


class PipelineParamSpec(StrictModel):
    """Parameter declaration for a deterministic YAML pipeline."""

    name: str
    type: Literal["string", "int", "float", "bool", "path", "artifact_id"] = "string"
    required: bool = True
    default: Any = None
    description: str = ""

    @model_validator(mode="after")
    def _validate_param(self) -> PipelineParamSpec:
        if not _PARAM_NAME_RE.fullmatch(self.name) or self.name.startswith("__"):
            raise ValueError(
                f"Invalid pipeline parameter name {self.name!r}; "
                "expected ^[a-zA-Z_][a-zA-Z0-9_]*$ (no leading '__')."
            )
        return self


class PipelineStep(StrictModel):
    """Single deterministic step inside a YAML pipeline DAG."""

    id: str
    kind: Literal["ingest", "sql_hunt", "cli_wrapper"]
    depends_on: list[str] = Field(default_factory=list)
    description: str = ""

    # ingest fields
    source_path: str | None = None
    format_name: str | None = None
    mapping_path: str | None = None
    assumed_tz: str = "UTC"
    clock_skew_ms: int | str = 0
    force: bool = False

    # sql_hunt fields
    hunt: str | None = None
    max_rows: int | None = Field(default=None, ge=1)
    timeout_seconds: float | None = Field(default=None, gt=0)

    # cli_wrapper fields
    wrapper: str | None = None

    # shared step params (sql_hunt or cli_wrapper)
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_step(self) -> PipelineStep:
        if not _PIPELINE_NAME_RE.fullmatch(self.id):
            raise ValueError(
                f"Invalid pipeline step id {self.id!r}; expected ^[a-z0-9][a-z0-9_-]{{0,63}}$."
            )
        if len(set(self.depends_on)) != len(self.depends_on):
            raise ValueError(f"Step {self.id!r} contains duplicate depends_on entries.")
        if self.id in self.depends_on:
            raise ValueError(f"Step {self.id!r} cannot depend on itself.")

        if self.kind == "ingest":
            if not self.source_path:
                raise ValueError(f"Ingest step {self.id!r} requires 'source_path'.")
            if self.hunt is not None or self.wrapper is not None:
                raise ValueError(
                    f"Ingest step {self.id!r} cannot specify 'hunt' or 'wrapper'."
                )
        elif self.kind == "sql_hunt":
            if not self.hunt:
                raise ValueError(f"SQL hunt step {self.id!r} requires 'hunt'.")
            if (
                self.source_path is not None
                or self.wrapper is not None
                or self.mapping_path is not None
            ):
                raise ValueError(
                    f"SQL hunt step {self.id!r} cannot specify "
                    "'source_path', 'mapping_path', or 'wrapper'."
                )
        elif self.kind == "cli_wrapper":
            if not self.wrapper:
                raise ValueError(f"CLI wrapper step {self.id!r} requires 'wrapper'.")
            if (
                self.source_path is not None
                or self.hunt is not None
                or self.mapping_path is not None
            ):
                raise ValueError(
                    f"CLI wrapper step {self.id!r} cannot specify "
                    "'source_path', 'mapping_path', or 'hunt'."
                )
        return self


class PipelineDefinition(StrictModel):
    """Validated, cycle-free declarative YAML pipeline DAG."""

    name: str
    version: str = "1.0"
    description: str = ""
    params: list[PipelineParamSpec] = Field(default_factory=list)
    steps: list[PipelineStep] = Field(min_length=1)

    @model_validator(mode="after")
    def _validate_dag_and_templates(self) -> PipelineDefinition:
        if not _PIPELINE_NAME_RE.fullmatch(self.name):
            raise ValueError(
                f"Invalid pipeline name {self.name!r}; expected ^[a-z0-9][a-z0-9_-]{{0,63}}$."
            )

        param_names: set[str] = set()
        for p in self.params:
            if p.name in param_names:
                raise ValueError(f"Duplicate pipeline parameter name: {p.name!r}")
            param_names.add(p.name)

        steps_by_id: dict[str, PipelineStep] = {}
        decl_index: dict[str, int] = {}
        for idx, step in enumerate(self.steps):
            if step.id in steps_by_id:
                raise ValueError(f"Duplicate pipeline step id: {step.id!r}")
            steps_by_id[step.id] = step
            decl_index[step.id] = idx

        for step in self.steps:
            for dep in step.depends_on:
                if dep not in steps_by_id:
                    raise ValueError(
                        f"Step {step.id!r} depends on unknown step {dep!r}."
                    )

        # Verify acyclicity via deterministic Kahn topological sort
        ordered_ids = self._kahn_sort(steps_by_id, decl_index)

        # Compute transitive ancestors for each step
        ancestors: dict[str, set[str]] = {}
        for sid in ordered_ids:
            anc: set[str] = set()
            for dep in steps_by_id[sid].depends_on:
                anc.add(dep)
                anc.update(ancestors[dep])
            ancestors[sid] = anc

        # Statically validate all ${...} template placeholders
        for step in self.steps:
            values_to_check: list[Any] = [
                step.source_path,
                step.format_name,
                step.mapping_path,
                step.assumed_tz,
                step.clock_skew_ms,
                step.hunt,
                step.wrapper,
                step.params,
            ]
            for val in values_to_check:
                for text in _iter_template_strings(val):
                    for expr, _is_full in _extract_placeholders(text):
                        ref_kind, ref_name, _ref_field = _parse_placeholder_expr(expr)
                        if ref_kind == "param":
                            if ref_name not in param_names:
                                raise ValueError(
                                    f"Step {step.id!r} references undeclared parameter "
                                    f"{ref_name!r} in ${{{expr}}}."
                                )
                        else:
                            if ref_name not in ancestors[step.id]:
                                raise ValueError(
                                    f"Step {step.id!r} references non-ancestor step "
                                    f"{ref_name!r} in ${{{expr}}}."
                                )

        return self

    @staticmethod
    def _kahn_sort(
        steps_by_id: Mapping[str, PipelineStep],
        decl_index: Mapping[str, int],
    ) -> list[str]:
        in_degree: dict[str, int] = {sid: len(s.depends_on) for sid, s in steps_by_id.items()}
        dependents: dict[str, list[str]] = {sid: [] for sid in steps_by_id}
        for sid, step in steps_by_id.items():
            for dep in step.depends_on:
                dependents[dep].append(sid)

        heap: list[tuple[int, str]] = [
            (decl_index[sid], sid) for sid, deg in in_degree.items() if deg == 0
        ]
        heapq.heapify(heap)

        ordered: list[str] = []
        while heap:
            _idx, sid = heapq.heappop(heap)
            ordered.append(sid)
            for child in dependents[sid]:
                in_degree[child] -= 1
                if in_degree[child] == 0:
                    heapq.heappush(heap, (decl_index[child], child))

        if len(ordered) != len(steps_by_id):
            cycle_nodes = sorted(set(steps_by_id.keys()) - set(ordered))
            raise ValueError(f"Cycle detected in pipeline DAG involving steps: {cycle_nodes}")
        return ordered

    def execution_order(self) -> list[PipelineStep]:
        """Return steps in deterministic Kahn topological order."""
        steps_by_id = {s.id: s for s in self.steps}
        decl_index = {s.id: idx for idx, s in enumerate(self.steps)}
        return [steps_by_id[sid] for sid in self._kahn_sort(steps_by_id, decl_index)]

    def content_sha256(self) -> str:
        """Compute deterministic SHA-256 pinning this pipeline definition."""
        return sha256_tuple("pipeline_def", canonical_json(self.model_dump(mode="json")))


def resolve_step_value(
    value: Any,
    *,
    params: Mapping[str, Any],
    step_outputs: Mapping[str, Mapping[str, Any]],
) -> Any:
    """Safely resolve `${params.*}` and `${steps.<id>.<field>}` placeholders."""
    if isinstance(value, Mapping):
        return {
            str(k): resolve_step_value(v, params=params, step_outputs=step_outputs)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [
            resolve_step_value(item, params=params, step_outputs=step_outputs)
            for item in value
        ]
    if not isinstance(value, str):
        return value
    if "${" not in value:
        return value

    try:
        tokens = _extract_placeholders(value)
    except ValueError as exc:
        raise PipelineError(str(exc)) from exc

    def _lookup(expr: str) -> Any:
        try:
            ref_kind, ref_name, ref_field = _parse_placeholder_expr(expr)
        except ValueError as exc:
            raise PipelineError(str(exc)) from exc

        if ref_kind == "param":
            if ref_name not in params:
                raise PipelineError(f"Unbound pipeline parameter: {ref_name!r}")
            return params[ref_name]

        if ref_field is None:
            raise PipelineError(f"Missing field name in step reference: {expr!r}")
        if ref_name not in step_outputs:
            raise PipelineError(f"Missing outputs for ancestor step: {ref_name!r}")
        outputs = step_outputs[ref_name]
        if ref_field not in outputs:
            raise PipelineError(
                f"Step {ref_name!r} does not expose output field {ref_field!r}."
            )
        return outputs[ref_field]

    if len(tokens) == 1 and tokens[0][1]:
        return _lookup(tokens[0][0])

    def _replace(match: re.Match[str]) -> str:
        resolved = _lookup(match.group(1))
        return "" if resolved is None else str(resolved)

    return _PLACEHOLDER_TOKEN_RE.sub(_replace, value)


def _coerce_pipeline_param(spec: PipelineParamSpec, raw_val: Any) -> Any:
    if raw_val is None:
        return None
    if spec.type in {"string", "path", "artifact_id"}:
        return str(raw_val)
    if spec.type == "int":
        if isinstance(raw_val, bool):
            raise PipelineError(f"Pipeline parameter {spec.name!r} expects int, got bool.")
        try:
            return int(raw_val)
        except (ValueError, TypeError) as exc:
            raise PipelineError(
                f"Pipeline parameter {spec.name!r} expects int, got {raw_val!r}."
            ) from exc
    if spec.type == "float":
        if isinstance(raw_val, bool):
            raise PipelineError(f"Pipeline parameter {spec.name!r} expects float, got bool.")
        try:
            fval = float(raw_val)
        except (ValueError, TypeError) as exc:
            raise PipelineError(
                f"Pipeline parameter {spec.name!r} expects float, got {raw_val!r}."
            ) from exc
        if not math.isfinite(fval):
            raise PipelineError(f"Pipeline parameter {spec.name!r} must be a finite float.")
        return fval
    if spec.type == "bool":
        if isinstance(raw_val, bool):
            return raw_val
        if isinstance(raw_val, str):
            lowered = raw_val.strip().lower()
            if lowered in {"true", "1", "yes"}:
                return True
            if lowered in {"false", "0", "no"}:
                return False
        raise PipelineError(f"Pipeline parameter {spec.name!r} expects bool, got {raw_val!r}.")
    raise PipelineError(f"Unsupported pipeline parameter type: {spec.type!r}")


def validate_pipeline_params(
    pipeline: PipelineDefinition,
    raw_params: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Validate and coerce caller-supplied parameters against `pipeline.params`."""
    provided = dict(raw_params or {})
    spec_by_name = {p.name: p for p in pipeline.params}
    unknown = sorted(set(provided.keys()) - set(spec_by_name.keys()))
    if unknown:
        raise PipelineError(f"Unknown parameter(s) for pipeline {pipeline.name!r}: {unknown}")

    bound: dict[str, Any] = {}
    for spec in pipeline.params:
        if spec.name in provided:
            val = provided[spec.name]
        elif spec.default is not None:
            val = spec.default
        elif spec.required:
            raise PipelineError(
                f"Missing required parameter {spec.name!r} for pipeline {pipeline.name!r}."
            )
        else:
            bound[spec.name] = None
            continue
        bound[spec.name] = _coerce_pipeline_param(spec, val)
    return bound


def check_ingest_path_not_protected(path: Path, config: GlobalConfig) -> None:
    """Reject pipeline ingest paths targeting `vault.enc` or `runtime_dir`."""
    resolved = path.expanduser().resolve()
    vault_path = config.resolved_vault_path().resolve()
    runtime_dir = config.runtime_dir.resolve()
    if resolved == vault_path:
        raise PipelineError(f"Pipeline ingest access to vault file {vault_path} is prohibited.")
    if resolved == runtime_dir or resolved.is_relative_to(runtime_dir):
        raise PipelineError(
            f"Pipeline ingest access to runtime directory {runtime_dir} is prohibited."
        )


def load_pipeline_file(path: Path) -> PipelineDefinition:
    """Safely load a `PipelineDefinition` YAML file with symlink and size guards."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise PipelineError(f"Cannot inspect pipeline file {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PipelineError(f"Pipeline file must be a regular non-symlink file: {path}")
    if st.st_size > _MAX_PIPELINE_FILE_BYTES:
        raise PipelineError(f"Pipeline file exceeds {_MAX_PIPELINE_FILE_BYTES} bytes: {path}")
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise PipelineError(f"Failed reading pipeline YAML {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise PipelineError(f"Pipeline YAML must be a mapping: {path}")
    try:
        return PipelineDefinition.model_validate(loaded)
    except ValidationError as exc:
        raise PipelineError(f"Invalid pipeline definition in {path}: {exc}") from exc
