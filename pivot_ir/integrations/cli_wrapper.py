"""Hardened `SubprocessBackend`, declarative YAML CLI wrappers, and Pointer-First runner."""

from __future__ import annotations

import hashlib
import io
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal

import yaml
from pydantic import Field, ValidationError, model_validator

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.canonicalize import canonical_json, sha256_tuple
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import ToolExecutionError
from pivot_ir.core.models import (
    ApprovalStatus,
    Artifact,
    ExecutionResult,
    IngestStatus,
    RiskTier,
    StrictModel,
    ToolOutputPointer,
    new_prefixed_id,
)
from pivot_ir.core.protocols import ExecutionBackend
from pivot_ir.policy.engine import PolicyEngine, PolicyRequest

if TYPE_CHECKING:
    from pivot_ir.ingest.service import IngestionService

_WRAPPER_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_PARAM_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_BINARY_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$")
_CHECKSUM_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(\S+)$")
_READ_CHUNK_BYTES: Final[int] = 16384
_MAX_WRAPPER_FILE_BYTES: Final[int] = 1_048_576
_MAX_CHECKSUMS_FILE_BYTES: Final[int] = 1_048_576


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate an entire subprocess process group via `SIGKILL` with safe fallback."""
    try:
        pgid = os.getpgid(proc.pid)
    except (ProcessLookupError, PermissionError, OSError):
        pgid = None
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass


class SubprocessBackend:
    """Process-group isolated `ExecutionBackend` with byte caps and timeout enforcement."""

    def execute(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
        cwd: Path,
        timeout_seconds: float,
        max_output_bytes: int,
    ) -> ExecutionResult:
        """Execute `argv` safely with `shell=False`, scrubbed `env`, and group `SIGKILL`."""
        if not argv:
            raise ToolExecutionError("Subprocess argv cannot be empty.")
        clean_argv: list[str] = []
        for token in argv:
            if not isinstance(token, str) or "\x00" in token:
                raise ToolExecutionError(f"Invalid argv token: {token!r}")
            clean_argv.append(token)

        if timeout_seconds <= 0:
            raise ToolExecutionError("timeout_seconds must be > 0.")
        if max_output_bytes <= 0:
            raise ToolExecutionError("max_output_bytes must be > 0.")

        try:
            cwd_stat = os.lstat(cwd)
        except OSError as exc:
            raise ToolExecutionError(f"Invalid working directory {cwd}: {exc}") from exc
        if stat.S_ISLNK(cwd_stat.st_mode) or not stat.S_ISDIR(cwd_stat.st_mode):
            raise ToolExecutionError(f"Working directory must be a non-symlink directory: {cwd}")

        started = time.monotonic()
        deadline = started + timeout_seconds

        try:
            proc = subprocess.Popen(  # noqa: S603
                clean_argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(cwd),
                env=dict(env),
                start_new_session=True,
            )
        except OSError as exc:
            raise ToolExecutionError(f"Failed spawning {clean_argv[0]!r}: {exc}") from exc

        stdout_buf = bytearray()
        stderr_buf = bytearray()
        total_bytes = 0
        truncated = False
        timed_out = False
        lock = threading.Lock()

        def _drain(stream: Any, target: bytearray) -> None:
            nonlocal total_bytes, truncated
            try:
                while True:
                    chunk = stream.read(_READ_CHUNK_BYTES)
                    if not chunk:
                        break
                    should_kill = False
                    with lock:
                        remaining = max_output_bytes - total_bytes
                        if remaining <= 0:
                            truncated = True
                            should_kill = True
                        elif len(chunk) > remaining:
                            target.extend(chunk[:remaining])
                            total_bytes += remaining
                            truncated = True
                            should_kill = True
                        else:
                            target.extend(chunk)
                            total_bytes += len(chunk)
                    if should_kill:
                        _kill_process_group(proc)
                        break
            finally:
                try:
                    stream.close()
                except OSError:
                    pass

        if proc.stdout is None or proc.stderr is None:
            _kill_process_group(proc)
            raise ToolExecutionError("Subprocess pipes were not initialized.")
        t_out = threading.Thread(target=_drain, args=(proc.stdout, stdout_buf), daemon=True)
        t_err = threading.Thread(target=_drain, args=(proc.stderr, stderr_buf), daemon=True)
        t_out.start()
        t_err.start()

        try:
            remaining_sec = max(0.0, deadline - time.monotonic())
            returncode = proc.wait(timeout=remaining_sec)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                returncode = proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                returncode = -signal.SIGKILL

        # Ensure reader threads finish draining or observe pipe closure.
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

        duration_ms = max(0, int((time.monotonic() - started) * 1000))
        return ExecutionResult(
            argv=clean_argv,
            returncode=int(returncode),
            stdout=bytes(stdout_buf).decode("utf-8", errors="replace"),
            stderr=bytes(stderr_buf).decode("utf-8", errors="replace"),
            timed_out=timed_out,
            truncated=truncated,
            duration_ms=duration_ms,
        )


class CLIWrapperParamSpec(StrictModel):
    """Typed parameter definition for a declarative YAML CLI wrapper."""

    name: str
    type: Literal["artifact_path", "path", "int", "enum", "ioc_string", "bool"]
    required: bool = True
    default: Any = None
    choices: list[str] = Field(default_factory=list)
    min_value: int | None = None
    max_value: int | None = None
    max_length: int = Field(default=512, ge=1, le=4096)
    description: str = ""

    @model_validator(mode="after")
    def _validate_spec(self) -> CLIWrapperParamSpec:
        if not _PARAM_NAME_RE.fullmatch(self.name):
            raise ValueError(
                f"Invalid wrapper parameter name {self.name!r}; expected ^[a-zA-Z_][a-zA-Z0-9_]*$."
            )
        if self.type == "enum" and not self.choices:
            raise ValueError(f"Enum parameter {self.name!r} must declare non-empty choices.")
        if (
            self.min_value is not None
            and self.max_value is not None
            and self.min_value > self.max_value
        ):
            raise ValueError(f"Parameter {self.name!r} has min_value > max_value.")
        return self


class CLIWrapperArgSpec(StrictModel):
    """Single argv token specification inside a declarative YAML CLI wrapper."""

    kind: Literal["literal", "param", "flag_param", "bool_flag", "end_of_options"]
    value: str | None = None
    param: str | None = None
    flag: str | None = None
    join_equals: bool = False

    @model_validator(mode="after")
    def _validate_arg(self) -> CLIWrapperArgSpec:
        for field_name, val in (
            ("value", self.value),
            ("param", self.param),
            ("flag", self.flag),
        ):
            if val is not None and "\x00" in val:
                raise ValueError(f"Arg field {field_name!r} cannot contain NUL bytes.")

        if self.kind == "literal":
            if self.value is None:
                raise ValueError("Arg kind 'literal' requires 'value'.")
        elif self.kind == "param":
            if not self.param:
                raise ValueError("Arg kind 'param' requires 'param'.")
        elif self.kind == "flag_param":
            if not self.param or not self.flag or not self.flag.startswith("-"):
                raise ValueError(
                    "Arg kind 'flag_param' requires 'param' and a 'flag' starting with '-'."
                )
        elif self.kind == "bool_flag":
            if not self.param or not self.flag or not self.flag.startswith("-"):
                raise ValueError(
                    "Arg kind 'bool_flag' requires 'param' and a 'flag' starting with '-'."
                )
        return self


class CLIWrapperDefinition(StrictModel):
    """Declarative YAML specification for a sandboxed local forensic CLI wrapper."""

    name: str
    version: str = "1.0"
    description: str = ""
    binary: str
    risk_tier: RiskTier = RiskTier.LOCAL_SANDBOX
    uploads_raw_artifact: bool = False
    timeout_seconds: float = Field(default=60.0, gt=0, le=600.0)
    max_output_bytes: int = Field(default=16 * 1024 * 1024, ge=1024, le=256 * 1024 * 1024)
    expected_exit_codes: list[int] = Field(default_factory=lambda: [0])
    output_normalizer: str | None = None
    output_filename_ext: str = ".txt"
    params: list[CLIWrapperParamSpec] = Field(default_factory=list)
    args: list[CLIWrapperArgSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_definition(self) -> CLIWrapperDefinition:
        if not _WRAPPER_NAME_RE.fullmatch(self.name):
            raise ValueError(
                f"Invalid wrapper name {self.name!r}; expected ^[a-z0-9][a-z0-9_-]{{0,63}}$."
            )
        if not _BINARY_NAME_RE.fullmatch(self.binary) or ".." in self.binary:
            raise ValueError(
                f"Invalid bare binary name {self.binary!r}; paths and '..' are prohibited."
            )
        if not self.expected_exit_codes:
            raise ValueError("expected_exit_codes cannot be empty.")
        if (
            not self.output_filename_ext.startswith(".")
            or "/" in self.output_filename_ext
            or "\\" in self.output_filename_ext
            or ".." in self.output_filename_ext
        ):
            raise ValueError(f"Invalid output_filename_ext: {self.output_filename_ext!r}")

        param_names: set[str] = set()
        for spec in self.params:
            if spec.name in param_names:
                raise ValueError(f"Duplicate wrapper parameter name: {spec.name!r}")
            param_names.add(spec.name)

        for arg in self.args:
            if arg.param is not None and arg.param not in param_names:
                raise ValueError(
                    f"Arg references undeclared wrapper parameter {arg.param!r}."
                )
        return self

    def schema_hash(self) -> str:
        """Compute deterministic SHA-256 hash pinning this wrapper schema against rug-pulls."""
        return sha256_tuple("wrapper_schema", canonical_json(self.model_dump(mode="json")))


class ResolvedBinary(StrictModel):
    """Metadata returned by 3-tier wrapper binary resolution."""

    binary: str
    path: Path
    source: Literal["pixi", "local_verified", "path"]
    sha256: str | None = None


def load_cli_wrapper_file(path: Path) -> CLIWrapperDefinition:
    """Safely load a `CLIWrapperDefinition` YAML file with symlink and size guards."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ToolExecutionError(f"Cannot inspect CLI wrapper file {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ToolExecutionError(f"CLI wrapper file must be a regular non-symlink file: {path}")
    if st.st_size > _MAX_WRAPPER_FILE_BYTES:
        raise ToolExecutionError(
            f"CLI wrapper file exceeds {_MAX_WRAPPER_FILE_BYTES} bytes: {path}"
        )
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ToolExecutionError(f"Failed loading CLI wrapper YAML {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ToolExecutionError(f"CLI wrapper YAML must be a mapping: {path}")
    try:
        return CLIWrapperDefinition.model_validate(loaded)
    except ValidationError as exc:
        raise ToolExecutionError(f"Invalid CLI wrapper schema in {path}: {exc}") from exc


def _streaming_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def _check_not_protected_path(resolved_path: Path, config: GlobalConfig) -> None:
    vault_path = config.resolved_vault_path().resolve()
    runtime_dir = config.runtime_dir.resolve()
    if resolved_path == vault_path:
        raise ToolExecutionError(
            f"Access to vault file {vault_path} is prohibited from CLI wrappers."
        )
    if resolved_path == runtime_dir or resolved_path.is_relative_to(runtime_dir):
        raise ToolExecutionError(
            f"Access to runtime directory {runtime_dir} is prohibited from CLI wrappers."
        )


def validate_wrapper_params(
    wrapper: CLIWrapperDefinition,
    raw_params: Mapping[str, Any],
    handle: CaseHandle,
    config: GlobalConfig,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate parameters with Leading-Dash & protected-path guards.

    Returns `(proposed_args, resolved_args)` where `proposed_args` preserves
    user-facing identifiers (e.g., `artifact_id`) for HITL review and `resolved_args`
    holds canonical absolute paths ready for `argv` construction.
    """
    spec_by_name = {p.name: p for p in wrapper.params}
    unknown = sorted(set(raw_params.keys()) - set(spec_by_name.keys()))
    if unknown:
        raise ToolExecutionError(f"Unknown parameter(s) for wrapper {wrapper.name!r}: {unknown}")

    proposed: dict[str, Any] = {}
    resolved: dict[str, Any] = {}

    for spec in wrapper.params:
        if spec.name in raw_params and raw_params[spec.name] is not None:
            val = raw_params[spec.name]
        elif spec.default is not None:
            val = spec.default
        elif spec.required:
            raise ToolExecutionError(
                f"Missing required parameter {spec.name!r} for wrapper {wrapper.name!r}."
            )
        else:
            continue

        if spec.type == "bool":
            if isinstance(val, bool):
                coerced_bool = val
            elif isinstance(val, str) and val.strip().lower() in {"true", "1"}:
                coerced_bool = True
            elif isinstance(val, str) and val.strip().lower() in {"false", "0"}:
                coerced_bool = False
            else:
                raise ToolExecutionError(
                    f"Parameter {spec.name!r} expects bool, got {val!r}."
                )
            proposed[spec.name] = coerced_bool
            resolved[spec.name] = coerced_bool
            continue

        text_val = str(val)
        if "\x00" in text_val or "\r" in text_val or "\n" in text_val:
            raise ToolExecutionError(
                f"Control characters prohibited in parameter {spec.name!r}."
            )
        if text_val.startswith("-"):
            raise ToolExecutionError(
                f"Leading-dash option injection rejected for parameter {spec.name!r}: {text_val!r}"
            )

        if spec.type == "artifact_path":
            art = handle.repo.get_artifact(text_val)
            if art is None or art.case_id != handle.case.id:
                raise ToolExecutionError(
                    f"Artifact {text_val!r} not found in case {handle.case.id!r}."
                )
            if not handle.artifacts.verify_artifact_file(art.stored_relpath, art.sha256):
                raise ToolExecutionError(
                    f"Artifact {text_val!r} failed integrity verification."
                )
            abs_art = (handle.case_dir / art.stored_relpath).resolve()
            if str(abs_art).startswith("-"):
                raise ToolExecutionError(
                    f"Resolved artifact path cannot start with '-': {abs_art}"
                )
            proposed[spec.name] = art.id
            resolved[spec.name] = str(abs_art)
        elif spec.type == "path":
            candidate = Path(text_val).expanduser()
            try:
                st = os.lstat(candidate)
            except OSError as exc:
                raise ToolExecutionError(
                    f"Path parameter {spec.name!r} cannot be inspected: {exc}"
                ) from exc
            if stat.S_ISLNK(st.st_mode):
                raise ToolExecutionError(
                    f"Symlinks are prohibited for path parameter {spec.name!r}: {candidate}"
                )
            if not stat.S_ISREG(st.st_mode):
                raise ToolExecutionError(
                    f"Path parameter {spec.name!r} must be a regular file: {candidate}"
                )
            abs_path = candidate.resolve()
            if str(abs_path).startswith("-"):
                raise ToolExecutionError(
                    f"Resolved path cannot start with '-': {abs_path}"
                )
            _check_not_protected_path(abs_path, config)
            proposed[spec.name] = str(abs_path)
            resolved[spec.name] = str(abs_path)
        elif spec.type == "int":
            if isinstance(val, bool):
                raise ToolExecutionError(
                    f"Parameter {spec.name!r} expects int, got bool."
                )
            try:
                int_val = int(val)
            except (ValueError, TypeError) as exc:
                raise ToolExecutionError(
                    f"Parameter {spec.name!r} expects int, got {val!r}."
                ) from exc
            if int_val < 0:
                raise ToolExecutionError(
                    f"Negative integers rejected by leading-dash guard for {spec.name!r}."
                )
            if spec.min_value is not None and int_val < spec.min_value:
                raise ToolExecutionError(
                    f"Parameter {spec.name!r} value {int_val} < min_value {spec.min_value}."
                )
            if spec.max_value is not None and int_val > spec.max_value:
                raise ToolExecutionError(
                    f"Parameter {spec.name!r} value {int_val} > max_value {spec.max_value}."
                )
            proposed[spec.name] = int_val
            resolved[spec.name] = int_val
        elif spec.type == "enum":
            if text_val not in spec.choices:
                raise ToolExecutionError(
                    f"Parameter {spec.name!r} value {text_val!r} not in allowed choices "
                    f"{spec.choices}."
                )
            proposed[spec.name] = text_val
            resolved[spec.name] = text_val
        elif spec.type == "ioc_string":
            if len(text_val) < 1 or len(text_val) > spec.max_length:
                raise ToolExecutionError(
                    f"Parameter {spec.name!r} length must be between 1 and {spec.max_length}."
                )
            proposed[spec.name] = text_val
            resolved[spec.name] = text_val

    return proposed, resolved


def build_wrapper_argv(
    resolved_binary: Path,
    wrapper: CLIWrapperDefinition,
    resolved_args: Mapping[str, Any],
) -> list[str]:
    """Assemble an explicit `argv` list from a validated wrapper schema and arguments."""
    argv: list[str] = [str(resolved_binary)]
    for spec in wrapper.args:
        if spec.kind == "literal":
            if spec.value is None:
                raise ToolExecutionError("Wrapper literal arg missing 'value'.")
            argv.append(spec.value)
        elif spec.kind == "end_of_options":
            argv.append("--")
        elif spec.kind == "param":
            if spec.param is None:
                raise ToolExecutionError("Wrapper param arg missing 'param'.")
            if spec.param in resolved_args and resolved_args[spec.param] is not None:
                argv.append(str(resolved_args[spec.param]))
        elif spec.kind == "flag_param":
            if spec.param is None or spec.flag is None:
                raise ToolExecutionError("Wrapper flag_param arg missing 'param' or 'flag'.")
            if spec.param in resolved_args and resolved_args[spec.param] is not None:
                val_str = str(resolved_args[spec.param])
                if spec.join_equals:
                    argv.append(f"{spec.flag}={val_str}")
                else:
                    argv.append(spec.flag)
                    argv.append(val_str)
        elif spec.kind == "bool_flag":
            if spec.param is None or spec.flag is None:
                raise ToolExecutionError("Wrapper bool_flag arg missing 'param' or 'flag'.")
            if resolved_args.get(spec.param) is True:
                argv.append(spec.flag)
    return argv


def _load_local_bin_checksums(bin_dir: Path) -> dict[str, str]:
    checksums_path = bin_dir / "checksums.sha256"
    if not checksums_path.exists() and not checksums_path.is_symlink():
        return {}
    try:
        st = os.lstat(checksums_path)
    except OSError as exc:
        raise ToolExecutionError(f"Cannot inspect {checksums_path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ToolExecutionError(
            f"Checksums file must be a regular non-symlink file: {checksums_path}"
        )
    if (st.st_mode & 0o002) != 0:
        raise ToolExecutionError(f"Checksums file must not be world-writable: {checksums_path}")
    if st.st_size > _MAX_CHECKSUMS_FILE_BYTES:
        raise ToolExecutionError(f"Checksums file exceeds size limit: {checksums_path}")

    parsed: dict[str, str] = {}
    for raw_line in checksums_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _CHECKSUM_LINE_RE.fullmatch(line)
        if match is None:
            continue
        parsed[match.group(2)] = match.group(1).lower()
    return parsed


def resolve_wrapper_binary(binary: str, config: GlobalConfig) -> ResolvedBinary:
    """Resolve a bare executable name via Pixi -> checksum-verified local bin -> safe PATH."""
    if not _BINARY_NAME_RE.fullmatch(binary) or ".." in binary:
        raise ToolExecutionError(f"Invalid bare binary name: {binary!r}")

    # Tier 1: Active Python / Pixi environment bin directory
    tier1_dirs: list[Path] = [Path(sys.executable).resolve().parent]
    conda_prefix = os.environ.get("CONDA_PREFIX")
    if conda_prefix and (
        ".pixi" in conda_prefix or bool(os.environ.get("PIXI_ENVIRONMENT_NAME"))
    ):
        tier1_dirs.append(Path(conda_prefix) / "bin")

    seen_dirs: set[Path] = set()
    for bin_dir in tier1_dirs:
        if bin_dir in seen_dirs:
            continue
        seen_dirs.add(bin_dir)
        candidate = bin_dir / binary
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return ResolvedBinary(
                binary=binary,
                path=candidate.resolve(),
                source="pixi",
                sha256=None,
            )

    # Tier 2: Checksum-verified <data_dir>/bin/<binary> (fail closed on any anomaly)
    local_bin_dir = config.data_dir / "bin"
    if local_bin_dir.exists() or local_bin_dir.is_symlink():
        try:
            dir_st = os.lstat(local_bin_dir)
        except OSError as exc:
            raise ToolExecutionError(
                f"Cannot inspect local bin dir {local_bin_dir}: {exc}"
            ) from exc
        if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
            raise ToolExecutionError(
                f"Local bin directory must be a non-symlink directory: {local_bin_dir}"
            )
        local_candidate = local_bin_dir / binary
        if local_candidate.exists() or local_candidate.is_symlink():
            try:
                bin_st = os.lstat(local_candidate)
            except OSError as exc:
                raise ToolExecutionError(
                    f"Cannot inspect local binary {local_candidate}: {exc}"
                ) from exc
            if stat.S_ISLNK(bin_st.st_mode):
                raise ToolExecutionError(
                    f"Symlinks are prohibited in local bin directory: {local_candidate}"
                )
            if not stat.S_ISREG(bin_st.st_mode):
                raise ToolExecutionError(
                    f"Local binary must be a regular file: {local_candidate}"
                )
            if (bin_st.st_mode & 0o002) != 0:
                raise ToolExecutionError(
                    f"Local binary must not be world-writable: {local_candidate}"
                )

            expected = config.binary_checksums.get(binary)
            if expected is None:
                file_checksums = _load_local_bin_checksums(local_bin_dir)
                expected = file_checksums.get(binary)
            if not expected or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
                raise ToolExecutionError(
                    f"Missing valid SHA-256 checksum for local binary {binary!r} "
                    f"at {local_candidate}; refusing execution."
                )

            actual = _streaming_sha256(local_candidate)
            if not secrets.compare_digest(actual, expected.lower()):
                raise ToolExecutionError(
                    f"SHA-256 mismatch for local binary {binary!r} at {local_candidate}."
                )
            if not os.access(local_candidate, os.X_OK):
                raise ToolExecutionError(f"Local binary is not executable: {local_candidate}")

            return ResolvedBinary(
                binary=binary,
                path=local_candidate.resolve(),
                source="local_verified",
                sha256=actual,
            )

    # Tier 3: Sanitized system PATH (absolute entries only)
    raw_path = os.environ.get("PATH", "")
    safe_entries = [
        entry
        for entry in raw_path.split(os.pathsep)
        if entry and entry != "." and os.path.isabs(entry)
    ]
    found = shutil.which(binary, path=os.pathsep.join(safe_entries)) if safe_entries else None
    if found is None:
        raise ToolExecutionError(
            f"Binary {binary!r} not found in Pixi env, {local_bin_dir}, or sanitized PATH."
        )
    return ResolvedBinary(
        binary=binary,
        path=Path(found).resolve(),
        source="path",
        sha256=None,
    )


def build_scrubbed_env(resolved_binary: Path, scratch_dir: Path) -> dict[str, str]:
    """Return a minimal allowlist environment dict with zero inherited host secrets."""
    return {
        "PATH": str(resolved_binary.parent),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(scratch_dir),
        "TMPDIR": str(scratch_dir),
    }


def _truncate_utf8_preview(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    marker = "... [truncated]"
    marker_bytes = marker.encode("utf-8")
    if max_bytes <= len(marker_bytes):
        return marker_bytes[:max_bytes].decode("utf-8", errors="ignore"), True
    budget = max_bytes - len(marker_bytes)
    clipped = encoded[:budget].decode("utf-8", errors="ignore")
    return f"{clipped}{marker}", True


class CLIWrapperRunner:
    """Policy-gated runner executing YAML CLI wrappers with Pointer-First archival."""

    def __init__(
        self,
        config: GlobalConfig,
        *,
        policy_engine: PolicyEngine | None = None,
        backend: ExecutionBackend | None = None,
        ingestion_service: IngestionService | None = None,
    ) -> None:
        self._config = config
        self._policy = policy_engine or PolicyEngine()
        self._backend: ExecutionBackend = backend or SubprocessBackend()
        self._ingestion = ingestion_service

    def run(
        self,
        handle: CaseHandle,
        wrapper: CLIWrapperDefinition,
        params: Mapping[str, Any] | None = None,
        *,
        approval_id: str | None = None,
        pipeline_run_id: str | None = None,
        agent_run_id: str | None = None,
        actor_id: str = "analyst",
        max_preview_bytes: int = 4096,
    ) -> ToolOutputPointer:
        """Validate params, enforce policy/HITL, execute safely, and archive stdout."""
        proposed_args, resolved_args = validate_wrapper_params(
            wrapper,
            params or {},
            handle,
            self._config,
        )
        schema_hash = wrapper.schema_hash()
        tool_name = f"cli__{wrapper.name}"

        def _validate_effective(eff_args: dict[str, Any]) -> None:
            try:
                validate_wrapper_params(wrapper, eff_args, handle, self._config)
            except ToolExecutionError as exc:
                handle.audit.append(
                    handle.case.id,
                    actor_id,
                    "cli_wrapper_rejected",
                    tool_name=tool_name,
                    risk_tier=wrapper.risk_tier,
                    payload={
                        "wrapper": wrapper.name,
                        "approval_id": approval_id,
                        "reason": str(exc),
                    },
                )
                handle.manifest = load_case_manifest(handle.case_dir)
                raise

        enforcement = self._policy.enforce(
            handle,
            PolicyRequest(
                tool_name=tool_name,
                risk_tier=wrapper.risk_tier,
                uploads_raw_artifact=wrapper.uploads_raw_artifact,
                proposed_args=proposed_args,
                tool_schema_hash=schema_hash,
                pipeline_run_id=pipeline_run_id,
                agent_run_id=agent_run_id,
                actor_id=actor_id,
            ),
            approval_id=approval_id,
            validate_effective_args=_validate_effective,
        )

        # Re-validate edited arguments strictly before building argv.
        if (
            enforcement.approval is not None
            and enforcement.approval.status == ApprovalStatus.EDITED
        ):
            proposed_args, resolved_args = validate_wrapper_params(
                wrapper,
                enforcement.effective_args,
                handle,
                self._config,
            )

        resolved_bin = resolve_wrapper_binary(wrapper.binary, self._config)
        argv = build_wrapper_argv(resolved_bin.path, wrapper, resolved_args)

        with tempfile.TemporaryDirectory(prefix="pivot-tool-") as tmp_dir:
            scratch_dir = Path(tmp_dir)
            os.chmod(scratch_dir, 0o700)
            env = build_scrubbed_env(resolved_bin.path, scratch_dir)
            exec_res = self._backend.execute(
                argv,
                env=env,
                cwd=scratch_dir,
                timeout_seconds=wrapper.timeout_seconds,
                max_output_bytes=wrapper.max_output_bytes,
            )

            # Exit-code & timeout gate (allow truncated SIGKILL output through to archival)
            if exec_res.timed_out:
                handle.audit.append(
                    handle.case.id,
                    actor_id,
                    "cli_wrapper_failed",
                    tool_name=tool_name,
                    risk_tier=wrapper.risk_tier,
                    payload={
                        "wrapper": wrapper.name,
                        "binary": wrapper.binary,
                        "binary_source": resolved_bin.source,
                        "reason": "timeout",
                        "timeout_seconds": wrapper.timeout_seconds,
                        "duration_ms": exec_res.duration_ms,
                    },
                )
                handle.manifest = load_case_manifest(handle.case_dir)
                raise ToolExecutionError(
                    f"Wrapper {wrapper.name!r} timed out after {wrapper.timeout_seconds}s."
                )

            if not exec_res.truncated and exec_res.returncode not in wrapper.expected_exit_codes:
                handle.audit.append(
                    handle.case.id,
                    actor_id,
                    "cli_wrapper_failed",
                    tool_name=tool_name,
                    risk_tier=wrapper.risk_tier,
                    payload={
                        "wrapper": wrapper.name,
                        "binary": wrapper.binary,
                        "binary_source": resolved_bin.source,
                        "reason": "unexpected_exit_code",
                        "returncode": exec_res.returncode,
                        "stderr_preview": exec_res.stderr[:512],
                    },
                )
                handle.manifest = load_case_manifest(handle.case_dir)
                raise ToolExecutionError(
                    f"Wrapper {wrapper.name!r} exited with unexpected code "
                    f"{exec_res.returncode} (expected {wrapper.expected_exit_codes})."
                )

            # Archive full stdout (ingest if output_normalizer bound and not truncated)
            stdout_bytes = exec_res.stdout.encode("utf-8")
            events_inserted = 0
            entities_extracted = 0
            out_name = f"{wrapper.name}_output{wrapper.output_filename_ext}"

            if (
                wrapper.output_normalizer
                and len(stdout_bytes) > 0
                and not exec_res.truncated
                and self._ingestion is not None
            ):
                out_file = scratch_dir / out_name
                out_file.write_bytes(stdout_bytes)
                ingest_res = self._ingestion.ingest_file(
                    handle,
                    out_file,
                    format_name=wrapper.output_normalizer,
                    source_tool=tool_name,
                    actor_id=actor_id,
                )
                artifact = ingest_res.artifact
                events_inserted = ingest_res.events_inserted
                entities_extracted = ingest_res.entities_extracted
            else:
                sealed = handle.artifacts.stage_and_seal(
                    io.BytesIO(stdout_bytes),
                    original_name=out_name,
                )
                existing_art = handle.repo.get_artifact_by_sha256(handle.case.id, sealed.sha256)
                if existing_art is not None:
                    artifact = existing_art
                else:
                    artifact = handle.repo.upsert_artifact(
                        Artifact(
                            id=new_prefixed_id("art"),
                            case_id=handle.case.id,
                            sha256=sealed.sha256,
                            original_name=out_name,
                            stored_relpath=sealed.stored_relpath,
                            size_bytes=sealed.size_bytes,
                            source_tool=tool_name,
                            tlp_level=handle.case.tlp_level,
                            ingest_status=IngestStatus.PENDING,
                        )
                    )

        preview, preview_truncated = _truncate_utf8_preview(exec_res.stdout, max_preview_bytes)
        line_count = exec_res.stdout.count("\n") + (
            1 if exec_res.stdout and not exec_res.stdout.endswith("\n") else 0
        )

        handle.audit.append(
            handle.case.id,
            actor_id,
            "cli_wrapper_executed",
            tool_name=tool_name,
            risk_tier=wrapper.risk_tier,
            payload={
                "wrapper": wrapper.name,
                "binary": wrapper.binary,
                "binary_source": resolved_bin.source,
                "binary_sha256": resolved_bin.sha256,
                "artifact_id": artifact.id,
                "artifact_sha256": artifact.sha256,
                "size_bytes": artifact.size_bytes,
                "returncode": exec_res.returncode,
                "output_truncated": exec_res.truncated,
                "duration_ms": exec_res.duration_ms,
                "args": proposed_args,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)

        next_hint = (
            f"SELECT * FROM effective_events WHERE artifact_id = '{artifact.id}' LIMIT 50"  # noqa: S608
            if events_inserted > 0
            else f"pivot ingest {handle.case.id} {handle.case_dir / artifact.stored_relpath}"
        )

        return ToolOutputPointer(
            tool_name=tool_name,
            artifact_id=artifact.id,
            artifact_sha256=artifact.sha256,
            size_bytes=artifact.size_bytes,
            row_count=events_inserted if events_inserted > 0 else line_count,
            events_inserted=events_inserted,
            entities_extracted=entities_extracted,
            top_entities=[],
            preview=preview,
            preview_truncated=preview_truncated,
            preview_fenced=None,
            next_query_hint=next_hint,
            returncode=exec_res.returncode,
            timed_out=exec_res.timed_out,
            output_truncated=exec_res.truncated,
        )
