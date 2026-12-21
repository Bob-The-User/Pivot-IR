"""Forensic report, STIX 2.1, and Timesketch exporters/importers with output confinement."""

from __future__ import annotations

import os
import stat
import uuid
from pathlib import Path
from typing import Final

from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.errors import CaseIntegrityError, ExportError
from pivot_ir.core.sqlite_store import validate_confined_relpath

_PROTECTED_FILENAMES: Final[frozenset[str]] = frozenset({"vault.enc", "pivot.yaml"})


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


def resolve_export_path(
    handle: CaseHandle,
    output_path: Path | None,
    *,
    default_filename: str,
) -> tuple[Path, str | None]:
    """Validate export destination path and return `(abs_path, case_reports_relpath_or_None)`."""
    if output_path is None:
        rel = f"reports/{default_filename}"
        checked = validate_confined_relpath(
            rel, allowed_prefixes=("reports",), case_dir=handle.case_dir
        )
        return handle.case_dir / checked, checked

    expanded = output_path.expanduser()
    if expanded.is_symlink():
        raise ExportError(f"Refusing to export to symlink path: {expanded}")

    # Check symlink components along any existing prefix of the path.
    probe = expanded if expanded.is_absolute() else (Path.cwd() / expanded)
    for parent in (probe, *probe.parents):
        if parent.is_symlink():
            raise ExportError(f"Refusing to export through symlink path: {parent}")

    case_root = handle.case_dir.resolve()
    resolved = probe.resolve()
    if resolved == case_root or resolved.is_relative_to(case_root):
        try:
            rel = resolved.relative_to(case_root).as_posix()
        except ValueError as exc:
            raise ExportError(f"Invalid export path inside case dir: {expanded}") from exc
        try:
            checked = validate_confined_relpath(
                rel,
                allowed_prefixes=("reports",),
                case_dir=handle.case_dir,
            )
        except CaseIntegrityError as exc:
            raise ExportError(
                f"Exports inside a case directory must be strictly under reports/: {rel}"
            ) from exc
        return handle.case_dir / checked, checked

    # Outside case_dir: reject protected credential/config filenames.
    if resolved.name.lower() in _PROTECTED_FILENAMES:
        raise ExportError(
            f"Refusing to overwrite protected configuration/secret file: {resolved}"
        )
    return resolved, None


def atomic_write_bytes(target_path: Path, data: bytes) -> None:
    """Atomically write bytes via temp file + `fsync` + `os.replace`, rejecting symlinks."""
    if target_path.exists() or target_path.is_symlink():
        st = os.lstat(target_path)
        if stat.S_ISLNK(st.st_mode):
            raise ExportError(f"Refusing to overwrite symlink: {target_path}")
        if not stat.S_ISREG(st.st_mode):
            raise ExportError(f"Export destination is not a regular file: {target_path}")

    parent = target_path.parent
    if parent.exists() or parent.is_symlink():
        st_dir = os.lstat(parent)
        if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
            raise ExportError(f"Export parent directory is unsafe: {parent}")
    else:
        parent.mkdir(parents=True, exist_ok=True)

    tmp_path = parent / f".{target_path.name}.tmp.{uuid.uuid4().hex}"
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target_path)
        _fsync_dir(parent)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
