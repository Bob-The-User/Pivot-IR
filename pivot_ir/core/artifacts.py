"""Immutable content-addressed evidence artifact staging, sealing, and verification."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import uuid
from pathlib import Path
from typing import BinaryIO, Final

from pivot_ir.core.canonicalize import canonical_json
from pivot_ir.core.errors import ArtifactError, ArtifactSizeLimitError
from pivot_ir.core.models import SealedArtifact, format_utc_iso, utc_now
from pivot_ir.core.sqlite_store import validate_confined_relpath

_CHUNK_SIZE: Final[int] = 65536


def _fsync_dir(dir_path: Path) -> None:
    try:
        dir_fd = os.open(dir_path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _stream_sha256_file(path: Path) -> tuple[str, int]:
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(_CHUNK_SIZE):
            hasher.update(chunk)
            size += len(chunk)
    return hasher.hexdigest(), size


class ArtifactManager:
    """Manages streaming SHA-256 ingestion and read-only (`0444`) archival in `artifacts/`."""

    def __init__(self, case_dir: Path, max_artifact_bytes: int = 512 * 1024 * 1024) -> None:
        self._case_dir = case_dir
        self._max_artifact_bytes = max_artifact_bytes

    @property
    def artifacts_root(self) -> Path:
        """Return the root `artifacts/` directory for this case."""
        return self._case_dir / "artifacts"

    def stage_and_seal(
        self,
        source: Path | BinaryIO,
        *,
        original_name: str | None = None,
    ) -> SealedArtifact:
        """Stream bytes into staging, enforce size cap, and atomically seal as `0444`."""
        artifacts_root = self.artifacts_root
        staging_dir = artifacts_root / ".staging"
        staging_dir.mkdir(parents=True, exist_ok=True)

        resolved_name: str
        stream_handle: BinaryIO
        should_close = False

        if isinstance(source, Path):
            try:
                st = os.lstat(source)
            except OSError as exc:
                raise ArtifactError(f"Cannot inspect artifact source {source}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise ArtifactError(f"Artifact source cannot be a symlink: {source}")
            if not stat.S_ISREG(st.st_mode):
                raise ArtifactError(f"Artifact source must be a regular file: {source}")
            resolved_name = original_name or source.name
            stream_handle = source.open("rb")
            should_close = True
        else:
            resolved_name = original_name or "artifact.bin"
            stream_handle = source

        part_path = staging_dir / f"{uuid.uuid4().hex}.part"
        hasher = hashlib.sha256()
        size_bytes = 0

        try:
            fd = os.open(part_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out_fh:
                while chunk := stream_handle.read(_CHUNK_SIZE):
                    size_bytes += len(chunk)
                    if size_bytes > self._max_artifact_bytes:
                        raise ArtifactSizeLimitError(
                            f"Artifact exceeds max_artifact_bytes ({self._max_artifact_bytes})."
                        )
                    hasher.update(chunk)
                    out_fh.write(chunk)
                out_fh.flush()
                os.fsync(out_fh.fileno())
        except Exception:
            part_path.unlink(missing_ok=True)
            raise
        finally:
            if should_close:
                stream_handle.close()

        digest = hasher.hexdigest()
        stored_relpath = f"artifacts/{digest[:2]}/{digest}.bin"
        resolved_root = artifacts_root.resolve()
        target_path = (self._case_dir / stored_relpath).resolve()
        if not target_path.is_relative_to(resolved_root):
            part_path.unlink(missing_ok=True)
            raise ArtifactError(f"Artifact target path escapes artifacts/: {stored_relpath}")

        target_path.parent.mkdir(parents=True, exist_ok=True)

        if target_path.exists() or target_path.is_symlink():
            try:
                st_existing = os.lstat(target_path)
            except OSError as exc:
                part_path.unlink(missing_ok=True)
                raise ArtifactError(
                    f"Cannot inspect existing artifact {target_path}: {exc}"
                ) from exc
            if stat.S_ISLNK(st_existing.st_mode) or not stat.S_ISREG(st_existing.st_mode):
                part_path.unlink(missing_ok=True)
                raise ArtifactError(f"Existing artifact path is not a regular file: {target_path}")
            actual_sha, _ = _stream_sha256_file(target_path)
            part_path.unlink(missing_ok=True)
            if not secrets.compare_digest(actual_sha, digest):
                raise ArtifactError(
                    f"Existing sealed artifact {stored_relpath} failed integrity check."
                )
            os.chmod(target_path, 0o444)
            return SealedArtifact(
                sha256=digest,
                stored_relpath=stored_relpath,
                size_bytes=size_bytes,
                original_name=resolved_name,
                deduplicated=True,
            )

        try:
            os.replace(part_path, target_path)
            os.chmod(target_path, 0o444)
            self._write_meta_file(
                target_path=target_path,
                staging_dir=staging_dir,
                digest=digest,
                size_bytes=size_bytes,
                original_name=resolved_name,
            )
            _fsync_dir(target_path.parent)
        except Exception:
            part_path.unlink(missing_ok=True)
            raise

        return SealedArtifact(
            sha256=digest,
            stored_relpath=stored_relpath,
            size_bytes=size_bytes,
            original_name=resolved_name,
            deduplicated=False,
        )

    def _write_meta_file(
        self,
        *,
        target_path: Path,
        staging_dir: Path,
        digest: str,
        size_bytes: int,
        original_name: str,
    ) -> None:
        meta_path = target_path.with_name(f"{digest}.meta.json")
        meta_tmp = staging_dir / f"{uuid.uuid4().hex}.meta.tmp"
        meta_payload = {
            "sha256": digest,
            "size_bytes": size_bytes,
            "original_name": original_name,
            "sealed_at": format_utc_iso(utc_now()),
        }
        try:
            fd = os.open(meta_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as mf:
                mf.write(json.dumps(json.loads(canonical_json(meta_payload)), indent=2) + "\n")
                mf.flush()
                os.fsync(mf.fileno())
            os.replace(meta_tmp, meta_path)
            os.chmod(meta_path, 0o444)
        except Exception:
            meta_tmp.unlink(missing_ok=True)
            raise

    def verify_artifact_file(self, stored_relpath: str, expected_sha256: str) -> bool:
        """Verify confinement, regular-file status, and streaming SHA-256 of a sealed artifact."""
        relpath = validate_confined_relpath(
            stored_relpath,
            allowed_prefixes=("artifacts",),
            case_dir=self._case_dir,
        )
        target = self._case_dir / relpath
        if not target.exists() and not target.is_symlink():
            return False
        try:
            st = os.lstat(target)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return False
        actual_sha, _ = _stream_sha256_file(target)
        return secrets.compare_digest(actual_sha, expected_sha256.lower())
