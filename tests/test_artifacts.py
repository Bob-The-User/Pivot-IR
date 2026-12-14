"""Tests for ArtifactManager streaming SHA-256 sealing, immutability, and deduplication."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from pivot_ir.core.artifacts import ArtifactManager
from pivot_ir.core.errors import ArtifactError, ArtifactSizeLimitError


def test_artifact_rejects_symlink_fifo_and_oversize(tmp_path: Path) -> None:
    """Symlinks, FIFOs, and oversized files fail cleanly with zero leftover .staging files."""
    case_dir = tmp_path / "case_x"
    case_dir.mkdir()
    mgr = ArtifactManager(case_dir, max_artifact_bytes=16)

    real = tmp_path / "real.bin"
    real.write_bytes(b"hello")
    sym = tmp_path / "sym.bin"
    sym.symlink_to(real)

    with pytest.raises(ArtifactError):
        mgr.stage_and_seal(sym)

    fifo = tmp_path / "pipe.fifo"
    os.mkfifo(fifo)
    with pytest.raises(ArtifactError):
        mgr.stage_and_seal(fifo)

    big = tmp_path / "big.bin"
    big.write_bytes(b"A" * 32)
    with pytest.raises(ArtifactSizeLimitError):
        mgr.stage_and_seal(big)

    staging_files = list((case_dir / "artifacts" / ".staging").iterdir())
    assert staging_files == []


def test_artifact_seal_0444_meta_and_deduplication(tmp_path: Path) -> None:
    """Sealing creates 0444 binary + .meta.json and deduplicates identical content."""
    case_dir = tmp_path / "case_y"
    case_dir.mkdir()
    mgr = ArtifactManager(case_dir)

    src1 = tmp_path / "evtx_a.bin"
    src1.write_bytes(b"FORENSIC_EVIDENCE_BYTES")
    sealed1 = mgr.stage_and_seal(src1)

    target = case_dir / sealed1.stored_relpath
    meta = target.with_name(f"{sealed1.sha256}.meta.json")
    assert sealed1.deduplicated is False
    assert target.is_file()
    assert meta.is_file()
    assert stat.S_IMODE(os.lstat(target).st_mode) == 0o444
    assert stat.S_IMODE(os.lstat(meta).st_mode) == 0o444
    assert mgr.verify_artifact_file(sealed1.stored_relpath, sealed1.sha256) is True

    src2 = tmp_path / "evtx_copy.bin"
    src2.write_bytes(b"FORENSIC_EVIDENCE_BYTES")
    sealed2 = mgr.stage_and_seal(src2)
    assert sealed2.deduplicated is True
    assert sealed2.sha256 == sealed1.sha256
    assert sealed2.stored_relpath == sealed1.stored_relpath
    assert list((case_dir / "artifacts" / ".staging").iterdir()) == []
