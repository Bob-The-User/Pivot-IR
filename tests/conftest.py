"""Shared pytest fixtures for Pivot-IR Phase 1 tests."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from pivot_ir.core.case_manager import CaseHandle, CaseManager
from pivot_ir.core.config import GlobalConfig, SecretsConfig


@pytest.fixture
def tmp_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> GlobalConfig:
    """Provide an isolated `GlobalConfig` rooted in `tmp_path`."""
    config_dir = tmp_path / "config"
    config_dir.mkdir(mode=0o700)
    runtime_dir = tmp_path / "runtime"
    runtime_dir.mkdir(mode=0o700)
    data_dir = tmp_path / "data"
    data_dir.mkdir(mode=0o700)
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir()

    monkeypatch.setenv("PIVOT_CONFIG_DIR", str(config_dir))
    monkeypatch.setenv("PIVOT_DATA_DIR", str(data_dir))
    monkeypatch.setenv("PIVOT_CASES_DIR", str(cases_dir))
    monkeypatch.delenv("PIVOT_VAULT_PASSPHRASE_FD", raising=False)

    return GlobalConfig(
        config_dir=config_dir,
        cases_dir=cases_dir,
        runtime_dir=runtime_dir,
        data_dir=data_dir,
        secrets=SecretsConfig(backend="vault", vault_path=config_dir / "vault.enc"),
    )


@pytest.fixture
def case_manager(tmp_config: GlobalConfig) -> CaseManager:
    """Return a `CaseManager` wired to `tmp_config`."""
    return CaseManager(tmp_config)


@pytest.fixture
def case_handle(case_manager: CaseManager) -> Iterator[CaseHandle]:
    """Create and yield an open `CaseHandle`, closing it on teardown."""
    handle = case_manager.init_case("Test Incident")
    try:
        yield handle
    finally:
        handle.close()


def make_pipe_fd(payload: bytes) -> int:
    """Create a readable OS pipe FD pre-populated with `payload` (caller must close)."""
    r_fd, w_fd = os.pipe()
    os.write(w_fd, payload)
    os.close(w_fd)
    return r_fd
