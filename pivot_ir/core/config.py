"""Global configuration loading and private runtime directory helpers."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field, model_validator

from pivot_ir.core.errors import PivotIRError, SecretStoreError
from pivot_ir.core.models import StrictModel, TLPLevel


class SecretsConfig(StrictModel):
    """Configuration for Pivot-IR credential storage."""

    backend: Literal["auto", "keyring", "vault"] = "auto"
    vault_path: Path | None = None


class LLMProviderConfig(StrictModel):
    """Named LLM provider profile referencing secrets exclusively by `SecretStore` key name."""

    name: str
    provider: Literal["openai_compatible", "anthropic", "gemini", "ollama", "mock"]
    base_url: str = ""
    model: str
    api_key_secret: str | None = None
    is_local: bool | None = None
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    seed: int | None = 42
    max_tokens: int = Field(default=4096, ge=1, le=200_000)
    timeout_seconds: float = Field(default=120.0, gt=0, le=600.0)

    @model_validator(mode="after")
    def _apply_provider_defaults(self) -> LLMProviderConfig:
        if self.provider == "ollama":
            if self.is_local is None:
                self.is_local = True
            if not self.base_url:
                self.base_url = "http://127.0.0.1:11434"
        elif self.provider == "mock":
            if self.is_local is None:
                self.is_local = True
        else:
            if self.is_local is None:
                self.is_local = False
        return self


class LLMConfig(StrictModel):
    """Model-agnostic LLM routing table mapping roles and defaults to named profiles."""

    default_profile: str = "default"
    profiles: dict[str, LLMProviderConfig] = Field(default_factory=dict)
    role_profiles: dict[str, str] = Field(default_factory=dict)


class AgentDefaultsConfig(StrictModel):
    """Bounded runtime execution budgets for multi-agent hunts."""

    max_turns: int = Field(default=12, ge=1, le=100)
    max_subagent_depth: int = Field(default=2, ge=0, le=5)
    max_total_tokens: int = Field(default=100_000, ge=100, le=10_000_000)
    max_preview_bytes: int = Field(default=4096, ge=256, le=65_536)


class GlobalConfig(StrictModel):
    """Global Pivot-IR configuration resolved from defaults, `pivot.yaml`, and env vars."""

    config_dir: Path
    cases_dir: Path = Path("./cases")
    runtime_dir: Path
    data_dir: Path = Field(default_factory=lambda: _default_data_dir())
    binary_checksums: dict[str, str] = Field(default_factory=dict)
    max_artifact_bytes: int = Field(default=512 * 1024 * 1024, gt=0)
    default_tlp: TLPLevel = TLPLevel.AMBER
    default_offline_only: bool = False
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    agent: AgentDefaultsConfig = Field(default_factory=AgentDefaultsConfig)

    def resolved_vault_path(self) -> Path:
        """Return the effective path for the encrypted local vault file."""
        if self.secrets.vault_path is not None:
            return self.secrets.vault_path.expanduser()
        return self.config_dir / "vault.enc"


def ensure_private_dir(path: Path) -> Path:
    """Create or verify a user-private (`0700`) directory owned by the current UID."""
    expanded = path.expanduser()
    if expanded.exists() or expanded.is_symlink():
        st = os.lstat(expanded)
        if stat.S_ISLNK(st.st_mode):
            raise SecretStoreError(f"Private directory cannot be a symlink: {expanded}")
        if not stat.S_ISDIR(st.st_mode):
            raise SecretStoreError(f"Private directory path is not a directory: {expanded}")
    else:
        expanded.parent.mkdir(parents=True, exist_ok=True)
        expanded.mkdir(mode=0o700, exist_ok=True)
        st = os.lstat(expanded)

    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise SecretStoreError(
            f"Private directory {expanded} is owned by UID {st.st_uid}, expected {os.getuid()}."
        )
    if (st.st_mode & 0o077) != 0:
        mode_oct = oct(stat.S_IMODE(st.st_mode))
        raise SecretStoreError(
            f"Private directory {expanded} has insecure permissions {mode_oct}; expected 0o700."
        )
    return expanded


def _default_config_dir() -> Path:
    env_dir = os.environ.get("PIVOT_CONFIG_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    xdg_config = os.environ.get("XDG_CONFIG_HOME")
    if xdg_config:
        return Path(xdg_config).expanduser() / "pivot-ir"
    return Path.home() / ".config" / "pivot-ir"


def _default_runtime_dir(config_dir: Path) -> Path:
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR")
    if xdg_runtime:
        return Path(xdg_runtime).expanduser() / "pivot-ir"
    return config_dir / "run"


def _default_data_dir() -> Path:
    env_dir = os.environ.get("PIVOT_DATA_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    xdg_data = os.environ.get("XDG_DATA_HOME")
    if xdg_data:
        return Path(xdg_data).expanduser() / "pivot-ir"
    return Path.home() / ".local" / "share" / "pivot-ir"


def load_global_config(config_path: Path | None = None) -> GlobalConfig:
    """Load `GlobalConfig` from optional `pivot.yaml` and environment overrides."""
    config_dir = _default_config_dir()
    runtime_dir = _default_runtime_dir(config_dir)
    data_dir = _default_data_dir()
    cases_dir_env = os.environ.get("PIVOT_CASES_DIR")

    yaml_path = config_path.expanduser() if config_path is not None else (config_dir / "pivot.yaml")
    raw_data: dict[str, Any] = {}
    if yaml_path.exists() or yaml_path.is_symlink():
        st = os.lstat(yaml_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise PivotIRError(
                f"Configuration file must be a regular non-symlink file: {yaml_path}"
            )
        loaded = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        if loaded is not None:
            if not isinstance(loaded, dict):
                raise PivotIRError(f"Configuration file {yaml_path} must contain a YAML mapping.")
            raw_data = dict(loaded)

    merged: dict[str, Any] = {
        "config_dir": config_dir,
        "cases_dir": Path("./cases"),
        "runtime_dir": runtime_dir,
        "data_dir": data_dir,
    }
    merged.update(raw_data)

    # Environment overrides take precedence over file values.
    if os.environ.get("PIVOT_CONFIG_DIR"):
        merged["config_dir"] = config_dir
    if cases_dir_env:
        merged["cases_dir"] = Path(cases_dir_env).expanduser()
    if os.environ.get("XDG_RUNTIME_DIR") and "runtime_dir" not in raw_data:
        merged["runtime_dir"] = runtime_dir
    if os.environ.get("PIVOT_DATA_DIR") or (
        os.environ.get("XDG_DATA_HOME") and "data_dir" not in raw_data
    ):
        merged["data_dir"] = data_dir

    return GlobalConfig.model_validate(merged)
