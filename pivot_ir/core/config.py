"""Global configuration loading and private runtime directory helpers."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any, Final, Literal

import yaml
from pydantic import Field, model_validator

from pivot_ir.core.errors import PivotIRError, SecretStoreError
from pivot_ir.core.models import RiskTier, StrictModel, TLPLevel

_MCP_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_RESERVED_MCP_SLUGS: Final[frozenset[str]] = frozenset({"core", "hunt", "cli", "osint", "mcp"})
_DANGEROUS_ENV_KEYS: Final[frozenset[str]] = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "BASH_ENV",
        "ENV",
    }
)
_CREDENTIAL_HEADER_NAMES: Final[frozenset[str]] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-apikey",
        "api-key",
        "apikey",
        "key",
    }
)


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


class MCPToolOverrideConfig(StrictModel):
    """Per-tool policy and normalization override for a configured MCP server."""

    risk_tier: RiskTier = RiskTier.EXTERNAL_OSINT
    uploads_raw_artifact: bool = False
    is_hash_only_osint: bool = False
    output_normalizer: str | None = None
    output_filename_ext: str = ".json"
    pack_requires_hitl: bool = False


class MCPServerConfig(StrictModel):
    """Configuration for a namespaced `stdio` or Streamable HTTP MCP server."""

    name: str
    transport: Literal["stdio", "http"]
    enabled: bool = True
    command: str = ""
    args: list[str] = Field(default_factory=list)
    env_allowlist: dict[str, str] = Field(default_factory=dict)
    env_secrets: dict[str, str] = Field(default_factory=dict)
    url: str = ""
    is_local: bool = False
    auth_header: str = "Authorization"
    auth_scheme: str = "Bearer"
    api_key_secret: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    default_risk_tier: RiskTier | None = None
    timeout_seconds: float = Field(default=30.0, gt=0, le=300.0)
    max_output_bytes: int = Field(default=5 * 1024 * 1024, ge=1024, le=100 * 1024 * 1024)
    tools: dict[str, MCPToolOverrideConfig] = Field(default_factory=dict)

    @property
    def server_slug(self) -> str:
        """Return the normalized underscore slug used in `mcp__<server_slug>__<tool_slug>`."""
        return self.name.replace("-", "_")

    def get_tool_override(self, tool_name_or_slug: str) -> MCPToolOverrideConfig | None:
        """Resolve a per-tool override by exact name or hyphen/underscore-normalized slug."""
        exact = self.tools.get(tool_name_or_slug)
        if exact is not None:
            return exact
        target_slug = tool_name_or_slug.replace("-", "_")
        for key, override in self.tools.items():
            if key.replace("-", "_") == target_slug:
                return override
        return None

    @model_validator(mode="after")
    def _validate_mcp_server(self) -> MCPServerConfig:
        if not _MCP_NAME_RE.fullmatch(self.name):
            raise ValueError(
                f"Invalid MCP server name {self.name!r}; expected ^[a-z0-9][a-z0-9_-]{{0,63}}$."
            )
        if self.server_slug in _RESERVED_MCP_SLUGS:
            raise ValueError(
                f"MCP server name {self.name!r} maps to reserved slug {self.server_slug!r}."
            )
        if self.transport == "stdio":
            cmd = self.command.strip()
            if not cmd or cmd.startswith("-"):
                raise ValueError(
                    f"stdio MCP server {self.name!r} requires a non-empty command "
                    "not starting with '-'."
                )
            if self.url.strip():
                raise ValueError(f"stdio MCP server {self.name!r} must not set 'url'.")
            for key in (*self.env_allowlist.keys(), *self.env_secrets.keys()):
                if key.upper() in _DANGEROUS_ENV_KEYS:
                    raise ValueError(
                        f"MCP server {self.name!r} cannot override dangerous env var {key!r}."
                    )
        else:
            if not self.url.strip():
                raise ValueError(f"http MCP server {self.name!r} requires a non-empty 'url'.")
            if self.command.strip():
                raise ValueError(f"http MCP server {self.name!r} must not set 'command'.")
            for hdr in self.headers:
                if hdr.strip().lower() in _CREDENTIAL_HEADER_NAMES:
                    raise ValueError(
                        f"http MCP server {self.name!r} must not set plaintext credential header "
                        f"{hdr!r} in config; use 'api_key_secret' instead."
                    )
        return self


class OSINTConfig(StrictModel):
    """Settings and `SecretStore` key names for built-in TLP-gated OSINT enrichers."""

    timeout_seconds: float = Field(default=20.0, gt=0, le=120.0)
    max_response_bytes: int = Field(default=2 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    virustotal_secret: str = "virustotal_api_key"  # noqa: S105
    abuseipdb_secret: str = "abuseipdb_api_key"  # noqa: S105
    threatfox_secret: str = "threatfox_api_key"  # noqa: S105
    urlhaus_secret: str = "urlhaus_api_key"  # noqa: S105


class ServerConfig(StrictModel):
    """Localhost daemon API, authentication TTL, and Host/Origin security configuration."""

    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=0, le=65535)
    bootstrap_ttl_seconds: int = Field(default=30, ge=5, le=300)
    sse_ticket_ttl_seconds: int = Field(default=30, ge=5, le=300)
    session_ttl_seconds: int = Field(default=43200, ge=60, le=86400)
    allowed_origins: list[str] = Field(default_factory=list)
    allowed_hosts: list[str] = Field(default_factory=list)
    max_upload_bytes: int | None = Field(default=None, gt=0)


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
    mcp_servers: dict[str, MCPServerConfig] = Field(default_factory=dict)
    osint: OSINTConfig = Field(default_factory=OSINTConfig)
    server: ServerConfig = Field(default_factory=ServerConfig)

    @model_validator(mode="after")
    def _validate_unique_mcp_slugs(self) -> GlobalConfig:
        seen: dict[str, str] = {}
        for key, server in self.mcp_servers.items():
            slug = server.server_slug
            if slug in seen:
                raise ValueError(
                    f"Duplicate normalized MCP server_slug {slug!r} "
                    f"for servers {seen[slug]!r} and {key!r}."
                )
            seen[slug] = key
        return self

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
