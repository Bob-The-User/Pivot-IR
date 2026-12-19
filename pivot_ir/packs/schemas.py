"""Strict Pydantic schemas for SHA-256-pinned Packs, rules, agents, and lazy skills."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final

from pydantic import Field, model_validator

from pivot_ir.core.models import RiskTier, StrictModel

_PACK_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")


class PackManifest(StrictModel):
    """SHA-256-pinned `pack.yaml` manifest for a trusted Pivot-IR Pack."""

    name: str
    version: str
    description: str = ""
    author: str = ""
    license: str = "Apache-2.0"
    files: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_manifest(self) -> PackManifest:
        if not _PACK_NAME_RE.fullmatch(self.name):
            raise ValueError(
                f"Invalid pack name {self.name!r}; expected ^[a-z0-9][a-z0-9_-]{{0,63}}$."
            )
        if not self.version.strip():
            raise ValueError("Pack version cannot be empty.")
        for relpath, digest in self.files.items():
            if not relpath or "\\" in relpath or relpath.startswith("/"):
                raise ValueError(f"Invalid POSIX relpath in pack.yaml files: {relpath!r}")
            if not _SHA256_HEX_RE.fullmatch(digest):
                raise ValueError(
                    f"Invalid lowercase 64-hex SHA-256 digest for {relpath!r}: {digest!r}"
                )
        return self


class LoadedPackInfo(StrictModel):
    """Summary metadata for a verified and loaded Pack."""

    name: str
    version: str
    description: str = ""
    author: str = ""
    license: str = "Apache-2.0"
    pack_hash: str
    root_dir: Path
    file_count: int = Field(ge=0)
    is_builtin: bool = False


class RuleDefinition(StrictModel):
    """Always-on or scoped Markdown behavioral rule loaded from a Pack."""

    name: str
    description: str = ""
    priority: int = 100
    always_on: bool = True
    body: str
    source_pack: str
    sha256: str


class AgentDefinition(StrictModel):
    """Role/persona specification for a DFIR investigator or hunter agent."""

    name: str
    role: str
    description: str = ""
    model_profile: str = "default"
    allowed_tools: list[str] = Field(default_factory=list)
    max_risk_tier: RiskTier = RiskTier.LOCAL_READ
    default_skills: list[str] = Field(default_factory=list)
    can_spawn_subagents: bool = False
    system_prompt: str
    source_pack: str
    sha256: str


class SkillIndexEntry(StrictModel):
    """Frontmatter-only lazy skill index entry (intentionally omits `body`)."""

    name: str
    description: str
    triggers: list[str] = Field(default_factory=list)
    pipelines: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    source_pack: str
    sha256: str
    path: Path


class SkillDocument(SkillIndexEntry):
    """Full SHA-256-verified skill document loaded on demand."""

    body: str
