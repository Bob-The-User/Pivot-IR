"""SHA-256-pinned Pack Loader with confinement guards and lazy `SKILL.md` indexing."""

from __future__ import annotations

import hashlib
import os
import secrets
import stat
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import yaml
from pydantic import ValidationError

from pivot_ir.core.canonicalize import canonical_json, sha256_tuple
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import (
    CaseIntegrityError,
    IngestionError,
    PackError,
    PipelineError,
    SQLSandboxError,
    ToolExecutionError,
)
from pivot_ir.core.models import RiskTier, SQLHuntDefinition
from pivot_ir.core.sql_sandbox import parse_sql_hunt_file, validate_hunt_sql
from pivot_ir.core.sqlite_store import validate_confined_relpath
from pivot_ir.ingest.mapping_normalizer import (
    DeclarativeMappingNormalizer,
    load_mapping_normalizer,
)
from pivot_ir.integrations.cli_wrapper import CLIWrapperDefinition, load_cli_wrapper_file
from pivot_ir.packs.schemas import (
    AgentDefinition,
    LoadedPackInfo,
    PackManifest,
    RuleDefinition,
    SkillDocument,
    SkillIndexEntry,
)
from pivot_ir.pipelines.schema import PipelineDefinition, load_pipeline_file

PACK_SUBDIRS: Final[tuple[str, ...]] = (
    "rules",
    "agents",
    "skills",
    "pipelines",
    "hunts",
    "wrappers",
    "normalizers",
)
_MAX_PACK_FILE_BYTES: Final[int] = 1_048_576
BUILTIN_CORE_PACK_DIR: Final[Path] = Path(__file__).resolve().parent / "core"


def _streaming_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def _check_regular_file(path: Path, *, max_bytes: int = _MAX_PACK_FILE_BYTES) -> os.stat_result:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise PackError(f"Cannot inspect pack file {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise PackError(f"Symlink prohibited inside pack: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise PackError(f"Non-regular file prohibited inside pack: {path}")
    if st.st_size > max_bytes:
        raise PackError(f"Pack file exceeds {max_bytes} bytes limit: {path}")
    return st


def _check_non_symlink_dir(path: Path) -> os.stat_result:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise PackError(f"Cannot inspect pack directory {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise PackError(f"Symlinked pack directory prohibited: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise PackError(f"Pack path must be a directory: {path}")
    return st


def _walk_pack_safely(pack_dir: Path) -> list[Path]:
    """Walk `pack_dir` without following symlinks; reject special nodes and oversized files."""
    _check_non_symlink_dir(pack_dir)
    regular_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(pack_dir, followlinks=False):
        parent = Path(dirpath)
        for dname in sorted(dirnames):
            entry = parent / dname
            try:
                st = os.lstat(entry)
            except OSError as exc:
                raise PackError(f"Cannot inspect pack entry {entry}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise PackError(f"Symlink directory prohibited inside pack: {entry}")
            if not stat.S_ISDIR(st.st_mode):
                raise PackError(f"Unsupported directory entry inside pack: {entry}")
        for fname in sorted(filenames):
            entry = parent / fname
            _check_regular_file(entry)
            regular_files.append(entry)
    return regular_files


def _assert_not_untrusted_case_dir(pack_dir: Path, config: GlobalConfig) -> None:
    resolved = pack_dir.expanduser().resolve()
    cases_root = config.cases_dir.expanduser().resolve()
    if resolved == cases_root or resolved.is_relative_to(cases_root):
        raise PackError(
            f"Refusing to load untrusted pack from inside cases directory: {pack_dir}"
        )
    for ancestor in (resolved, *resolved.parents):
        for marker in ("case.json", "case.db"):
            marker_path = ancestor / marker
            if marker_path.exists() or marker_path.is_symlink():
                raise PackError(
                    f"Refusing to load pack nested under directory containing {marker}: {ancestor}"
                )


def compute_pack_files_manifest(pack_dir: Path) -> dict[str, str]:
    """Compute sorted POSIX relpath -> SHA-256 mapping for all pinned pack subdirs."""
    files = _walk_pack_safely(pack_dir)
    manifest_files: dict[str, str] = {}
    for file_path in files:
        rel = file_path.relative_to(pack_dir).as_posix()
        top = rel.split("/", 1)[0]
        if top in PACK_SUBDIRS:
            manifest_files[rel] = _streaming_sha256(file_path)
    return dict(sorted(manifest_files.items()))


def verify_pack_manifest(pack_dir: Path) -> tuple[PackManifest, str]:
    """Verify non-symlink confinement, exact SHA-256 pins, and zero unpinned files."""
    all_files = _walk_pack_safely(pack_dir)

    manifest_path = pack_dir / "pack.yaml"
    if not manifest_path.exists():
        raise PackError(f"Missing pack.yaml in pack directory: {pack_dir}")
    _check_regular_file(manifest_path)

    try:
        loaded = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise PackError(f"Invalid pack.yaml in {pack_dir}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise PackError(f"pack.yaml must be a YAML mapping: {manifest_path}")
    try:
        manifest = PackManifest.model_validate(loaded)
    except ValidationError as exc:
        raise PackError(f"Invalid pack manifest schema in {manifest_path}: {exc}") from exc

    discovered_rels: set[str] = set()
    for file_path in all_files:
        rel = file_path.relative_to(pack_dir).as_posix()
        top = rel.split("/", 1)[0]
        if top in PACK_SUBDIRS:
            discovered_rels.add(rel)

    pinned_rels = set(manifest.files.keys())
    extra_unpinned = sorted(discovered_rels - pinned_rels)
    if extra_unpinned:
        raise PackError(
            f"Pack {manifest.name!r} contains unpinned file(s): {extra_unpinned}"
        )

    for relpath, expected_sha in sorted(manifest.files.items()):
        try:
            validated_rel = validate_confined_relpath(
                relpath,
                allowed_prefixes=PACK_SUBDIRS,
                case_dir=pack_dir,
            )
        except CaseIntegrityError as exc:
            raise PackError(
                f"Pack {manifest.name!r} manifest contains invalid path {relpath!r}: {exc}"
            ) from exc
        target = pack_dir / validated_rel
        if not target.exists():
            raise PackError(
                f"Pack {manifest.name!r} is missing pinned file {validated_rel!r}."
            )
        _check_regular_file(target)
        actual_sha = _streaming_sha256(target)
        if not secrets.compare_digest(actual_sha, expected_sha):
            raise PackError(
                f"SHA-256 mismatch for pinned file {validated_rel!r} in pack {manifest.name!r}."
            )

    pack_hash = sha256_tuple(
        "pack_manifest",
        manifest.name,
        manifest.version,
        canonical_json(manifest.files),
    )
    return manifest, pack_hash


def _split_markdown_frontmatter(text: str, *, path: Path) -> tuple[dict[str, Any], str]:
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        raise PackError(f"Expected leading YAML frontmatter ('---') in {path}")
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise PackError(f"Unterminated YAML frontmatter in {path}")
    yaml_block = "".join(lines[1:end_idx])
    body = "".join(lines[end_idx + 1 :])
    try:
        loaded = yaml.safe_load(yaml_block)
    except yaml.YAMLError as exc:
        raise PackError(f"Invalid YAML frontmatter in {path}: {exc}") from exc
    if loaded is None:
        return {}, body
    if not isinstance(loaded, dict):
        raise PackError(f"YAML frontmatter in {path} must be a mapping.")
    return dict(loaded), body


def _read_skill_frontmatter_only(path: Path) -> dict[str, Any]:
    """Read ONLY leading YAML frontmatter lines, stopping immediately before the body."""
    _check_regular_file(path)
    fm_lines: list[str] = []
    try:
        with path.open("r", encoding="utf-8") as fh:
            first = fh.readline()
            if not first or first.strip() != "---":
                raise PackError(f"Skill file missing leading frontmatter delimiter '---': {path}")
            closed = False
            for line in fh:
                if line.strip() == "---":
                    closed = True
                    break
                fm_lines.append(line)
            if not closed:
                raise PackError(f"Unterminated YAML frontmatter in skill file: {path}")
    except (OSError, UnicodeDecodeError) as exc:
        raise PackError(f"Failed reading skill frontmatter from {path}: {exc}") from exc

    try:
        loaded = yaml.safe_load("".join(fm_lines))
    except yaml.YAMLError as exc:
        raise PackError(f"Invalid YAML frontmatter in skill file {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise PackError(f"Skill frontmatter must be a YAML mapping: {path}")
    return dict(loaded)


@dataclass
class PackRegistry:
    """In-memory registry of verified packs, rules, agents, lazy skills, hunts, wrappers, DAGs."""

    packs: dict[str, LoadedPackInfo] = field(default_factory=dict)
    rules: dict[str, RuleDefinition] = field(default_factory=dict)
    agents: dict[str, AgentDefinition] = field(default_factory=dict)
    skills: dict[str, SkillIndexEntry] = field(default_factory=dict)
    hunts: dict[str, SQLHuntDefinition] = field(default_factory=dict)
    hunt_sources: dict[str, str] = field(default_factory=dict)
    wrappers: dict[str, CLIWrapperDefinition] = field(default_factory=dict)
    wrapper_sources: dict[str, str] = field(default_factory=dict)
    pipelines: dict[str, PipelineDefinition] = field(default_factory=dict)
    pipeline_sources: dict[str, str] = field(default_factory=dict)
    normalizers: dict[str, DeclarativeMappingNormalizer] = field(default_factory=dict)
    normalizer_sources: dict[str, str] = field(default_factory=dict)

    def load_skill_body(self, name: str) -> SkillDocument:
        """Re-verify SHA-256 on disk and lazily load the Markdown body for a skill."""
        entry = self.skills.get(name)
        if entry is None:
            raise PackError(f"Unknown skill: {name!r}")
        _check_regular_file(entry.path)
        actual_sha = _streaming_sha256(entry.path)
        if not secrets.compare_digest(actual_sha, entry.sha256):
            raise PackError(
                f"Skill {name!r} failed SHA-256 integrity check on lazy load: {entry.path}"
            )
        try:
            text = entry.path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise PackError(f"Failed reading skill body {entry.path}: {exc}") from exc
        _meta, body = _split_markdown_frontmatter(text, path=entry.path)
        return SkillDocument(
            name=entry.name,
            description=entry.description,
            triggers=list(entry.triggers),
            pipelines=list(entry.pipelines),
            allowed_tools=list(entry.allowed_tools),
            source_pack=entry.source_pack,
            sha256=entry.sha256,
            path=entry.path,
            body=body.strip(),
        )


class PackLoader:
    """Loads built-in Core Pack, trusted user packs, and trusted loose config overrides."""

    def __init__(
        self,
        config: GlobalConfig,
        *,
        extra_trusted_packs: Sequence[Path] = (),
        builtin_pack_dir: Path | None = None,
    ) -> None:
        self._config = config
        self._extra_trusted_packs = tuple(extra_trusted_packs)
        self._builtin_pack_dir = builtin_pack_dir or BUILTIN_CORE_PACK_DIR

    def load(self) -> PackRegistry:
        """Load and validate all trusted packs and loose overrides into a `PackRegistry`."""
        registry = PackRegistry()

        # 1. Built-in Core Pack
        self._load_verified_pack(self._builtin_pack_dir, registry, is_builtin=True)

        # 2. Trusted User Packs (~/.config/pivot-ir/packs/<name>/)
        user_packs_dir = self._config.config_dir / "packs"
        if user_packs_dir.exists() or user_packs_dir.is_symlink():
            _check_non_symlink_dir(user_packs_dir)
            for child in sorted(user_packs_dir.iterdir(), key=lambda p: p.name):
                try:
                    st = os.lstat(child)
                except OSError as exc:
                    raise PackError(f"Cannot inspect pack entry {child}: {exc}") from exc
                if stat.S_ISLNK(st.st_mode):
                    raise PackError(f"Symlink prohibited inside user packs dir: {child}")
                if not stat.S_ISDIR(st.st_mode):
                    continue
                _assert_not_untrusted_case_dir(child, self._config)
                self._load_verified_pack(child, registry, is_builtin=False)

        # 3. Explicitly supplied trusted extra packs (never from cases_dir)
        for extra_dir in self._extra_trusted_packs:
            _assert_not_untrusted_case_dir(extra_dir, self._config)
            self._load_verified_pack(extra_dir, registry, is_builtin=False)

        # 4. Trusted Loose Overrides (~/.config/pivot-ir/{rules,agents,skills,...}/)
        self._load_loose_overrides(registry)

        return registry

    def _load_verified_pack(
        self,
        pack_dir: Path,
        registry: PackRegistry,
        *,
        is_builtin: bool,
    ) -> LoadedPackInfo:
        if not is_builtin:
            _assert_not_untrusted_case_dir(pack_dir, self._config)
        manifest, pack_hash = verify_pack_manifest(pack_dir)
        if not is_builtin:
            if manifest.name == "core":
                raise PackError(
                    f"User pack at {pack_dir} cannot spoof reserved pack name 'core'."
                )
            if manifest.name != pack_dir.name:
                raise PackError(
                    f"Pack manifest name {manifest.name!r} must match directory name "
                    f"{pack_dir.name!r}."
                )

        info = LoadedPackInfo(
            name=manifest.name,
            version=manifest.version,
            description=manifest.description,
            author=manifest.author,
            license=manifest.license,
            pack_hash=pack_hash,
            root_dir=pack_dir.resolve(),
            file_count=len(manifest.files),
            is_builtin=is_builtin,
        )
        registry.packs[manifest.name] = info

        for relpath in sorted(manifest.files.keys()):
            file_path = pack_dir / relpath
            expected_sha = manifest.files[relpath]
            self._load_item(
                relpath=relpath,
                file_path=file_path,
                source_pack=manifest.name,
                file_sha256=expected_sha,
                registry=registry,
            )

        return info

    def _load_loose_overrides(self, registry: PackRegistry) -> None:
        config_dir = self._config.config_dir
        if not config_dir.exists() and not config_dir.is_symlink():
            return
        _check_non_symlink_dir(config_dir)

        for subdir in PACK_SUBDIRS:
            root = config_dir / subdir
            if not root.exists() and not root.is_symlink():
                continue
            _check_non_symlink_dir(root)
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                parent = Path(dirpath)
                for dname in sorted(dirnames):
                    entry = parent / dname
                    st = os.lstat(entry)
                    if stat.S_ISLNK(st.st_mode):
                        raise PackError(f"Symlink directory prohibited in overrides: {entry}")
                for fname in sorted(filenames):
                    file_path = parent / fname
                    _check_regular_file(file_path)
                    rel = file_path.relative_to(config_dir).as_posix()
                    file_sha = _streaming_sha256(file_path)
                    self._load_item(
                        relpath=rel,
                        file_path=file_path,
                        source_pack="user_override",
                        file_sha256=file_sha,
                        registry=registry,
                    )

    def _load_item(
        self,
        *,
        relpath: str,
        file_path: Path,
        source_pack: str,
        file_sha256: str,
        registry: PackRegistry,
    ) -> None:
        parts = relpath.split("/")
        category = parts[0]
        suffix = file_path.suffix.lower()

        if category == "rules" and suffix == ".md":
            text = file_path.read_text(encoding="utf-8")
            meta, body = _split_markdown_frontmatter(text, path=file_path)
            name = str(meta.get("name") or file_path.stem)
            try:
                rule = RuleDefinition(
                    name=name,
                    description=str(meta.get("description", "")),
                    priority=int(meta.get("priority", 100)),
                    always_on=bool(meta.get("always_on", True)),
                    body=body.strip(),
                    source_pack=source_pack,
                    sha256=file_sha256,
                )
            except (ValidationError, ValueError, TypeError) as exc:
                raise PackError(f"Invalid rule definition in {file_path}: {exc}") from exc
            registry.rules[rule.name] = rule

        elif category == "agents" and suffix == ".md":
            text = file_path.read_text(encoding="utf-8")
            meta, body = _split_markdown_frontmatter(text, path=file_path)
            name = str(meta.get("name") or file_path.stem)
            try:
                max_tier = RiskTier(str(meta.get("max_risk_tier", RiskTier.LOCAL_READ.value)))
                agent = AgentDefinition(
                    name=name,
                    role=str(meta.get("role") or name),
                    description=str(meta.get("description", "")),
                    model_profile=str(meta.get("model_profile", "default")),
                    allowed_tools=list(meta.get("allowed_tools") or []),
                    max_risk_tier=max_tier,
                    default_skills=list(meta.get("default_skills") or []),
                    can_spawn_subagents=bool(meta.get("can_spawn_subagents", False)),
                    system_prompt=body.strip(),
                    source_pack=source_pack,
                    sha256=file_sha256,
                )
            except (ValidationError, ValueError, TypeError) as exc:
                raise PackError(f"Invalid agent definition in {file_path}: {exc}") from exc
            registry.agents[agent.name] = agent

        elif category == "skills" and file_path.name == "SKILL.md":
            meta = _read_skill_frontmatter_only(file_path)
            name = str(meta.get("name") or file_path.parent.name)
            description = str(meta.get("description", "")).strip()
            if not description:
                raise PackError(f"Skill {name!r} missing required 'description': {file_path}")
            try:
                entry = SkillIndexEntry(
                    name=name,
                    description=description,
                    triggers=list(meta.get("triggers") or []),
                    pipelines=list(meta.get("pipelines") or []),
                    allowed_tools=list(meta.get("allowed_tools") or []),
                    source_pack=source_pack,
                    sha256=file_sha256,
                    path=file_path.resolve(),
                )
            except (ValidationError, ValueError, TypeError) as exc:
                raise PackError(f"Invalid skill frontmatter in {file_path}: {exc}") from exc
            registry.skills[entry.name] = entry

        elif category == "hunts" and suffix in {".sql", ".yaml", ".yml"}:
            try:
                hunt = parse_sql_hunt_file(file_path)
                validate_hunt_sql(hunt.sql)
            except SQLSandboxError as exc:
                raise PackError(f"Invalid SQL hunt {file_path}: {exc}") from exc
            registry.hunts[hunt.name] = hunt
            registry.hunt_sources[hunt.name] = source_pack

        elif category == "wrappers" and suffix in {".yaml", ".yml"}:
            try:
                wrapper = load_cli_wrapper_file(file_path)
            except ToolExecutionError as exc:
                raise PackError(f"Invalid CLI wrapper {file_path}: {exc}") from exc
            registry.wrappers[wrapper.name] = wrapper
            registry.wrapper_sources[wrapper.name] = source_pack

        elif category == "pipelines" and suffix in {".yaml", ".yml"}:
            try:
                pipeline = load_pipeline_file(file_path)
            except PipelineError as exc:
                raise PackError(f"Invalid pipeline definition {file_path}: {exc}") from exc
            registry.pipelines[pipeline.name] = pipeline
            registry.pipeline_sources[pipeline.name] = source_pack

        elif category == "normalizers" and suffix in {".yaml", ".yml"}:
            try:
                norm = load_mapping_normalizer(file_path)
            except IngestionError as exc:
                raise PackError(f"Invalid mapping normalizer {file_path}: {exc}") from exc
            registry.normalizers[norm.name] = norm
            registry.normalizer_sources[norm.name] = source_pack
