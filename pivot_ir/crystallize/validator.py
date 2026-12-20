"""Fail-closed `ProposalValidator` protocol and bounded-YAML anti-poisoning validator."""

from __future__ import annotations

import hashlib
import re
import secrets
from typing import TYPE_CHECKING, Any, Final, Protocol, runtime_checkable

import yaml
from pydantic import Field, ValidationError

from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import IngestionError, SQLSandboxError
from pivot_ir.core.models import (
    Proposal,
    ProposalKind,
    RiskTier,
    SQLHuntDefinition,
    StrictModel,
)
from pivot_ir.core.sql_sandbox import validate_hunt_sql
from pivot_ir.ingest.mapping_normalizer import DeclarativeMappingNormalizer, MappingNormalizerSpec
from pivot_ir.integrations.cli_wrapper import CLIWrapperDefinition
from pivot_ir.pipelines.schema import PipelineDefinition, check_ingest_path_not_protected
from pivot_ir.runtime.engine import RISK_TIER_RANK, compute_pipeline_max_risk_tier

if TYPE_CHECKING:
    from pivot_ir.packs.loader import PackRegistry

_PROPOSAL_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_MAX_PROPOSAL_BYTES: Final[int] = 1_048_576
_MAX_YAML_NODES: Final[int] = 10_000
_MAX_YAML_CONSTRUCT_VISITS: Final[int] = 10_000


class ValidationIssue(StrictModel):
    """Single deterministic rejection reason produced during proposal validation."""

    code: str
    message: str


class ProposalValidationReport(StrictModel):
    """Structured result emitted by `ProposalValidator.validate()`."""

    valid: bool
    proposal_id: str
    kind: ProposalKind
    content_sha256: str
    issues: list[ValidationIssue] = Field(default_factory=list)
    effective_risk_tier: RiskTier | None = None


@runtime_checkable
class ProposalValidator(Protocol):
    """Protocol for pre-flight validation of quarantined workflow crystallization proposals."""

    def validate(self, proposal: Proposal) -> ProposalValidationReport:
        """Validate a proposal's raw YAML/content fail-closed."""
        ...


class _YAMLNodeLimitError(yaml.YAMLError):
    """Raised when a YAML document exceeds node or alias-expansion caps."""


class _BoundedSafeLoader(yaml.SafeLoader):
    """`yaml.SafeLoader` subclass defending against anchor/billion-laughs bombs."""

    def __init__(self, stream: str, *, max_nodes: int = _MAX_YAML_NODES) -> None:
        super().__init__(stream)
        self._max_nodes = max_nodes
        self._composed_nodes = 0
        self._constructed_visits = 0

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node | None:
        self._composed_nodes += 1
        if self._composed_nodes > self._max_nodes:
            raise _YAMLNodeLimitError(
                f"YAML document exceeded maximum composed node limit ({self._max_nodes})."
            )
        return super().compose_node(parent, index)

    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any:
        self._constructed_visits += 1
        if self._constructed_visits > _MAX_YAML_CONSTRUCT_VISITS:
            raise _YAMLNodeLimitError(
                "YAML alias expansion exceeded maximum constructed object limit "
                f"({_MAX_YAML_CONSTRUCT_VISITS})."
            )
        return super().construct_object(node, deep=deep)


def _count_expanded_nodes(root: yaml.Node, *, max_nodes: int) -> int:
    """Count expanded AST node occurrences across aliases (O(unique nodes), cycle-safe)."""
    memo: dict[int, int] = {}
    visiting: set[int] = set()

    def _visit(node: yaml.Node) -> int:
        nid = id(node)
        if nid in visiting:
            raise _YAMLNodeLimitError("Cyclic YAML alias reference detected.")
        if nid in memo:
            return memo[nid]
        visiting.add(nid)
        total = 1
        if isinstance(node, yaml.SequenceNode):
            for child in node.value:
                total += _visit(child)
                if total > max_nodes:
                    raise _YAMLNodeLimitError(
                        f"YAML alias expansion exceeded maximum node limit ({max_nodes})."
                    )
        elif isinstance(node, yaml.MappingNode):
            for key_node, val_node in node.value:
                total += _visit(key_node) + _visit(val_node)
                if total > max_nodes:
                    raise _YAMLNodeLimitError(
                        f"YAML alias expansion exceeded maximum node limit ({max_nodes})."
                    )
        visiting.remove(nid)
        memo[nid] = total
        return total

    return _visit(root)


def load_yaml_bounded(content: str, *, max_nodes: int = _MAX_YAML_NODES) -> Any:
    """Parse YAML safely while bounding both AST node count and alias expansion."""
    loader = _BoundedSafeLoader(content, max_nodes=max_nodes)
    try:
        root = loader.get_single_node()
        if root is None:
            return None
        _count_expanded_nodes(root, max_nodes=max_nodes)
        return loader.construct_document(root)
    finally:
        loader.dispose()


class DefaultProposalValidator:
    """Fail-closed validator for `sql_hunt`, `yaml_pipeline`, `cli_wrapper`, and normalizers."""

    def __init__(
        self,
        *,
        registry: PackRegistry | None = None,
        config: GlobalConfig | None = None,
    ) -> None:
        self._registry = registry
        self._config = config

    def validate(self, proposal: Proposal) -> ProposalValidationReport:
        """Execute all fail-closed anti-poisoning checks on raw `proposal.content_yaml`."""
        issues: list[ValidationIssue] = []
        actual_sha = hashlib.sha256(proposal.content_yaml.encode("utf-8")).hexdigest()
        effective_tier: RiskTier | None = None

        def _report(valid: bool) -> ProposalValidationReport:
            return ProposalValidationReport(
                valid=valid,
                proposal_id=proposal.id,
                kind=proposal.kind,
                content_sha256=actual_sha,
                issues=issues,
                effective_risk_tier=effective_tier,
            )

        # Gate 1: Reject reserved python_bridge unconditionally
        if proposal.kind == ProposalKind.PYTHON_BRIDGE:
            issues.append(
                ValidationIssue(
                    code="python_bridge_reserved_v02",
                    message="python_bridge proposals are reserved for v0.2 and hard-rejected.",
                )
            )
            return _report(False)

        # Gate 2: Name, NUL, size, and SHA-256 checks
        if not _PROPOSAL_NAME_RE.fullmatch(proposal.name):
            issues.append(
                ValidationIssue(
                    code="invalid_proposal_name",
                    message=(
                        f"Invalid proposal name {proposal.name!r}; "
                        "expected ^[a-z0-9][a-z0-9_-]{0,63}$."
                    ),
                )
            )
        if "\x00" in proposal.content_yaml:
            issues.append(
                ValidationIssue(
                    code="nul_byte_prohibited",
                    message="Proposal content cannot contain NUL bytes.",
                )
            )
        if len(proposal.content_yaml.encode("utf-8")) > _MAX_PROPOSAL_BYTES:
            issues.append(
                ValidationIssue(
                    code="content_too_large",
                    message=f"Proposal content exceeds {_MAX_PROPOSAL_BYTES} bytes limit.",
                )
            )
            return _report(False)

        # Gate 3: Content SHA-256 integrity
        if not secrets.compare_digest(actual_sha, proposal.content_sha256):
            issues.append(
                ValidationIssue(
                    code="content_sha256_mismatch",
                    message=(
                        f"Proposal content SHA-256 mismatch: expected {proposal.content_sha256!r}, "
                        f"actual {actual_sha!r}."
                    ),
                )
            )

        # Gate 4: Bounded YAML parse + kind-specific schema and safety validation
        if issues and any(i.code in {"nul_byte_prohibited"} for i in issues):
            return _report(False)

        try:
            if proposal.kind == ProposalKind.SQL_HUNT:
                effective_tier = self._validate_sql_hunt(proposal, issues)
            elif proposal.kind == ProposalKind.YAML_PIPELINE:
                effective_tier = self._validate_pipeline(proposal, issues)
            elif proposal.kind == ProposalKind.CLI_WRAPPER:
                effective_tier = self._validate_cli_wrapper(proposal, issues)
            elif proposal.kind == ProposalKind.MAPPING_NORMALIZER:
                effective_tier = self._validate_normalizer(proposal, issues)
        except (_YAMLNodeLimitError, yaml.YAMLError) as exc:
            issues.append(
                ValidationIssue(
                    code="yaml_parse_error",
                    message=f"Bounded YAML parsing rejected proposal: {exc}",
                )
            )

        return _report(len(issues) == 0)

    def _validate_sql_hunt(
        self,
        proposal: Proposal,
        issues: list[ValidationIssue],
    ) -> RiskTier:
        loaded = load_yaml_bounded(proposal.content_yaml)
        if not isinstance(loaded, dict):
            issues.append(
                ValidationIssue(
                    code="invalid_yaml_mapping",
                    message="SQL hunt proposal YAML must be a mapping.",
                )
            )
            return RiskTier.LOCAL_READ
        try:
            hunt = SQLHuntDefinition.model_validate(loaded)
        except ValidationError as exc:
            issues.append(
                ValidationIssue(
                    code="invalid_sql_hunt",
                    message=str(exc),
                )
            )
            return RiskTier.LOCAL_READ

        if hunt.name != proposal.name:
            issues.append(
                ValidationIssue(
                    code="name_mismatch",
                    message=f"SQL hunt name {hunt.name!r} != proposal name {proposal.name!r}.",
                )
            )
        if proposal.declared_risk_tier != RiskTier.LOCAL_READ:
            issues.append(
                ValidationIssue(
                    code="risk_tier_mismatch",
                    message="SQL hunts must declare risk_tier 'local_read'.",
                )
            )
        try:
            validate_hunt_sql(hunt.sql)
        except SQLSandboxError as exc:
            issues.append(
                ValidationIssue(
                    code="sql_sandbox_rejected",
                    message=f"SQL hunt failed AST sandbox allowlist: {exc}",
                )
            )
        return RiskTier.LOCAL_READ

    def _validate_pipeline(
        self,
        proposal: Proposal,
        issues: list[ValidationIssue],
    ) -> RiskTier:
        loaded = load_yaml_bounded(proposal.content_yaml)
        if not isinstance(loaded, dict):
            issues.append(
                ValidationIssue(
                    code="invalid_yaml_mapping",
                    message="Pipeline proposal YAML must be a mapping.",
                )
            )
            return RiskTier.LOCAL_READ
        try:
            pipeline = PipelineDefinition.model_validate(loaded)
        except ValidationError as exc:
            issues.append(
                ValidationIssue(code="invalid_pipeline_schema", message=str(exc))
            )
            return RiskTier.LOCAL_READ

        if pipeline.name != proposal.name:
            issues.append(
                ValidationIssue(
                    code="name_mismatch",
                    message=(
                        f"Pipeline name {pipeline.name!r} != proposal name {proposal.name!r}."
                    ),
                )
            )

        effective_tier = RiskTier.LOCAL_READ
        for step in pipeline.steps:
            if step.kind == "sql_hunt" and self._registry is not None:
                if not step.hunt or step.hunt not in self._registry.hunts:
                    issues.append(
                        ValidationIssue(
                            code="unknown_pipeline_hunt",
                            message=(
                                f"Pipeline step {step.id!r} references unknown hunt "
                                f"{step.hunt!r}."
                            ),
                        )
                    )
            elif step.kind == "cli_wrapper" and self._registry is not None:
                if not step.wrapper or step.wrapper not in self._registry.wrappers:
                    issues.append(
                        ValidationIssue(
                            code="unknown_pipeline_wrapper",
                            message=(
                                f"Pipeline step {step.id!r} references unknown wrapper "
                                f"{step.wrapper!r}."
                            ),
                        )
                    )
            elif step.kind == "ingest" and step.source_path and "${" not in step.source_path:
                raw_src = step.source_path
                lowered = raw_src.lower()
                if "vault.enc" in lowered:
                    issues.append(
                        ValidationIssue(
                            code="protected_ingest_path",
                            message=f"Step {step.id!r} targets protected vault.enc path.",
                        )
                    )
                elif self._config is not None:
                    try:
                        from pathlib import Path

                        check_ingest_path_not_protected(Path(raw_src), self._config)
                    except Exception as exc:
                        issues.append(
                            ValidationIssue(
                                code="protected_ingest_path",
                                message=f"Step {step.id!r} targets protected path: {exc}",
                            )
                        )

        if self._registry is not None:
            effective_tier = compute_pipeline_max_risk_tier(pipeline, self._registry)
        else:
            for step in pipeline.steps:
                if step.kind in {"ingest", "cli_wrapper"}:
                    effective_tier = RiskTier.LOCAL_SANDBOX

        if RISK_TIER_RANK[proposal.declared_risk_tier] < RISK_TIER_RANK[effective_tier]:
            issues.append(
                ValidationIssue(
                    code="understated_risk_tier",
                    message=(
                        f"Pipeline declares risk_tier={proposal.declared_risk_tier.value!r}, "
                        f"lower than required {effective_tier.value!r}."
                    ),
                )
            )
        return effective_tier

    def _validate_cli_wrapper(
        self,
        proposal: Proposal,
        issues: list[ValidationIssue],
    ) -> RiskTier:
        loaded = load_yaml_bounded(proposal.content_yaml)
        if not isinstance(loaded, dict):
            issues.append(
                ValidationIssue(
                    code="invalid_yaml_mapping",
                    message="CLI wrapper proposal YAML must be a mapping.",
                )
            )
            return RiskTier.LOCAL_SANDBOX
        try:
            wrapper = CLIWrapperDefinition.model_validate(loaded)
        except ValidationError as exc:
            issues.append(
                ValidationIssue(code="invalid_wrapper_schema", message=str(exc))
            )
            return RiskTier.LOCAL_SANDBOX

        if wrapper.name != proposal.name:
            issues.append(
                ValidationIssue(
                    code="name_mismatch",
                    message=(
                        f"CLI wrapper name {wrapper.name!r} != proposal name {proposal.name!r}."
                    ),
                )
            )
        if wrapper.uploads_raw_artifact:
            issues.append(
                ValidationIssue(
                    code="uploads_raw_artifact_disallowed",
                    message="Crystallized CLI wrappers cannot set uploads_raw_artifact=True.",
                )
            )
        if RISK_TIER_RANK[proposal.declared_risk_tier] < RISK_TIER_RANK[wrapper.risk_tier]:
            issues.append(
                ValidationIssue(
                    code="understated_risk_tier",
                    message=(
                        f"CLI wrapper declares risk_tier={proposal.declared_risk_tier.value!r}, "
                        f"lower than wrapper risk_tier={wrapper.risk_tier.value!r}."
                    ),
                )
            )
        return wrapper.risk_tier

    def _validate_normalizer(
        self,
        proposal: Proposal,
        issues: list[ValidationIssue],
    ) -> RiskTier:
        loaded = load_yaml_bounded(proposal.content_yaml)
        if not isinstance(loaded, dict):
            issues.append(
                ValidationIssue(
                    code="invalid_yaml_mapping",
                    message="Mapping normalizer proposal YAML must be a mapping.",
                )
            )
            return RiskTier.LOCAL_READ
        try:
            spec = MappingNormalizerSpec.model_validate(loaded)
            DeclarativeMappingNormalizer(spec)
        except (ValidationError, IngestionError) as exc:
            issues.append(
                ValidationIssue(code="invalid_normalizer_schema", message=str(exc))
            )
            return RiskTier.LOCAL_READ

        if spec.name != proposal.name:
            issues.append(
                ValidationIssue(
                    code="name_mismatch",
                    message=(
                        f"Normalizer name {spec.name!r} != proposal name {proposal.name!r}."
                    ),
                )
            )
        if proposal.declared_risk_tier != RiskTier.LOCAL_READ:
            issues.append(
                ValidationIssue(
                    code="risk_tier_mismatch",
                    message="Mapping normalizers must declare risk_tier 'local_read'.",
                )
            )
        return RiskTier.LOCAL_READ
