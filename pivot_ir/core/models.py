"""Canonical Pydantic v2 data models, enums, timestamp helpers, and ID builders."""

from __future__ import annotations

import re
import secrets
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Final, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictBool, model_validator

_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9-]+")
CASE_ID_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9_-]{0,127}$")
_HUNT_PARAM_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")


def validate_case_id(value: str) -> str:
    """Validate a portable case identifier against strict filesystem-safe rules."""
    if not CASE_ID_RE.fullmatch(value):
        raise ValueError(
            f"Invalid case_id {value!r}; expected lowercase [a-z0-9][a-z0-9_-]{{0,127}}."
        )
    return value


CaseId = Annotated[str, AfterValidator(validate_case_id)]


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def normalize_utc_datetime(dt: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC (treating naive values as UTC)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime as canonical UTC microsecond ISO-8601 (`YYYY-MM-DDTHH:MM:SS.ffffffZ`)."""
    normalized = normalize_utc_datetime(dt)
    return normalized.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_utc_iso(raw: str) -> datetime:
    """Parse an ISO-8601 timestamp string and normalize it to timezone-aware UTC."""
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    return normalize_utc_datetime(parsed)


UtcDateTime = Annotated[datetime, AfterValidator(normalize_utc_datetime)]


def new_prefixed_id(prefix: str) -> str:
    """Generate a lowercase prefixed UUID hex identifier (e.g., `art_<32hex>`)."""
    clean_prefix = prefix.strip().rstrip("_").lower()
    if not clean_prefix or not re.fullmatch(r"[a-z0-9]+", clean_prefix):
        raise ValueError(f"Invalid ID prefix: {prefix!r}")
    return f"{clean_prefix}_{uuid.uuid4().hex}"


def new_case_id(name: str) -> str:
    """Generate a portable filesystem-safe case identifier (`case_<slug>_<8hex>`)."""
    slug = _SLUG_CLEAN_RE.sub("-", name.strip().lower()).strip("-")
    if not slug:
        slug = "case"
    slug = slug[:40].strip("-") or "case"
    case_id = f"case_{slug}_{secrets.token_hex(4)}"
    if not CASE_ID_RE.fullmatch(case_id):
        raise ValueError(f"Generated invalid case_id: {case_id!r}")
    return case_id


class TLPLevel(StrEnum):
    """FIRST Traffic Light Protocol (TLP) 2.0 classification levels."""

    RED = "RED"
    AMBER_STRICT = "AMBER+STRICT"
    AMBER = "AMBER"
    GREEN = "GREEN"
    CLEAR = "CLEAR"


class RiskTier(StrEnum):
    """Deterministic action risk tiers for policy evaluation."""

    LOCAL_READ = "local_read"
    LOCAL_SANDBOX = "local_sandbox"
    INTERNAL_QUERY = "internal_query"
    EXTERNAL_OSINT = "external_osint"
    ACTIVE_COLLECTION = "active_collection"
    CONTAINMENT = "containment"


class IngestStatus(StrEnum):
    """Lifecycle status of an ingested evidence artifact."""

    PENDING = "pending"
    NORMALIZED = "normalized"
    FAILED = "failed"


class EntityKind(StrEnum):
    """Canonical DFIR observable and entity kinds."""

    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    WIN_PATH = "win_path"
    UNIX_PATH = "unix_path"
    REG_KEY = "reg_key"
    CVE = "cve"
    MITRE_ATTACK = "mitre_attack"
    HOSTNAME = "hostname"
    USER = "user"
    PROCESS = "process"
    FILENAME = "filename"
    OTHER = "other"


class EntityVerdict(StrEnum):
    """Analyst or enrichment verdict attached to an entity."""

    UNKNOWN = "unknown"
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    INTERNAL = "internal"


class EventEntityRole(StrEnum):
    """Role played by an entity within an event."""

    SRC = "src"
    DST = "dst"
    ACTOR = "actor"
    TARGET = "target"
    INDICATOR = "indicator"


class FindingStatus(StrEnum):
    """Investigation finding lifecycle status."""

    OPEN = "open"
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    CITATION_BROKEN = "citation_broken"


class CitationTargetType(StrEnum):
    """Supported evidence citation targets for findings."""

    EVENT = "event"
    ARTIFACT = "artifact"


class NoteReportKind(StrEnum):
    """Kind of analyst/agent written case document."""

    NOTE = "note"
    REPORT = "report"


class RunStatus(StrEnum):
    """Execution status for agent runs and deterministic pipeline runs."""

    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    AWAITING_APPROVAL = "awaiting_approval"


class ProposalKind(StrEnum):
    """Workflow crystallization proposal kinds."""

    SQL_HUNT = "sql_hunt"
    YAML_PIPELINE = "yaml_pipeline"
    CLI_WRAPPER = "cli_wrapper"
    MAPPING_NORMALIZER = "mapping_normalizer"
    PYTHON_BRIDGE = "python_bridge"  # Reserved for v0.2+; blocked by v0.1 SQLite CHECK


class ProposalStatus(StrEnum):
    """Quarantined crystallization proposal status."""

    STAGED = "staged"
    VALIDATED = "validated"
    VALIDATION_FAILED = "validation_failed"
    PROMOTED = "promoted"
    REJECTED = "rejected"


class ApprovalStatus(StrEnum):
    """Human-in-the-loop (HITL) approval request status."""

    PENDING = "pending"
    APPROVED = "approved"
    EDITED = "edited"
    DENIED = "denied"
    EXPIRED = "expired"


class PolicyDecision(StrEnum):
    """Deterministic policy evaluation outcome."""

    ALLOW = "allow"
    HITL_APPROVAL = "hitl_approval"
    DENY = "deny"


class StrictModel(BaseModel):
    """Base Pydantic model enforcing strict schema validation (`extra='forbid'`)."""

    model_config = ConfigDict(extra="forbid")


class CanonicalResult(StrictModel):
    """Result of deterministic observable canonicalization."""

    kind: EntityKind
    canonical_value: str
    display_value: str


class SealedArtifact(StrictModel):
    """Result of streaming, hashing, and sealing a raw artifact into `artifacts/`."""

    sha256: str
    stored_relpath: str
    size_bytes: int
    original_name: str
    deduplicated: bool = False


class Case(StrictModel):
    """Canonical case metadata record stored in SQLite `cases`."""

    id: CaseId
    name: str
    description: str = ""
    tlp_level: TLPLevel = TLPLevel.AMBER
    offline_only: bool = False
    sanitization_enabled: bool = False
    settings: dict[str, Any] = Field(default_factory=dict)
    external_refs: dict[str, Any] = Field(default_factory=dict)
    created_at: UtcDateTime = Field(default_factory=utc_now)
    updated_at: UtcDateTime = Field(default_factory=utc_now)


class CaseManifest(StrictModel):
    """Portable `case.json` manifest anchoring schema version and audit chain head."""

    case_id: CaseId
    name: str
    description: str = ""
    schema_version: int = 1
    tlp_level: TLPLevel = TLPLevel.AMBER
    offline_only: bool = False
    sanitization_enabled: bool = False
    settings: dict[str, Any] = Field(default_factory=dict)
    external_refs: dict[str, Any] = Field(default_factory=dict)
    audit_head_seq: int = 0
    audit_head_hash: str
    created_at: UtcDateTime
    updated_at: UtcDateTime


class Artifact(StrictModel):
    """Immutable evidence artifact metadata stored in SQLite `artifacts`."""

    id: str = Field(default_factory=lambda: new_prefixed_id("art"))
    case_id: str
    sha256: str
    original_name: str
    stored_relpath: str
    size_bytes: int = Field(ge=0)
    media_type: str = "application/octet-stream"
    source_tool: str = ""
    tlp_level: TLPLevel = TLPLevel.AMBER
    ingest_status: IngestStatus = IngestStatus.PENDING
    normalizer_version: str = ""
    clock_skew_ms: int = 0
    collected_by: str = ""
    collected_at: UtcDateTime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    external_refs: dict[str, Any] = Field(default_factory=dict)


class Event(StrictModel):
    """Normalized forensic timeline event stored in DuckDB `events`."""

    event_id: str
    case_id: str
    timestamp_utc: UtcDateTime
    timestamp_raw: str
    tz_assumed: str | None = None
    source_type: str
    event_category: str = ""
    action: str = ""
    summary: str = ""
    severity: str = "info"
    host: str | None = None
    user_name: str | None = None
    process_name: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    artifact_id: str
    raw_offset: str
    normalized_json: dict[str, Any] = Field(default_factory=dict)
    raw_preview: str = ""


class EffectiveEvent(Event):
    """Timeline event projected through DuckDB `effective_events` with clock skew applied."""

    clock_skew_ms: int = 0
    effective_timestamp_utc: UtcDateTime


class EventEntity(StrictModel):
    """Bridge link between a DuckDB event and a SQLite entity."""

    event_id: str
    entity_id: str
    artifact_id: str
    role: EventEntityRole


class Entity(StrictModel):
    """Canonical observable node in the SQLite case entity graph."""

    id: str
    case_id: str
    global_entity_key: str
    kind: str
    canonical_value: str
    display_value: str
    alias_token: str | None = None
    verdict: EntityVerdict = EntityVerdict.UNKNOWN
    enrichment: dict[str, Any] = Field(default_factory=dict)
    external_refs: dict[str, Any] = Field(default_factory=dict)
    first_seen: UtcDateTime | None = None
    last_seen: UtcDateTime | None = None


class Edge(StrictModel):
    """Provenance-backed relationship edge between two case entities."""

    id: str = Field(default_factory=lambda: new_prefixed_id("edg"))
    case_id: str
    source_entity_id: str
    relation_type: str
    target_entity_id: str
    supporting_event_id: str | None = None
    supporting_artifact_id: str | None = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    created_at: UtcDateTime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _require_supporting_provenance(self) -> Edge:
        if self.supporting_event_id is None and self.supporting_artifact_id is None:
            raise ValueError(
                "Edge requires at least one of supporting_event_id or supporting_artifact_id."
            )
        return self


class Finding(StrictModel):
    """Investigation finding tracked in SQLite `findings`."""

    id: str = Field(default_factory=lambda: new_prefixed_id("fnd"))
    case_id: str
    title: str
    summary: str = ""
    status: FindingStatus = FindingStatus.OPEN
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    mitre_techniques: list[str] = Field(default_factory=list)
    supporting_queries: list[str] = Field(default_factory=list)
    external_refs: dict[str, Any] = Field(default_factory=dict)
    created_by: str = "analyst"
    created_at: UtcDateTime = Field(default_factory=utc_now)
    updated_at: UtcDateTime = Field(default_factory=utc_now)


class FindingCitation(StrictModel):
    """Citation linking a finding to a verified DuckDB event or SQLite artifact."""

    finding_id: str
    target_type: CitationTargetType
    target_id: str
    excerpt: str = ""


class NoteReport(StrictModel):
    """Metadata record for Markdown/HTML notes and reports inside a case."""

    id: str = Field(default_factory=lambda: new_prefixed_id("not"))
    case_id: str
    kind: NoteReportKind
    title: str
    relpath: str
    external_refs: dict[str, Any] = Field(default_factory=dict)
    created_by: str = "analyst"
    updated_at: UtcDateTime = Field(default_factory=utc_now)


class AgentRun(StrictModel):
    """Reproducible agent or subagent execution trace record."""

    id: str = Field(default_factory=lambda: new_prefixed_id("run"))
    case_id: str
    parent_run_id: str | None = None
    role: str
    pack_name: str = ""
    pack_hash: str = ""
    model_id: str = ""
    temperature: float | None = None
    seed: int | None = None
    input_artifact_hashes: list[str] = Field(default_factory=list)
    status: RunStatus = RunStatus.RUNNING
    prompt: str = ""
    token_usage: dict[str, Any] = Field(default_factory=dict)
    started_at: UtcDateTime = Field(default_factory=utc_now)
    ended_at: UtcDateTime | None = None


class PipelineRun(StrictModel):
    """Deterministic zero-LLM pipeline execution record."""

    id: str = Field(default_factory=lambda: new_prefixed_id("pip"))
    case_id: str
    pipeline_name: str
    pipeline_sha256: str = ""
    params: dict[str, Any] = Field(default_factory=dict)
    input_artifact_hashes: list[str] = Field(default_factory=list)
    status: RunStatus = RunStatus.RUNNING
    steps_summary: list[dict[str, Any]] = Field(default_factory=list)
    actor_id: str = "analyst"
    started_at: UtcDateTime = Field(default_factory=utc_now)
    ended_at: UtcDateTime | None = None


class Proposal(StrictModel):
    """Quarantined workflow crystallization proposal."""

    id: str = Field(default_factory=lambda: new_prefixed_id("prp"))
    case_id: str
    kind: ProposalKind
    name: str
    description: str = ""
    source_run_ids: list[str] = Field(default_factory=list)
    content_yaml: str
    content_sha256: str
    validation_report: dict[str, Any] = Field(default_factory=dict)
    declared_risk_tier: RiskTier = RiskTier.LOCAL_READ
    status: ProposalStatus = ProposalStatus.STAGED
    promoted_pack_name: str | None = None
    decided_by: str | None = None
    created_at: UtcDateTime = Field(default_factory=utc_now)
    decided_at: UtcDateTime | None = None


class Approval(StrictModel):
    """Persistent HITL approval gate record."""

    id: str = Field(default_factory=lambda: new_prefixed_id("apr"))
    case_id: str
    agent_run_id: str | None = None
    pipeline_run_id: str | None = None
    tool_name: str
    tool_schema_hash: str = ""
    risk_tier: RiskTier
    proposed_args: dict[str, Any] = Field(default_factory=dict)
    edited_args: dict[str, Any] | None = None
    policy_reason: str = ""
    status: ApprovalStatus = ApprovalStatus.PENDING
    decided_by: str | None = None
    created_at: UtcDateTime = Field(default_factory=utc_now)
    decided_at: UtcDateTime | None = None

    @model_validator(mode="after")
    def _validate_single_run_origin(self) -> Approval:
        if (self.agent_run_id is not None) + (self.pipeline_run_id is not None) > 1:
            raise ValueError("Approval cannot reference both agent_run_id and pipeline_run_id.")
        return self


class AuditEntry(StrictModel):
    """Hash-chained append-only audit log entry."""

    seq: int = Field(ge=1)
    case_id: str
    timestamp_utc: UtcDateTime
    actor_id: str
    action_type: str
    tool_name: str | None = None
    risk_tier: RiskTier | None = None
    policy_decision: PolicyDecision | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str


class ExecutionResult(StrictModel):
    """Structured result returned by an `ExecutionBackend`."""

    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False
    duration_ms: int = Field(default=0, ge=0)


class ValidationReport(StrictModel):
    """Outcome of `CaseValidator.validate()`."""

    case_dir: Path
    case_id: str
    valid: bool
    schema_version: int
    proposals_reset: int = 0
    warnings: list[str] = Field(default_factory=list)


class AuditVerificationResult(StrictModel):
    """Outcome of `AuditLogger.verify_chain()`."""

    case_id: str
    valid: bool
    entry_count: int
    head_seq: int
    head_hash: str
    verified_at: UtcDateTime = Field(default_factory=utc_now)


class SQLQueryResult(StrictModel):
    """Bounded result returned by sandboxed DuckDB query execution."""

    sql: str
    columns: list[str]
    rows: list[list[Any]]
    row_count: int = Field(ge=0)
    truncated: bool = False
    truncated_reason: Literal["max_rows", "max_bytes"] | None = None
    duration_ms: int = Field(default=0, ge=0)


def _validate_hunt_param_name(value: str) -> str:
    if not _HUNT_PARAM_NAME_RE.fullmatch(value):
        raise ValueError(
            f"Invalid hunt parameter name {value!r}; expected ^[a-zA-Z_][a-zA-Z0-9_]*$."
        )
    return value


class SQLHuntParamSpec(StrictModel):
    """Parameter specification for a parameterized `.sql` or `.yaml` hunt."""

    name: Annotated[str, AfterValidator(_validate_hunt_param_name)]
    type: Literal["string", "int", "float", "bool", "timestamp"] = "string"
    required: bool = True
    default: Any = None
    description: str = ""


class SQLHuntDefinition(StrictModel):
    """Loaded definition of a parameterized DuckDB SQL hunt."""

    name: str
    description: str = ""
    version: str = "1.0"
    params: list[SQLHuntParamSpec] = Field(default_factory=list)
    sql: str
    default_limit: int = Field(default=1000, ge=1)
    timeout_seconds: float = Field(default=15.0, gt=0)


class IngestResult(StrictModel):
    """Structured result of deterministic artifact ingestion or reindexing."""

    case_id: str
    artifact: Artifact
    normalizer_name: str
    normalizer_version: str
    events_inserted: int = Field(ge=0)
    entities_extracted: int = Field(ge=0)
    edges_created: int = Field(ge=0)
    deduplicated: bool = False
    broken_finding_ids: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ReindexResult(StrictModel):
    """Aggregated result of `IngestionService.reindex()`."""

    case_id: str
    artifacts_processed: int = Field(ge=0)
    artifacts_failed: int = Field(ge=0)
    events_inserted: int = Field(ge=0)
    entities_extracted: int = Field(ge=0)
    edges_created: int = Field(ge=0)
    broken_finding_ids: list[str] = Field(default_factory=list)
    results: list[IngestResult] = Field(default_factory=list)


class SkewUpdateResult(StrictModel):
    """Result of non-destructive artifact clock-skew adjustment."""

    case_id: str
    artifact_id: str
    old_clock_skew_ms: int
    new_clock_skew_ms: int


POLICY_BOOL_SETTING_KEYS: Final[frozenset[str]] = frozenset(
    {
        "allow_hash_only_osint",
        "allow_external_uploads",
        "allow_tlp_red_cloud_llm",
        "require_hitl_internal_query",
        "require_hitl_clear_osint",
    }
)


class CasePolicySettings(StrictModel):
    """Strictly typed per-case policy override flags (fail-closed on non-bool values)."""

    allow_hash_only_osint: StrictBool = False
    allow_external_uploads: StrictBool = False
    allow_tlp_red_cloud_llm: StrictBool = False
    require_hitl_internal_query: StrictBool = False
    require_hitl_clear_osint: StrictBool = False

    @classmethod
    def from_case_settings(cls, settings: Mapping[str, Any]) -> CasePolicySettings:
        """Build `CasePolicySettings` from raw `case.settings`, treating only exact `True` as on."""
        return cls(
            allow_hash_only_osint=settings.get("allow_hash_only_osint") is True,
            allow_external_uploads=settings.get("allow_external_uploads") is True,
            allow_tlp_red_cloud_llm=settings.get("allow_tlp_red_cloud_llm") is True,
            require_hitl_internal_query=settings.get("require_hitl_internal_query") is True,
            require_hitl_clear_osint=settings.get("require_hitl_clear_osint") is True,
        )


class ToolOutputPointer(StrictModel):
    """Pointer-First bounded return envelope for CLI wrappers and deterministic tools."""

    tool_name: str
    artifact_id: str
    artifact_sha256: str
    size_bytes: int = Field(ge=0)
    row_count: int = Field(default=0, ge=0)
    events_inserted: int = Field(default=0, ge=0)
    entities_extracted: int = Field(default=0, ge=0)
    top_entities: list[dict[str, Any]] = Field(default_factory=list)
    preview: str = ""
    preview_truncated: bool = False
    preview_fenced: str | None = None
    next_query_hint: str = ""
    returncode: int | None = None
    timed_out: bool = False
    output_truncated: bool = False
