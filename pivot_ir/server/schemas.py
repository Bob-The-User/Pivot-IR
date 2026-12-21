"""Strict Pydantic v2 request/response schemas for the Pivot-IR daemon REST API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from pivot_ir.core.models import (
    Approval,
    ApprovalStatus,
    Artifact,
    AuditEntry,
    Case,
    CaseManifest,
    Edge,
    EffectiveEvent,
    Entity,
    Finding,
    FindingCitation,
    FindingStatus,
    NoteReport,
    PipelineRun,
    PolicyDecision,
    Proposal,
    RiskTier,
    RunStatus,
    SQLHuntDefinition,
    SQLQueryResult,
    StrictModel,
    TLPLevel,
    ToolOutputPointer,
    UtcDateTime,
)


class HealthResponse(StrictModel):
    """Unauthenticated daemon liveness probe payload."""

    status: Literal["ok"] = "ok"
    version: str
    pid: int


class BootstrapExchangeRequest(StrictModel):
    """Single-use `#bootstrap=<code>` exchange payload."""

    code: str = Field(min_length=1, max_length=256)


class BootstrapExchangeResponse(StrictModel):
    """In-memory bearer session token issued after single-use bootstrap exchange."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_at: UtcDateTime
    actor_id: str
    role: str


class AuthMeResponse(StrictModel):
    """Current authenticated actor identity and auth method."""

    actor_id: str
    role: str
    auth_method: Literal["cli_token", "session_token"]
    session_id: str | None = None


class SSETicketRequest(StrictModel):
    """Request to mint a short-lived, single-use, case-scoped SSE ticket."""

    case_id: str = Field(min_length=1, max_length=128)


class SSETicketResponse(StrictModel):
    """Short-lived single-use SSE ticket response."""

    ticket: str
    case_id: str
    expires_at: UtcDateTime


class CreateCaseRequest(StrictModel):
    """Request body for `POST /api/v1/cases`."""

    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    tlp_level: TLPLevel | None = None
    offline_only: bool | None = None
    sanitization_enabled: bool = True
    case_id: str | None = None


class CaseSummaryDTO(StrictModel):
    """Summary entry for `GET /api/v1/cases`."""

    case_id: str
    name: str
    tlp_level: TLPLevel
    offline_only: bool
    sanitization_enabled: bool
    schema_version: int
    audit_head_seq: int
    audit_head_hash: str
    updated_at: UtcDateTime


class CaseDetailDTO(StrictModel):
    """Combined case record, manifest, and aggregate counts."""

    case: Case
    manifest: CaseManifest
    artifact_count: int
    event_count: int
    entity_count: int
    finding_count: int
    pending_approval_count: int


class CasePolicyUpdateRequest(StrictModel):
    """Request body for `PATCH /api/v1/cases/{case_id}/policy`."""

    settings: dict[str, Any]


class ArtifactPreviewResponse(StrictModel):
    """Bounded UTF-8 preview of a verified sealed artifact."""

    artifact_id: str
    sha256: str
    original_name: str
    offset: int
    max_bytes: int
    total_size_bytes: int
    truncated: bool
    content: str


class ReindexRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/reindex`."""

    artifact_id: str | None = None
    format_name: str | None = None
    mapping_yaml: str | None = None
    assumed_tz: str = "UTC"


class TimelinePageResponse(StrictModel):
    """Paginated timeline events with filter facets."""

    case_id: str
    total: int
    limit: int
    offset: int
    events: list[EffectiveEvent]
    facets: dict[str, dict[str, int]] = Field(default_factory=dict)


class SkewUpdateRequest(StrictModel):
    """Request body for `PATCH /api/v1/cases/{case_id}/timeline/skew`."""

    artifact_id: str = Field(min_length=1, max_length=128)
    clock_skew_ms: int


class HuntQueryRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/timeline/hunt`."""

    sql: str | None = None
    hunt_name: str | None = None
    hunt_definition: SQLHuntDefinition | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=15.0, gt=0, le=120.0)
    max_rows: int = Field(default=1000, ge=1, le=10_000)


class HuntQueryResponse(StrictModel):
    """Sandboxed DuckDB SQL hunt response."""

    case_id: str
    hunt_name: str | None = None
    result: SQLQueryResult


class GraphResponse(StrictModel):
    """Bounded `k`-hop provenance graph response."""

    case_id: str
    root_entity_id: str | None = None
    hops: int
    nodes: list[Entity]
    edges: list[Edge]
    truncated: bool = False


class EnrichEntityRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/entities/enrich`."""

    provider: str = Field(min_length=1, max_length=64)
    value: str | None = None
    kind: str | None = None
    entity_id: str | None = None
    approval_id: str | None = None


class CreateFindingRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/findings`."""

    title: str = Field(min_length=1, max_length=300)
    summary: str = ""
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    mitre_techniques: list[str] = Field(default_factory=list)
    supporting_queries: list[str] = Field(default_factory=list)
    entity_ids: list[str] = Field(default_factory=list)


class UpdateFindingRequest(StrictModel):
    """Editable finding metadata (never mutates `status`)."""

    title: str | None = Field(default=None, min_length=1, max_length=300)
    summary: str | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    mitre_techniques: list[str] | None = None
    supporting_queries: list[str] | None = None


class FindingStatusRequest(StrictModel):
    """Non-confirm finding status transition."""

    status: FindingStatus


class AddCitationRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/findings/{finding_id}/citations`."""

    target_type: Literal["event", "artifact"]
    target_id: str = Field(min_length=1, max_length=256)
    excerpt: str = ""


class FindingDetailDTO(StrictModel):
    """Finding paired with its citations and linked entity IDs."""

    finding: Finding
    citations: list[FindingCitation] = Field(default_factory=list)
    entity_ids: list[str] = Field(default_factory=list)


class WriteNoteRequest(StrictModel):
    """Request body for `PUT /api/v1/cases/{case_id}/notes`."""

    relpath: str = Field(min_length=1, max_length=256)
    content: str
    title: str | None = None


class NoteContentResponse(StrictModel):
    """Note metadata paired with full UTF-8 content."""

    note: NoteReport
    content: str


class ExportRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/exports`."""

    format: Literal["md", "html", "stix", "timesketch-csv", "timesketch-jsonl"]
    filename: str | None = None
    title: str | None = None
    defang_iocs: bool = True
    strict_citations: bool = True
    persist_to_reports: bool = True


class ExportResponse(StrictModel):
    """Export result metadata with optional inline content when `persist_to_reports=False`."""

    case_id: str
    format: str
    relpath: str | None = None
    filename: str
    size_bytes: int
    content: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class RunToolRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/tools/run`."""

    tool_name: str = Field(min_length=1, max_length=200)
    args: dict[str, Any] = Field(default_factory=dict)
    approval_id: str | None = None


class RunPipelineRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/pipelines/run`."""

    pipeline_name: str = Field(min_length=1, max_length=128)
    inputs: dict[str, Any] = Field(default_factory=dict)
    approval_id: str | None = None


class ResumePipelineRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/pipelines/{run_id}/resume`."""

    approval_id: str | None = None


class StartAgentRunRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/runs`."""

    prompt: str = Field(min_length=1, max_length=20_000)
    agent_name: str = "lead_investigator"
    profile: str | None = None
    max_turns: int | None = Field(default=None, ge=1, le=100)
    max_total_tokens: int | None = Field(default=None, ge=100, le=10_000_000)
    max_subagent_depth: int | None = Field(default=None, ge=0, le=5)
    allow_cloud_tlp_red: bool = False
    async_mode: bool = True


class ResumeAgentRunRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/runs/{run_id}/resume`."""

    approval_id: str | None = None
    async_mode: bool = True


class AgentRunSummaryDTO(StrictModel):
    """Bounded `AgentRun` DTO stripping bulky `checkpoint.messages` for list endpoints."""

    id: str
    case_id: str
    parent_run_id: str | None = None
    role: str
    pack_name: str
    pack_hash: str
    model_id: str
    temperature: float
    seed: int | None = None
    status: RunStatus
    prompt: str
    final_summary: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    has_checkpoint: bool = False
    pending_approval_id: str | None = None
    error: str | None = None
    started_at: UtcDateTime
    ended_at: UtcDateTime | None = None


class AgentRunStartResponse(StrictModel):
    """Immediate `202` acknowledgement for async agent runs."""

    status: Literal["queued", "running"] = "running"
    run_id: str
    case_id: str


class ApprovalDecisionRequest(StrictModel):
    """Request body for approving or denying a pending HITL approval."""

    edited_args: dict[str, Any] | None = None
    decided_by: str | None = None


class AnalyzeProposalsRequest(StrictModel):
    """Request body for `POST /api/v1/cases/{case_id}/proposals/analyze`."""

    min_occurrences: int = Field(default=2, ge=1, le=100)


class ProposalDecisionRequest(StrictModel):
    """Request body for promoting or rejecting a workflow crystallization proposal."""

    target_pack: str | None = None
    decided_by: str | None = None
    reason: str = ""


class ProposalDiffResponse(StrictModel):
    """Unified diff preview between a proposal and existing pack file."""

    proposal_id: str
    kind: str
    target_name: str
    diff: str


class AuditPageResponse(StrictModel):
    """Filtered, paginated audit log response."""

    case_id: str
    total: int
    limit: int
    offset: int
    entries: list[AuditEntry]


class AuditVerifyResponse(StrictModel):
    """Cryptographic audit chain verification response."""

    case_id: str
    valid: bool
    entries_verified: int
    head_seq: int
    head_hash: str
    error: str | None = None


class SecretSetRequest(StrictModel):
    """Request body for `POST /api/v1/secrets` (write-only; value never echoed)."""

    name: str = Field(min_length=1, max_length=128)
    value: str = Field(min_length=1, max_length=16_384)


class SecretsListResponse(StrictModel):
    """Configured secret names only (zero values)."""

    backend: str
    names: list[str]


class SecretStatusResponse(StrictModel):
    """Confirmation payload without echoing any secret value."""

    backend: str
    name: str
    status: Literal["stored", "deleted"]


class IntegrationStatusResponse(StrictModel):
    """Non-secret integration readiness overview (graceful when vault is locked)."""

    secret_store_backend: str | None = None
    secret_store_locked: bool = False
    secret_names: list[str] = Field(default_factory=list)
    llm_profiles: list[dict[str, Any]] = Field(default_factory=list)
    osint_providers: list[dict[str, Any]] = Field(default_factory=list)
    mcp_servers: list[dict[str, Any]] = Field(default_factory=list)


class ApprovalPausedResponse(StrictModel):
    """Structured `202 Accepted` body returned when HITL approval is required."""

    status: Literal["awaiting_approval"] = "awaiting_approval"
    approval_id: str
    detail: str
    approval: Approval | None = None
    run_id: str | None = None


class ArtifactListResponse(StrictModel):
    """List of case artifacts."""

    case_id: str
    artifacts: list[Artifact]


class PipelineRunResponse(StrictModel):
    """Outcome of a pipeline execution or resume."""

    pipeline_run: PipelineRun
    steps: list[dict[str, Any]] = Field(default_factory=list)


class ToolRunResponse(StrictModel):
    """Outcome of a single wrapper or MCP tool execution."""

    tool_name: str
    pointer: ToolOutputPointer


class ProposalListResponse(StrictModel):
    """List of workflow crystallization proposals."""

    case_id: str
    proposals: list[Proposal]


class ApprovalListResponse(StrictModel):
    """List of HITL approval records."""

    case_id: str
    approvals: list[Approval]


__all__ = [
    "AddCitationRequest",
    "AgentRunStartResponse",
    "AgentRunSummaryDTO",
    "AnalyzeProposalsRequest",
    "ApprovalDecisionRequest",
    "ApprovalListResponse",
    "ApprovalPausedResponse",
    "ApprovalStatus",
    "ArtifactListResponse",
    "ArtifactPreviewResponse",
    "AuditPageResponse",
    "AuditVerifyResponse",
    "AuthMeResponse",
    "BootstrapExchangeRequest",
    "BootstrapExchangeResponse",
    "CaseDetailDTO",
    "CasePolicyUpdateRequest",
    "CaseSummaryDTO",
    "CreateCaseRequest",
    "CreateFindingRequest",
    "EnrichEntityRequest",
    "ExportRequest",
    "ExportResponse",
    "FindingDetailDTO",
    "FindingStatusRequest",
    "GraphResponse",
    "HealthResponse",
    "HuntQueryRequest",
    "HuntQueryResponse",
    "IntegrationStatusResponse",
    "NoteContentResponse",
    "PipelineRunResponse",
    "PolicyDecision",
    "ProposalDecisionRequest",
    "ProposalDiffResponse",
    "ProposalListResponse",
    "ReindexRequest",
    "ResumeAgentRunRequest",
    "ResumePipelineRequest",
    "RiskTier",
    "RunPipelineRequest",
    "RunToolRequest",
    "SSETicketRequest",
    "SSETicketResponse",
    "SecretSetRequest",
    "SecretStatusResponse",
    "SecretsListResponse",
    "SkewUpdateRequest",
    "StartAgentRunRequest",
    "TimelinePageResponse",
    "ToolRunResponse",
    "UpdateFindingRequest",
    "WriteNoteRequest",
    "datetime",
]
