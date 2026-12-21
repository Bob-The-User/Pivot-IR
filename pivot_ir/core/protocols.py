"""Runtime-checkable storage, secret, and execution protocols for Pivot-IR."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from pivot_ir.core.models import (
    AgentRun,
    Approval,
    ApprovalStatus,
    Artifact,
    AuditEntry,
    Case,
    Edge,
    EffectiveEvent,
    Entity,
    Event,
    EventEntity,
    ExecutionResult,
    Finding,
    FindingCitation,
    FindingStatus,
    IngestStatus,
    NoteReport,
    PipelineRun,
    PolicyDecision,
    Proposal,
    ProposalStatus,
    RunStatus,
    SQLQueryResult,
)


@runtime_checkable
class CaseRepository(Protocol):
    """Protocol for transactional case state, entity graph, approvals, and audit storage."""

    def create_case(self, case: Case) -> Case:
        """Persist a new case record."""
        ...

    def get_case(self, case_id: str) -> Case | None:
        """Fetch a case record by ID, or return `None` if absent."""
        ...

    def update_case_settings(self, case_id: str, settings: dict[str, Any]) -> Case:
        """Replace `settings_json` on a case and bump `updated_at`."""
        ...

    def upsert_artifact(self, artifact: Artifact) -> Artifact:
        """Insert or update an artifact metadata record."""
        ...

    def get_artifact(self, artifact_id: str) -> Artifact | None:
        """Fetch an artifact by ID."""
        ...

    def get_artifact_by_sha256(self, case_id: str, sha256: str) -> Artifact | None:
        """Fetch an artifact in `case_id` by its SHA-256 hex digest."""
        ...

    def list_artifacts(self, case_id: str) -> list[Artifact]:
        """List all artifacts belonging to a case."""
        ...

    def update_artifact_status(
        self,
        artifact_id: str,
        status: IngestStatus,
        *,
        normalizer_version: str | None = None,
        metadata_patch: dict[str, Any] | None = None,
    ) -> Artifact:
        """Update artifact ingestion status and optional normalizer/metadata fields."""
        ...

    def update_artifact_skew(self, artifact_id: str, clock_skew_ms: int) -> Artifact:
        """Update the non-destructive `clock_skew_ms` offset on an artifact."""
        ...

    def upsert_entity(self, entity: Entity) -> Entity:
        """Insert or merge an entity record, preserving MIN(first_seen) and MAX(last_seen)."""
        ...

    def get_entity(self, entity_id: str) -> Entity | None:
        """Fetch an entity by per-case ID."""
        ...

    def list_entities(self, case_id: str, *, kind: str | None = None) -> list[Entity]:
        """List entities in a case, optionally filtered by kind."""
        ...

    def assign_entity_alias(self, case_id: str, entity_id: str, alias_token: str) -> Entity:
        """Idempotently assign a validated `[[PIVOT_ALIAS:KIND_NNNN]]` token to an entity."""
        ...

    def create_edge(self, edge: Edge) -> Edge:
        """Insert a provenance-backed entity relationship edge."""
        ...

    def replace_artifact_edges(
        self,
        case_id: str,
        artifact_id: str,
        edges: Sequence[Edge],
    ) -> list[Edge]:
        """Atomically replace all edges supported by `artifact_id`."""
        ...

    def commit_artifact_normalization(
        self,
        case_id: str,
        artifact_id: str,
        entities: Sequence[Entity],
        edges: Sequence[Edge],
        *,
        normalizer_version: str,
        metadata_patch: dict[str, Any] | None = None,
    ) -> Artifact:
        """Atomically upsert entities, replace artifact edges, and mark artifact normalized."""
        ...

    def list_edges(self, case_id: str, *, entity_id: str | None = None) -> list[Edge]:
        """List edges in a case, optionally filtered to edges touching `entity_id`."""
        ...

    def create_finding(self, finding: Finding) -> Finding:
        """Persist a new investigation finding."""
        ...

    def get_finding(self, finding_id: str) -> Finding | None:
        """Fetch a finding by ID."""
        ...

    def list_findings(
        self,
        case_id: str,
        *,
        status: FindingStatus | None = None,
    ) -> list[Finding]:
        """List findings in a case, optionally filtered by status."""
        ...

    def add_finding_citation(self, citation: FindingCitation) -> FindingCitation:
        """Attach an event or artifact citation to a finding."""
        ...

    def list_finding_citations(self, finding_id: str) -> list[FindingCitation]:
        """List all citations attached to a finding."""
        ...

    def link_finding_entity(self, finding_id: str, entity_id: str) -> None:
        """Link a finding to an entity in the case graph."""
        ...

    def list_finding_entity_ids(self, finding_id: str) -> list[str]:
        """List entity IDs linked to a finding ordered by `entity_id ASC`."""
        ...

    def confirm_finding(self, finding_id: str, timeline_store: TimelineStore) -> Finding:
        """Confirm a finding only if it has at least one store-verified citation."""
        ...

    def verify_finding_citations(self, case_id: str, timeline_store: TimelineStore) -> list[str]:
        """Verify citations of confirmed findings and mark broken ones `citation_broken`."""
        ...

    def set_finding_status(self, finding_id: str, status: FindingStatus) -> Finding:
        """Transition finding status (non-confirm transitions or internal state updates)."""
        ...

    def update_finding(
        self,
        finding_id: str,
        *,
        title: str | None = None,
        summary: str | None = None,
        confidence: float | None = None,
        mitre_techniques: Sequence[str] | None = None,
        supporting_queries: Sequence[str] | None = None,
    ) -> Finding:
        """Update editable finding metadata without mutating finding `status`."""
        ...

    def upsert_note_report(self, note_report: NoteReport) -> NoteReport:
        """Insert or update a note/report metadata record after path validation."""
        ...

    def get_note_report(self, note_id: str) -> NoteReport | None:
        """Fetch a note or report metadata record by ID."""
        ...

    def list_notes_reports(self, case_id: str) -> list[NoteReport]:
        """List notes and reports for a case."""
        ...

    def create_agent_run(self, run: AgentRun) -> AgentRun:
        """Persist a new agent or subagent run record."""
        ...

    def update_agent_run(
        self,
        run_id: str,
        *,
        status: RunStatus | None = None,
        token_usage: dict[str, Any] | None = None,
        ended_at: datetime | None = None,
    ) -> AgentRun:
        """Update execution status, token usage, or completion timestamp of an agent run."""
        ...

    def get_agent_run(self, run_id: str) -> AgentRun | None:
        """Fetch an agent run record by ID."""
        ...

    def list_agent_runs(
        self,
        case_id: str,
        *,
        status: RunStatus | None = None,
        parent_run_id: str | None = None,
    ) -> list[AgentRun]:
        """List agent runs in a case with optional status and parent run filters."""
        ...

    def create_pipeline_run(self, run: PipelineRun) -> PipelineRun:
        """Persist a deterministic pipeline run record."""
        ...

    def update_pipeline_run(
        self,
        run_id: str,
        *,
        status: RunStatus | None = None,
        steps_summary: list[dict[str, Any]] | None = None,
        ended_at: datetime | None = None,
    ) -> PipelineRun:
        """Update status, step summary, or completion timestamp of a pipeline run."""
        ...

    def get_pipeline_run(self, run_id: str) -> PipelineRun | None:
        """Fetch a deterministic pipeline run record by ID."""
        ...

    def list_pipeline_runs(
        self,
        case_id: str,
        *,
        status: RunStatus | None = None,
    ) -> list[PipelineRun]:
        """List deterministic pipeline runs in a case, optionally filtered by status."""
        ...

    def create_proposal(self, proposal: Proposal) -> Proposal:
        """Stage a quarantined workflow crystallization proposal."""
        ...

    def get_proposal(self, proposal_id: str) -> Proposal | None:
        """Fetch a proposal by ID."""
        ...

    def list_proposals(
        self,
        case_id: str,
        *,
        status: ProposalStatus | None = None,
    ) -> list[Proposal]:
        """List crystallization proposals in a case."""
        ...

    def reset_validated_proposals(self, case_id: str | None = None) -> int:
        """Reset imported `'validated'` proposals back to `'staged'`."""
        ...

    def update_proposal(
        self,
        proposal_id: str,
        *,
        status: ProposalStatus | None = None,
        validation_report: dict[str, Any] | None = None,
        promoted_pack_name: str | None = None,
        decided_by: str | None = None,
        decided_at: datetime | None = None,
    ) -> Proposal:
        """Update status, validation report, or decision metadata on a proposal."""
        ...

    def create_approval(self, approval: Approval) -> Approval:
        """Persist a pending HITL approval request."""
        ...

    def get_approval(self, approval_id: str) -> Approval | None:
        """Fetch an approval record by ID."""
        ...

    def list_approvals(
        self,
        case_id: str,
        *,
        status: ApprovalStatus | None = None,
        pipeline_run_id: str | None = None,
        agent_run_id: str | None = None,
    ) -> list[Approval]:
        """List approval requests in a case with optional status/origin filters."""
        ...

    def decide_approval(
        self,
        approval_id: str,
        *,
        status: ApprovalStatus,
        decided_by: str,
        edited_args: dict[str, Any] | None = None,
    ) -> Approval:
        """Record a human decision on a pending approval request."""
        ...

    def list_audit_entries(self, case_id: str) -> list[AuditEntry]:
        """Return all audit log entries for a case ordered by `seq ASC`."""
        ...

    def list_audit_entries_page(
        self,
        case_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
        action_type: str | None = None,
        actor_id: str | None = None,
        policy_decision: PolicyDecision | None = None,
        descending: bool = True,
    ) -> tuple[list[AuditEntry], int]:
        """Return a filtered, paginated slice of `audit_log` entries and total matching count."""
        ...

    def close(self) -> None:
        """Close the underlying repository connection."""
        ...


@runtime_checkable
class TimelineStore(Protocol):
    """Protocol for high-volume DuckDB timeline event storage and skew-aware queries."""

    def replace_artifact_events(
        self,
        artifact_id: str,
        events: Sequence[Event],
        event_entities: Sequence[EventEntity],
        *,
        clock_skew_ms: int = 0,
    ) -> int:
        """Atomically replace all events and entity links for an artifact."""
        ...

    def set_artifact_skew(self, artifact_id: str, clock_skew_ms: int) -> None:
        """Set non-destructive `clock_skew_ms` for an artifact without mutating `events`."""
        ...

    def query_effective_events(
        self,
        case_id: str,
        *,
        artifact_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[EffectiveEvent]:
        """Query timeline events from `effective_events` ordered by `effective_timestamp_utc`."""
        ...

    def search_effective_events(
        self,
        case_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
        artifact_id: str | None = None,
        source_type: str | None = None,
        severity: str | None = None,
        host: str | None = None,
        user_name: str | None = None,
        process_name: str | None = None,
        entity_id: str | None = None,
        search: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        sort_dir: Literal["asc", "desc"] = "asc",
    ) -> tuple[list[EffectiveEvent], int, dict[str, dict[str, int]]]:
        """Search `effective_events` with bound filters, returning `(rows, total, facets)`."""
        ...

    def event_exists(self, case_id: str, event_id: str) -> bool:
        """Return True if an event with `event_id` exists in `case_id`."""
        ...

    def existing_event_ids(self, case_id: str, event_ids: Sequence[str]) -> set[str]:
        """Return the subset of `event_ids` present in `case_id`."""
        ...

    def get_effective_events_by_ids(
        self, case_id: str, event_ids: Sequence[str]
    ) -> dict[str, EffectiveEvent]:
        """Fetch `EffectiveEvent` records keyed by `event_id` in bounded chunks."""
        ...

    def count_events(self, case_id: str, *, artifact_id: str | None = None) -> int:
        """Count stored events in a case or for a specific artifact."""
        ...

    def execute_sandboxed_query(
        self,
        sql: str,
        *,
        params: Mapping[str, Any] | None = None,
        timeout_seconds: float = 15.0,
        max_rows: int = 1000,
        max_bytes: int = 2 * 1024 * 1024,
    ) -> SQLQueryResult:
        """Execute a validated read-only SQL hunt under timeout and output caps."""
        ...

    def close(self) -> None:
        """Close the underlying timeline store connection."""
        ...


@runtime_checkable
class SecretStore(Protocol):
    """Protocol for isolated credential storage outside portable case directories."""

    @property
    def backend_name(self) -> str:
        """Return the canonical backend identifier (`keyring`, `vault`, or custom adapter)."""
        ...

    def set_secret(self, name: str, value: str) -> None:
        """Store or overwrite a secret by validated name."""
        ...

    def get_secret(self, name: str) -> str | None:
        """Retrieve a secret by name, or `None` if not present."""
        ...

    def delete_secret(self, name: str) -> bool:
        """Delete a secret by name; return True if it existed."""
        ...

    def list_secrets(self) -> list[str]:
        """Return sorted secret names without exposing secret values."""
        ...


@runtime_checkable
class ExecutionBackend(Protocol):
    """Protocol for isolated local CLI wrapper execution."""

    def execute(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
        cwd: Path,
        timeout_seconds: float,
        max_output_bytes: int,
    ) -> ExecutionResult:
        """Execute an argv list with explicit environment, cwd, timeout, and output caps."""
        ...
