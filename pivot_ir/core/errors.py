"""Custom exception hierarchy for Pivot-IR."""

from __future__ import annotations


class PivotIRError(Exception):
    """Base exception for all Pivot-IR domain, persistence, and security errors."""


class CaseIntegrityError(PivotIRError):
    """Raised when a case bundle fails confinement, schema, or integrity validation."""


class AuditVerificationError(PivotIRError):
    """Raised when the append-only audit hash chain or head anchor verification fails."""


class CitationIntegrityError(PivotIRError):
    """Raised when a finding cannot be confirmed due to missing or unverified citations."""


class CanonicalizationError(PivotIRError):
    """Raised when an observable or IOC cannot be safely canonicalized."""


class ArtifactError(PivotIRError):
    """Raised when staging, sealing, or verifying an evidence artifact fails."""


class ArtifactSizeLimitError(ArtifactError):
    """Raised when an incoming artifact exceeds the configured maximum byte limit."""


class SecretStoreError(PivotIRError):
    """Raised when secret store configuration, permissions, or backend operations fail."""


class VaultLockedError(SecretStoreError):
    """Raised when the encrypted local vault cannot be unlocked in the current context."""


class VaultDecryptionError(SecretStoreError):
    """Raised when vault decryption or authentication tag verification fails."""


class SchemaMigrationError(PivotIRError):
    """Raised when a SQLite or DuckDB schema version is unsupported or migration fails."""


class CaseNotFoundError(PivotIRError):
    """Raised when a requested case ID or directory cannot be located."""


class IngestionError(PivotIRError):
    """Raised when artifact detection, parsing, or normalization fails."""


class ArchiveBombError(IngestionError):
    """Raised when a compressed input exceeds size, ratio, or nesting depth limits."""


class SQLSandboxError(PivotIRError):
    """Raised when an untrusted SQL hunt fails AST allowlisting or safe execution."""


class QueryTimeoutError(SQLSandboxError):
    """Raised when a sandboxed DuckDB query exceeds its execution timeout."""


class PolicyDeniedError(PivotIRError):
    """Raised when the deterministic policy engine denies an action or approval replay."""


class ApprovalRequiredError(PivotIRError):
    """Raised when an action requires persistent human-in-the-loop (HITL) approval."""

    def __init__(
        self,
        message: str,
        *,
        approval_id: str,
        approval: object | None = None,
    ) -> None:
        super().__init__(message)
        self.approval_id = approval_id
        self.approval = approval


class ToolExecutionError(PivotIRError):
    """Raised when a CLI wrapper validation, binary resolution, or subprocess execution fails."""


class PackError(PivotIRError):
    """Raised when a pack or skill fails confinement, pinning, or schema validation."""


class PipelineError(PivotIRError):
    """Raised when a deterministic pipeline definition, template, or execution fails."""


class LLMError(PivotIRError):
    """Raised when outbound LLM validation, routing, authentication, or response parsing fails."""


class AgentRuntimeError(PivotIRError):
    """Raised when multi-agent runtime execution, checkpointing, or pack pinning fails."""


class CrystallizationError(PivotIRError):
    """Raised when workflow proposal staging, validation, or promotion fails."""


class MCPError(PivotIRError):
    """Raised when MCP server configuration, transport, framing, or tool calls fail."""


class OSINTError(PivotIRError):
    """Raised when OSINT enrichment configuration, provider calls, or parsing fail."""


class ExportError(PivotIRError):
    """Raised when report, STIX, or Timesketch export/import confinement or checks fail."""


class MitreDataError(PivotIRError):
    """Raised when offline MITRE ATT&CK STIX snapshot verification or parsing fails."""


class DaemonError(PivotIRError):
    """Base exception for local daemon lifecycle, runtime descriptor, and proxy failures."""


class AuthenticationError(DaemonError):
    """Raised when bearer auth, bootstrap exchange, or SSE ticket verification fails."""


class ForbiddenError(DaemonError):
    """Raised when an authenticated actor lacks permission or fails host/origin checks."""


class RunConflictError(DaemonError):
    """Raised when attempting to concurrently start or resume an already active run."""
