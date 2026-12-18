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
