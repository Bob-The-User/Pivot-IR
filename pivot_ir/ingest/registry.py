"""Normalizer registry and bounded header auto-detection."""

from __future__ import annotations

from pathlib import Path
from typing import Final

from pivot_ir.core.errors import IngestionError
from pivot_ir.ingest.base import (
    Normalizer,
    ensure_safe_input_file,
    open_safe_binary_stream,
)

_HEADER_PREVIEW_BYTES: Final[int] = 8192
_GZIP_MAGIC: Final[bytes] = b"\x1f\x8b"


class NormalizerRegistry:
    """Deterministic registry for built-in and declarative evidence normalizers."""

    def __init__(self) -> None:
        self._normalizers: list[Normalizer] = []
        self._by_name: dict[str, Normalizer] = {}

    def register(self, normalizer: Normalizer) -> None:
        """Register a `Normalizer` instance (preserving deterministic registration order)."""
        key = normalizer.name.strip().lower()
        if not key:
            raise IngestionError("Normalizer name cannot be empty.")
        if key in self._by_name:
            self._normalizers = [n for n in self._normalizers if n.name.strip().lower() != key]
        self._normalizers.append(normalizer)
        self._by_name[key] = normalizer

    def get(self, name: str) -> Normalizer:
        """Retrieve a registered normalizer by name or unique source_type."""
        key = name.strip().lower()
        if key in self._by_name:
            return self._by_name[key]
        for norm in self._normalizers:
            if key in {st.lower() for st in norm.source_types}:
                return norm
        raise IngestionError(
            f"Unknown normalizer {name!r}. Available: {self.list_names()}"
        )

    def list_names(self) -> list[str]:
        """Return registered normalizer names in registration order."""
        return [n.name for n in self._normalizers]

    def detect(self, path: Path, *, original_name: str = "") -> Normalizer:
        """Select the highest-scoring normalizer for `path` (ties broken by registration order)."""
        ensure_safe_input_file(path)
        with path.open("rb") as fh:
            raw_head = fh.read(_HEADER_PREVIEW_BYTES)

        if raw_head.startswith(_GZIP_MAGIC):
            with open_safe_binary_stream(path, max_bytes=64 * 1024 * 1024) as stream:
                header_bytes = stream.read(_HEADER_PREVIEW_BYTES)
        else:
            header_bytes = raw_head

        effective_name = original_name or path.name
        best_norm: Normalizer | None = None
        best_score = 0.0

        for norm in self._normalizers:
            score = norm.can_handle(path, header_bytes, original_name=effective_name)
            if score > best_score:
                best_score = score
                best_norm = norm

        if best_norm is None or best_score <= 0.0:
            raise IngestionError(
                f"Could not detect a suitable normalizer for {effective_name!r}."
            )
        return best_norm


def default_registry() -> NormalizerRegistry:
    """Create a `NormalizerRegistry` populated in deterministic tie-break order."""
    from pivot_ir.ingest.normalizers.cloudtrail import CloudTrailNormalizer
    from pivot_ir.ingest.normalizers.csv_tsv import CsvTsvNormalizer
    from pivot_ir.ingest.normalizers.evtx import EvtxNormalizer
    from pivot_ir.ingest.normalizers.jsonl import JsonlNormalizer
    from pivot_ir.ingest.normalizers.syslog_cef import SyslogCefNormalizer
    from pivot_ir.ingest.normalizers.text_eml import TextEmlNormalizer
    from pivot_ir.integrations.exporters.timesketch import TimesketchNormalizer

    registry = NormalizerRegistry()
    registry.register(EvtxNormalizer())
    registry.register(CloudTrailNormalizer())
    registry.register(SyslogCefNormalizer())
    registry.register(TimesketchNormalizer())
    registry.register(JsonlNormalizer())
    registry.register(CsvTsvNormalizer())
    registry.register(TextEmlNormalizer())
    return registry
