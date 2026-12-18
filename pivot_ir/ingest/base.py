"""Ingestion protocols, streaming zip/gzip-bomb defenses, bounded reader, and timestamp parser."""

from __future__ import annotations

import email.utils
import io
import ipaddress
import os
import re
import stat
import zlib
from collections.abc import Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, Final, Protocol, cast, runtime_checkable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field

from pivot_ir.core.canonicalize import canonicalize
from pivot_ir.core.errors import ArchiveBombError, CanonicalizationError, IngestionError
from pivot_ir.core.models import (
    EntityKind,
    EventEntityRole,
    StrictModel,
    UtcDateTime,
    normalize_utc_datetime,
)

PLACEHOLDER_TOKENS: Final[frozenset[str]] = frozenset(
    {"", "-", "n/a", "none", "null", "unknown", "local"}
)

_GZIP_MAGIC: Final[bytes] = b"\x1f\x8b"
_CHUNK_SIZE: Final[int] = 65536
_EPOCH_NUM_RE: Final[re.Pattern[str]] = re.compile(r"^\d+(?:\.\d+)?$")
_RFC3164_RE: Final[re.Pattern[str]] = re.compile(
    r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+"
    r"(\d{2}:\d{2}:\d{2})(?:\.(\d+))?$"
)
_SLASH_TS_RE: Final[re.Pattern[str]] = re.compile(
    r"^(\d{4})/(\d{2})/(\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d+)?)(.*)$"
)
_MONTH_MAP: Final[dict[str, int]] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


def clean_field(value: Any) -> str | None:
    """Return trimmed string or `None` when empty or a known forensic placeholder."""
    if value is None:
        return None
    text = str(value).replace("\x00", "").strip()
    if text.lower() in PLACEHOLDER_TOKENS:
        return None
    return text


def canonical_ip_or_none(value: Any) -> str | None:
    """Canonicalize an IPv4/IPv6 literal, returning `None` for placeholders or non-IP values."""
    cleaned = clean_field(value)
    if cleaned is None:
        return None
    kind = EntityKind.IPV6 if ":" in cleaned else EntityKind.IPV4
    try:
        res = canonicalize(kind, cleaned)
    except CanonicalizationError:
        try:
            ip = ipaddress.ip_address(cleaned)
        except ValueError:
            return None
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return ip.compressed
    return res.canonical_value


class ParseContext(StrictModel):
    """Deterministic execution context passed to every normalizer."""

    case_id: str
    artifact_id: str
    artifact_sha256: str
    original_name: str = ""
    assumed_tz: str = "UTC"
    fallback_timestamp: UtcDateTime = Field(
        default_factory=lambda: datetime(1970, 1, 1, tzinfo=UTC)
    )
    max_uncompressed_bytes: int = Field(default=256 * 1024 * 1024, gt=0)
    max_line_bytes: int = Field(default=1_048_576, gt=0)
    max_compression_ratio: float = Field(default=100.0, gt=0)
    max_archive_depth: int = Field(default=3, ge=1)


class NormalizedObservable(StrictModel):
    """Structured observable emitted directly by a normalizer."""

    kind: EntityKind
    raw_value: str
    role: EventEntityRole = EventEntityRole.INDICATOR
    display_value: str | None = None


class NormalizedEdge(StrictModel):
    """Structured entity relationship emitted directly by a normalizer."""

    source_kind: EntityKind
    source_value: str
    relation_type: str
    target_kind: EntityKind
    target_value: str
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class NormalizedRecord(StrictModel):
    """Intermediate normalized forensic event produced by a `Normalizer`."""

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
    raw_offset: str
    normalized_json: dict[str, Any] = Field(default_factory=dict)
    raw_preview: str = ""
    structured_observables: list[NormalizedObservable] = Field(default_factory=list)
    structured_edges: list[NormalizedEdge] = Field(default_factory=list)


@runtime_checkable
class Normalizer(Protocol):
    """Protocol for deterministic evidence format normalizers."""

    name: str
    version: str
    source_types: tuple[str, ...]

    def can_handle(self, path: Path, header_bytes: bytes, *, original_name: str = "") -> float:
        """Return confidence score in `[0.0, 1.0]` for handling `path` / `header_bytes`."""
        ...

    def parse(self, path: Path, *, context: ParseContext) -> Iterator[NormalizedRecord]:
        """Yield `NormalizedRecord` items deterministically from `path`."""
        ...


class _BombState:
    """Shared byte counters across nested decompression layers."""

    def __init__(
        self,
        *,
        max_bytes: int,
        max_ratio: float,
        min_ratio_check_bytes: int,
    ) -> None:
        self.max_bytes = max_bytes
        self.max_ratio = max_ratio
        self.min_ratio_check_bytes = min_ratio_check_bytes
        self.outer_compressed_bytes = 0

    def check_output(self, layer_uncompressed_bytes: int) -> None:
        if layer_uncompressed_bytes > self.max_bytes:
            raise ArchiveBombError(
                f"Decompressed payload exceeds max_bytes ({self.max_bytes} bytes)."
            )
        if layer_uncompressed_bytes > self.min_ratio_check_bytes:
            denom = max(self.outer_compressed_bytes, 1)
            ratio = layer_uncompressed_bytes / denom
            if ratio > self.max_ratio:
                raise ArchiveBombError(
                    f"Compression ratio {ratio:.1f}x exceeds maximum {self.max_ratio:.1f}x."
                )


class _OuterCountingRawStream(io.RawIOBase):
    """Raw file wrapper enforcing max_bytes on plain files and tracking outer compressed bytes."""

    def __init__(self, fh: BinaryIO, state: _BombState) -> None:
        super().__init__()
        self._fh = fh
        self._state = state

    def readable(self) -> bool:
        return True

    def readinto(self, b: bytearray | memoryview) -> int:  # type: ignore[override]
        chunk = self._fh.read(len(b))
        if not chunk:
            return 0
        n = len(chunk)
        self._state.outer_compressed_bytes += n
        if self._state.outer_compressed_bytes > self._state.max_bytes:
            raise ArchiveBombError(
                f"Input stream exceeds max_bytes ({self._state.max_bytes} bytes)."
            )
        b[:n] = chunk
        return n

    def close(self) -> None:
        try:
            self._fh.close()
        finally:
            super().close()


class _BoundedGzipRawStream(io.RawIOBase):
    """Chunked streaming gzip decompressor with strict per-chunk output and ratio caps."""

    def __init__(self, inner: io.BufferedReader, state: _BombState) -> None:
        super().__init__()
        self._inner = inner
        self._state = state
        self._decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self._pending = bytearray()
        self._in_buf = b""
        self._eof = False
        self._layer_bytes = 0

    def readable(self) -> bool:
        return True

    def _fill_chunk(self, target_size: int) -> None:
        max_len = max(1, min(target_size, _CHUNK_SIZE))
        while len(self._pending) < max_len and not self._eof:
            if not self._in_buf:
                self._in_buf = self._inner.read(_CHUNK_SIZE)
                if not self._in_buf:
                    if not self._decomp.eof:
                        try:
                            tail = self._decomp.flush()
                        except zlib.error as exc:
                            raise IngestionError(f"Corrupt gzip stream: {exc}") from exc
                        if tail:
                            self._record_out(tail)
                    self._eof = True
                    break

            try:
                out = self._decomp.decompress(self._in_buf, max_len)
            except zlib.error as exc:
                raise IngestionError(f"Corrupt gzip stream: {exc}") from exc

            if out:
                self._record_out(out)

            if self._decomp.eof:
                leftover = self._decomp.unused_data
                self._decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                self._in_buf = leftover
                if not self._in_buf:
                    nxt = self._inner.peek(2)
                    if not nxt:
                        self._eof = True
            else:
                self._in_buf = self._decomp.unconsumed_tail

    def _record_out(self, out: bytes) -> None:
        self._layer_bytes += len(out)
        self._state.check_output(self._layer_bytes)
        self._pending.extend(out)

    def readinto(self, b: bytearray | memoryview) -> int:  # type: ignore[override]
        if self._eof and not self._pending:
            return 0
        if not self._pending:
            self._fill_chunk(len(b))
        if not self._pending:
            return 0
        n = min(len(b), len(self._pending))
        b[:n] = self._pending[:n]
        del self._pending[:n]
        return n

    def close(self) -> None:
        try:
            self._inner.close()
        finally:
            super().close()


def _assert_regular_non_symlink(path: Path) -> os.stat_result:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise IngestionError(f"Cannot inspect input path {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise IngestionError(f"Symlink input is prohibited: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise IngestionError(f"Input path must be a regular file: {path}")
    return st


@contextmanager
def open_safe_binary_stream(
    path: Path,
    *,
    max_bytes: int = 256 * 1024 * 1024,
    max_ratio: float = 100.0,
    min_ratio_check_bytes: int = 65536,
    max_depth: int = 3,
) -> Iterator[BinaryIO]:
    """Open a regular file or nested `.gz` stream with bomb, ratio, and depth guards."""
    _assert_regular_non_symlink(path)
    state = _BombState(
        max_bytes=max_bytes,
        max_ratio=max_ratio,
        min_ratio_check_bytes=min_ratio_check_bytes,
    )
    with ExitStack() as stack:
        raw_fh = stack.enter_context(path.open("rb"))
        outer_raw = _OuterCountingRawStream(raw_fh, state)
        current: io.BufferedReader = stack.enter_context(
            io.BufferedReader(outer_raw, buffer_size=_CHUNK_SIZE)
        )
        depth = 0
        while True:
            head = current.peek(2)[:2]
            if head != _GZIP_MAGIC:
                break
            depth += 1
            if depth > max_depth:
                raise ArchiveBombError(
                    f"Compressed archive nesting depth {depth} exceeds maximum {max_depth}."
                )
            gz_raw = _BoundedGzipRawStream(current, state)
            current = stack.enter_context(
                io.BufferedReader(gz_raw, buffer_size=_CHUNK_SIZE)
            )
        yield cast(BinaryIO, current)


def safe_decompress_gzip(
    path: Path,
    *,
    max_bytes: int = 64 * 1024 * 1024,
    max_ratio: float = 100.0,
    min_ratio_check_bytes: int = 65536,
    max_depth: int = 3,
) -> bytes:
    """Safely decompress a gzip file into bounded memory."""
    buf = bytearray()
    with open_safe_binary_stream(
        path,
        max_bytes=max_bytes,
        max_ratio=max_ratio,
        min_ratio_check_bytes=min_ratio_check_bytes,
        max_depth=max_depth,
    ) as stream:
        while chunk := stream.read(_CHUNK_SIZE):
            if len(buf) + len(chunk) > max_bytes:
                raise ArchiveBombError(
                    f"Decompressed payload exceeds max_bytes ({max_bytes} bytes)."
                )
            buf.extend(chunk)
    return bytes(buf)


def iter_bounded_lines(
    stream: BinaryIO,
    *,
    max_line_bytes: int = 1_048_576,
) -> Iterator[tuple[int, str, bool]]:
    """Yield `(1-based line_no, text, truncated)` without unbounded `readline()` calls."""
    line_no = 1
    buf = bytearray()
    truncated = False

    def _emit_line() -> tuple[int, str, bool]:
        if buf.endswith(b"\r"):
            del buf[-1]
        text = buf.decode("utf-8", errors="replace").replace("\x00", "")
        return line_no, text, truncated

    while chunk := stream.read(_CHUNK_SIZE):
        start = 0
        while start < len(chunk):
            nl_idx = chunk.find(b"\n", start)
            if nl_idx == -1:
                segment = chunk[start:]
                remaining = max_line_bytes - len(buf)
                if remaining > 0:
                    take = min(remaining, len(segment))
                    buf.extend(segment[:take])
                    if len(segment) > take:
                        truncated = True
                elif segment:
                    truncated = True
                break

            segment = chunk[start:nl_idx]
            remaining = max_line_bytes - len(buf)
            if remaining > 0:
                take = min(remaining, len(segment))
                buf.extend(segment[:take])
                if len(segment) > take:
                    truncated = True
            elif segment:
                truncated = True

            yield _emit_line()
            line_no += 1
            buf.clear()
            truncated = False
            start = nl_idx + 1

    if buf or truncated:
        yield _emit_line()


def _resolve_tz(assumed_tz: str) -> ZoneInfo:
    try:
        return ZoneInfo(assumed_tz)
    except ZoneInfoNotFoundError as exc:
        raise IngestionError(f"Unknown assumed timezone: {assumed_tz!r}") from exc


def parse_forensic_timestamp(
    raw: Any,
    *,
    assumed_tz: str = "UTC",
    fallback: datetime | None = None,
) -> tuple[datetime, str, str | None]:
    """Deterministically parse diverse forensic timestamps to `(utc_dt, raw_str, tz_assumed)`."""
    zone = _resolve_tz(assumed_tz)
    default_fallback = (
        normalize_utc_datetime(fallback)
        if fallback is not None
        else datetime(1970, 1, 1, tzinfo=UTC)
    )
    fallback_year = fallback.year if fallback is not None else 2026

    if raw is None:
        return default_fallback, "", "MISSING"

    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        ts = float(raw)
        if abs(ts) >= 1e12:
            ts /= 1000.0
        try:
            dt = datetime.fromtimestamp(ts, tz=UTC)
            return dt, str(raw), None
        except (OSError, OverflowError, ValueError):
            return default_fallback, str(raw), "MISSING"

    raw_str = str(raw).replace("\x00", "").strip()
    if not raw_str:
        return default_fallback, "", "MISSING"

    if _EPOCH_NUM_RE.fullmatch(raw_str):
        ts = float(raw_str)
        if abs(ts) >= 1e12:
            ts /= 1000.0
        try:
            dt = datetime.fromtimestamp(ts, tz=UTC)
            return dt, raw_str, None
        except (OSError, OverflowError, ValueError):
            return default_fallback, raw_str, "MISSING"

    # Normalize slash dates (YYYY/MM/DD HH:MM:SS...) before ISO parse
    iso_candidate = raw_str
    slash_m = _SLASH_TS_RE.fullmatch(raw_str)
    if slash_m:
        iso_candidate = (
            f"{slash_m.group(1)}-{slash_m.group(2)}-{slash_m.group(3)}"
            f"T{slash_m.group(4)}{slash_m.group(5)}"
        )
    if iso_candidate.endswith("Z"):
        iso_candidate = iso_candidate[:-1] + "+00:00"
    elif iso_candidate.endswith(" UTC"):
        iso_candidate = iso_candidate[:-4].rstrip() + "+00:00"

    try:
        parsed = datetime.fromisoformat(iso_candidate)
        if parsed.tzinfo is not None:
            return parsed.astimezone(UTC), raw_str, None
        localized = parsed.replace(tzinfo=zone).astimezone(UTC)
        return localized, raw_str, assumed_tz
    except ValueError:
        pass

    # RFC 3164 syslog: "Jan 15 10:00:00"
    rfc3164_m = _RFC3164_RE.fullmatch(raw_str)
    if rfc3164_m:
        mon = _MONTH_MAP[rfc3164_m.group(1)]
        day = int(rfc3164_m.group(2))
        hms = rfc3164_m.group(3)
        frac = rfc3164_m.group(4) or "0"
        micros = int(frac[:6].ljust(6, "0"))
        hour, minute, second = (int(p) for p in hms.split(":"))
        try:
            naive = datetime(fallback_year, mon, day, hour, minute, second, micros)
            return naive.replace(tzinfo=zone).astimezone(UTC), raw_str, assumed_tz
        except ValueError:
            return default_fallback, raw_str, "MISSING"

    # RFC 5322 email Date header
    try:
        email_dt = email.utils.parsedate_to_datetime(raw_str)
    except (TypeError, ValueError, IndexError):
        email_dt = None
    if email_dt is not None:
        if email_dt.tzinfo is not None:
            return email_dt.astimezone(UTC), raw_str, None
        return email_dt.replace(tzinfo=zone).astimezone(UTC), raw_str, assumed_tz

    return default_fallback, raw_str, "MISSING"


def ensure_safe_input_file(path: Path) -> os.stat_result:
    """Verify `path` is a regular non-symlink file before reading."""
    return _assert_regular_non_symlink(path)


__all__ = [
    "AbstractContextManager",
    "Normalizer",
    "NormalizedEdge",
    "NormalizedObservable",
    "NormalizedRecord",
    "PLACEHOLDER_TOKENS",
    "ParseContext",
    "canonical_ip_or_none",
    "clean_field",
    "ensure_safe_input_file",
    "iter_bounded_lines",
    "open_safe_binary_stream",
    "parse_forensic_timestamp",
    "safe_decompress_gzip",
]
