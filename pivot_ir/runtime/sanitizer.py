"""Two-tier reversible entity sanitizer and streaming SSE alias rehydrator."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from typing import Any, Final

from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.errors import CaseIntegrityError
from pivot_ir.core.models import Entity, EntityVerdict

ALIAS_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\[\[PIVOT_ALIAS:[A-Z0-9]+_[0-9]{4,}\]\]")
ALIAS_TOKEN_FULL_RE: Final[re.Pattern[str]] = re.compile(
    r"^\[\[PIVOT_ALIAS:([A-Z0-9]+)_([0-9]{4,})\]\]$"
)
_ALIAS_PREFIX: Final[str] = "[[PIVOT_ALIAS:"
_PARTIAL_ALIAS_RE: Final[re.Pattern[str]] = re.compile(r"\[\[PIVOT_ALIAS:[A-Z0-9_]*\]?")
_MAX_HOLD_LEN: Final[int] = 48

_CGNAT_NET: Final[ipaddress.IPv4Network] = ipaddress.IPv4Network("100.64.0.0/10")
_INTERNAL_DOMAIN_SUFFIXES: Final[tuple[str, ...]] = (
    ".local",
    ".internal",
    ".corp",
    ".lan",
    ".home.arpa",
)
_KIND_TO_PREFIX: Final[dict[str, str]] = {
    "ipv4": "IP",
    "ipv6": "IP",
    "hostname": "HOST",
    "user": "USER",
    "email": "EMAIL",
    "domain": "DOMAIN",
    "win_path": "PATH",
    "unix_path": "PATH",
}
_HOST_BOUNDARY_PREFIXES: Final[frozenset[str]] = frozenset({"IP", "HOST", "EMAIL", "DOMAIN"})
_CASE_INSENSITIVE_KINDS: Final[frozenset[str]] = frozenset(
    {"ipv6", "hostname", "domain", "email", "win_path"}
)

_PROTECTED_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:art|edg|fnd|not|run|pip|prp|apr|untrusted_evidence)_[0-9a-f]{16,64}"
    r"|\[\[PIVOT_ALIAS:[A-Z0-9]+_[0-9]{4,}\]\]"
)

_PRIVATE_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----)?"
)
_AWS_KEY_RE: Final[re.Pattern[str]] = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_SK_KEY_RE: Final[re.Pattern[str]] = re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")
_GHP_KEY_RE: Final[re.Pattern[str]] = re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")
_SLACK_KEY_RE: Final[re.Pattern[str]] = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_BEARER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\bBearer\s+([A-Za-z0-9._~+/-]{12,}=*)"
)
_KV_SECRET_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)\b(?:api[_-]?key|secret|password|passwd|token)\s*[:=]\s*['"]?([^\s'",;]{8,})"""
)
_IPV4_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9._-])(\d{1,3}(?:\.\d{1,3}){3})(?![A-Za-z0-9._-])"
)
_BOOLEAN_NOISE: Final[frozenset[str]] = frozenset({"true", "false", "null", "none"})


def _is_sensitive_entity(entity: Entity) -> bool:
    kind = entity.kind
    verdict = entity.verdict
    val = entity.canonical_value

    if kind == "ipv4":
        if verdict == EntityVerdict.INTERNAL:
            return True
        try:
            ip = ipaddress.IPv4Address(val)
        except ValueError:
            return False
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip in _CGNAT_NET)

    if kind == "ipv6":
        if verdict == EntityVerdict.INTERNAL:
            return True
        try:
            ip6 = ipaddress.IPv6Address(val)
        except ValueError:
            return False
        if ip6.ipv4_mapped is not None:
            mapped = ip6.ipv4_mapped
            return bool(
                mapped.is_private
                or mapped.is_loopback
                or mapped.is_link_local
                or mapped in _CGNAT_NET
            )
        return bool(ip6.is_private or ip6.is_loopback or ip6.is_link_local)

    if kind in {"hostname", "user", "email", "win_path", "unix_path"}:
        return True

    if kind == "domain":
        if verdict == EntityVerdict.INTERNAL:
            return True
        lowered = val.lower()
        return any(lowered.endswith(suffix) for suffix in _INTERNAL_DOMAIN_SUFFIXES)

    return False


def _is_private_ipv4_literal(value: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return bool(ip.is_private or ip in _CGNAT_NET)


def _format_alias(prefix: str, number: int) -> str:
    return f"[[PIVOT_ALIAS:{prefix}_{number:04d}]]"


def _pattern_for_key(raw: str, prefix: str, *, case_insensitive: bool = False) -> str:
    escaped = re.escape(raw)
    if prefix in _HOST_BOUNDARY_PREFIXES:
        pat = rf"(?<![A-Za-z0-9._-]){escaped}(?![A-Za-z0-9._-])"
    elif prefix == "USER":
        pat = rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])"
    else:
        pat = escaped
    if case_insensitive:
        return f"(?i:{pat})"
    return pat


def _spans_overlap(start: int, end: int, protected: list[tuple[int, int]]) -> bool:
    for p_start, p_end in protected:
        if start < p_end and end > p_start:
            return True
    return False


class StreamingRehydrator:
    """Sliding-window streaming rehydrator for chunked LLM responses (SSE/NDJSON)."""

    def __init__(self, reverse_map: Mapping[str, str]) -> None:
        self._reverse_map: dict[str, str] = dict(reverse_map)
        self._buffer: str = ""

    def _replace_complete(self, text: str) -> str:
        return ALIAS_TOKEN_RE.sub(
            lambda m: self._reverse_map.get(m.group(0), m.group(0)),
            text,
        )

    def feed(self, chunk: str) -> str:
        """Consume a stream delta and return safely rehydrated text."""
        if not chunk:
            return ""
        self._buffer += chunk
        resolved = self._replace_complete(self._buffer)

        buf_len = len(resolved)
        scan_start = max(0, buf_len - _MAX_HOLD_LEN)
        hold_idx: int | None = None

        for idx in range(scan_start, buf_len):
            if resolved[idx] != "[":
                continue
            tail = resolved[idx:]
            if len(tail) < len(_ALIAS_PREFIX) and _ALIAS_PREFIX.startswith(tail):
                hold_idx = idx
                break
            if (
                tail.startswith(_ALIAS_PREFIX)
                and "]]" not in tail
                and len(tail) <= _MAX_HOLD_LEN
                and _PARTIAL_ALIAS_RE.fullmatch(tail) is not None
            ):
                hold_idx = idx
                break

        if hold_idx is not None:
            emit = resolved[:hold_idx]
            self._buffer = resolved[hold_idx:]
            return emit

        self._buffer = ""
        return resolved

    def flush(self) -> str:
        """Flush and rehydrate any buffered tail at end-of-stream."""
        if not self._buffer:
            return ""
        out = self._replace_complete(self._buffer)
        self._buffer = ""
        return out


class ReversibleSanitizer:
    """Two-tier deterministic sanitizer for outbound cloud LLM payloads."""

    def __init__(self) -> None:
        self._persisted_forward: dict[str, str] = {}
        self._persisted_reverse: dict[str, str] = {}
        self._key_prefix: dict[str, str] = {}
        self._case_insensitive_keys: set[str] = set()
        self._ephemeral_forward: dict[str, str] = {}
        self._ephemeral_reverse: dict[str, str] = {}
        self._used_tokens: set[str] = set()
        self._counters: dict[str, int] = {}
        self._compiled_re: re.Pattern[str] | None = None
        self._merged_forward: dict[str, str] = {}
        self._merged_forward_lower: dict[str, str] = {}
        self._dirty: bool = True

    def _next_alias(self, prefix: str) -> str:
        counter = self._counters.get(prefix, 0) + 1
        while True:
            token = _format_alias(prefix, counter)
            if token not in self._used_tokens:
                self._counters[prefix] = counter
                self._used_tokens.add(token)
                return token
            counter += 1

    def _register_persisted(
        self,
        raw: str,
        token: str,
        prefix: str,
        *,
        case_insensitive: bool = False,
    ) -> None:
        if not raw:
            return
        variants: list[str] = [raw]
        if "\\" in raw:
            variants.append(raw.replace("\\", "\\\\"))
            variants.append(raw.replace("\\", "\\\\\\\\"))
        for variant in variants:
            self._persisted_forward[variant] = token
            self._key_prefix.setdefault(variant, prefix)
            if case_insensitive:
                self._case_insensitive_keys.add(variant)
        self._dirty = True

    def _register_ephemeral(self, raw: str, prefix: str) -> str:
        if not raw:
            return raw
        if raw in self._persisted_forward:
            return self._persisted_forward[raw]
        if raw in self._ephemeral_forward:
            return self._ephemeral_forward[raw]
        token = self._next_alias(prefix)
        self._ephemeral_forward[raw] = token
        self._ephemeral_reverse[token] = raw
        self._key_prefix[raw] = prefix
        self._dirty = True
        return token

    def load_case_entities(self, handle: CaseHandle) -> int:
        """Load sensitive case entities and persist deterministic `alias_token` values.

        Returns the number of entities currently registered for sanitization.
        """
        case_id = handle.case.id
        entities = handle.repo.list_entities(case_id)

        # First pass: validate and seed counters from any existing non-null alias tokens.
        for ent in entities:
            if ent.alias_token is None:
                continue
            match = ALIAS_TOKEN_FULL_RE.fullmatch(ent.alias_token)
            if match is None:
                raise CaseIntegrityError(
                    f"Malformed alias_token on entity {ent.id!r}: {ent.alias_token!r}"
                )
            prefix, num_str = match.group(1), match.group(2)
            num_val = int(num_str)
            self._used_tokens.add(ent.alias_token)
            if num_val > self._counters.get(prefix, 0):
                self._counters[prefix] = num_val
            is_ci = ent.kind in _CASE_INSENSITIVE_KINDS
            self._persisted_reverse[ent.alias_token] = ent.canonical_value or ent.display_value
            self._register_persisted(
                ent.canonical_value, ent.alias_token, prefix, case_insensitive=is_ci
            )
            if ent.display_value and ent.display_value != ent.canonical_value:
                self._register_persisted(
                    ent.display_value, ent.alias_token, prefix, case_insensitive=is_ci
                )

        # Second pass: assign aliases to newly discovered sensitive entities.
        registered = 0
        for ent in entities:
            if not _is_sensitive_entity(ent):
                if ent.alias_token is not None:
                    registered += 1
                continue
            prefix = _KIND_TO_PREFIX.get(ent.kind)
            if prefix is None:
                continue
            if ent.alias_token is not None:
                token = ent.alias_token
            else:
                token = self._next_alias(prefix)
                saved = handle.repo.assign_entity_alias(case_id, ent.id, token)
                token = saved.alias_token or token
                self._used_tokens.add(token)
            is_ci = ent.kind in _CASE_INSENSITIVE_KINDS
            self._persisted_reverse[token] = ent.canonical_value or ent.display_value
            self._register_persisted(ent.canonical_value, token, prefix, case_insensitive=is_ci)
            if ent.display_value and ent.display_value != ent.canonical_value:
                self._register_persisted(ent.display_value, token, prefix, case_insensitive=is_ci)
            registered += 1

        self._dirty = True
        return registered

    def _detect_ephemeral(self, text: str) -> None:
        protected: list[tuple[int, int]] = [
            (m.start(), m.end()) for m in _PROTECTED_ID_RE.finditer(text)
        ]

        # Private key blocks first
        for m in _PRIVATE_KEY_RE.finditer(text):
            if not _spans_overlap(m.start(), m.end(), protected):
                self._register_ephemeral(m.group(0), "SECRET")
                protected.append((m.start(), m.end()))

        for pattern in (_AWS_KEY_RE, _SK_KEY_RE, _GHP_KEY_RE, _SLACK_KEY_RE):
            for m in pattern.finditer(text):
                if not _spans_overlap(m.start(), m.end(), protected):
                    self._register_ephemeral(m.group(0), "SECRET")
                    protected.append((m.start(), m.end()))

        for m in _BEARER_RE.finditer(text):
            val = m.group(1)
            start, end = m.start(1), m.end(1)
            if not _spans_overlap(start, end, protected):
                self._register_ephemeral(val, "SECRET")
                protected.append((start, end))

        for m in _KV_SECRET_RE.finditer(text):
            val = m.group(1)
            start, end = m.start(1), m.end(1)
            if val.lower() in _BOOLEAN_NOISE:
                continue
            if not _spans_overlap(start, end, protected):
                self._register_ephemeral(val, "SECRET")
                protected.append((start, end))

        for m in _IPV4_RE.finditer(text):
            ip_str = m.group(1)
            start, end = m.start(1), m.end(1)
            if _spans_overlap(start, end, protected):
                continue
            if _is_private_ipv4_literal(ip_str) and ip_str not in self._persisted_forward:
                self._register_ephemeral(ip_str, "IP")

    def _ensure_compiled(self) -> None:
        if not self._dirty:
            return
        merged: dict[str, str] = {}
        merged.update(self._persisted_forward)
        for raw, tok in self._ephemeral_forward.items():
            merged.setdefault(raw, tok)
        self._merged_forward = merged
        self._merged_forward_lower = {
            k.lower(): tok for k, tok in merged.items() if k in self._case_insensitive_keys
        }

        if not merged:
            self._compiled_re = None
        else:
            ordered_keys = sorted(merged.keys(), key=lambda k: (-len(k), k))
            parts = [ALIAS_TOKEN_RE.pattern] + [
                _pattern_for_key(
                    key,
                    self._key_prefix.get(key, "SECRET"),
                    case_insensitive=key in self._case_insensitive_keys,
                )
                for key in ordered_keys
            ]
            self._compiled_re = re.compile("|".join(parts))
        self._dirty = False

    def _combined_reverse_map(self) -> dict[str, str]:
        combined: dict[str, str] = {}
        combined.update(self._persisted_reverse)
        combined.update(self._ephemeral_reverse)
        return combined

    def sanitize_text(self, text: str) -> str:
        """Detect ephemeral secrets/IPs and replace all sensitive values in a single pass."""
        if not text:
            return text
        self._detect_ephemeral(text)
        self._ensure_compiled()
        if self._compiled_re is None:
            return text
        forward = self._merged_forward
        forward_lower = self._merged_forward_lower

        def _replace(match: re.Match[str]) -> str:
            matched = match.group(0)
            direct = forward.get(matched)
            if direct is not None:
                return direct
            return forward_lower.get(matched.lower(), matched)

        return self._compiled_re.sub(_replace, text)

    def rehydrate_text(self, text: str) -> str:
        """Replace all known `[[PIVOT_ALIAS:...]]` tokens with their original values."""
        if not text:
            return text
        rev = self._combined_reverse_map()
        if not rev:
            return text
        return ALIAS_TOKEN_RE.sub(lambda m: rev.get(m.group(0), m.group(0)), text)

    def sanitize_object(self, value: Any) -> Any:
        """Recursively sanitize strings inside dicts, lists, and tuples."""
        if isinstance(value, str):
            return self.sanitize_text(value)
        if isinstance(value, dict):
            return {k: self.sanitize_object(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.sanitize_object(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.sanitize_object(item) for item in value)
        return value

    def rehydrate_object(self, value: Any) -> Any:
        """Recursively rehydrate alias tokens inside dicts, lists, and tuples."""
        if isinstance(value, str):
            return self.rehydrate_text(value)
        if isinstance(value, dict):
            return {k: self.rehydrate_object(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.rehydrate_object(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.rehydrate_object(item) for item in value)
        return value

    def new_stream_rehydrator(self) -> StreamingRehydrator:
        """Create a fresh sliding-window rehydrator snapshotting current alias mappings."""
        return StreamingRehydrator(self._combined_reverse_map())
