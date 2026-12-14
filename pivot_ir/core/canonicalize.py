"""Collision-free tuple hashing, per-kind IOC canonicalization, and safe defanging."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import idna

from pivot_ir.core.errors import CanonicalizationError
from pivot_ir.core.models import CanonicalResult, EntityKind

_SCHEME_REFANG_RE = re.compile(r"^hxxp(s?)://", re.IGNORECASE)
_DOT_REFANG_RE = re.compile(r"\[\.\]|\(\.\)|\{\.\}")
_COLON_REFANG_RE = re.compile(r"\[:\]")
_AT_REFANG_RE = re.compile(r"\[@\]|\[at\]", re.IGNORECASE)

_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_MITRE_RE = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|TA\d{4}|S\d{4}|G\d{4}|M\d{4})$")
_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:\\$")
_MULTI_BACKSLASH_RE = re.compile(r"\\+")
_MULTI_SLASH_RE = re.compile(r"/+")

_REG_HIVE_ALIASES: dict[str, str] = {
    "hklm": "hkey_local_machine",
    "hkcu": "hkey_current_user",
    "hkcr": "hkey_classes_root",
    "hku": "hkey_users",
    "hkcc": "hkey_current_config",
}


def sha256_tuple(domain_tag: str, *parts: str) -> str:
    """Compute a collision-free SHA-256 hex digest over a domain-tagged JSON tuple."""
    payload = json.dumps([domain_tag, *parts], separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(payload).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize a Python object into deterministic, compact UTF-8 JSON."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def refang(raw_value: str) -> str:
    """Convert common analyst defanged notations back into parseable form."""
    text = raw_value.strip()
    text = _SCHEME_REFANG_RE.sub(lambda m: f"http{m.group(1).lower()}://", text)
    text = _DOT_REFANG_RE.sub(".", text)
    text = _COLON_REFANG_RE.sub(":", text)
    text = _AT_REFANG_RE.sub("@", text)
    return text


def _ascii_lower(value: str) -> str:
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in value)


def _coerce_kind(kind: EntityKind | str) -> EntityKind:
    if isinstance(kind, EntityKind):
        return kind
    try:
        return EntityKind(kind)
    except ValueError as exc:
        raise CanonicalizationError(f"Unsupported entity kind: {kind!r}") from exc


def _has_leading_zero_octet(raw_ip: str) -> bool:
    parts = raw_ip.split(".")
    if len(parts) != 4:
        return False
    return any(len(p) > 1 and p.startswith("0") and p.isdigit() for p in parts)


def _canonicalize_ip(kind: EntityKind, val: str, display_value: str) -> CanonicalResult:
    if _has_leading_zero_octet(val):
        raise CanonicalizationError(
            f"Leading-zero octal notation is not permitted in IPv4 addresses: {display_value!r}"
        )
    try:
        ip = ipaddress.ip_address(val)
    except ValueError as exc:
        raise CanonicalizationError(f"Invalid IP address {display_value!r}: {exc}") from exc

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return CanonicalResult(
                kind=EntityKind.IPV4,
                canonical_value=str(ip.ipv4_mapped),
                display_value=display_value,
            )
        if kind == EntityKind.IPV4:
            raise CanonicalizationError(f"Expected IPv4 address, got IPv6: {display_value!r}")
        return CanonicalResult(
            kind=EntityKind.IPV6,
            canonical_value=ip.compressed,
            display_value=display_value,
        )

    if kind == EntityKind.IPV6:
        raise CanonicalizationError(f"Expected IPv6 address, got IPv4: {display_value!r}")
    return CanonicalResult(
        kind=EntityKind.IPV4,
        canonical_value=ip.compressed,
        display_value=display_value,
    )


def _canonicalize_domain(val: str, display_value: str) -> str:
    if not val:
        raise CanonicalizationError("Domain cannot be empty.")
    if "://" in val or "/" in val or ":" in val or "@" in val or any(c.isspace() for c in val):
        raise CanonicalizationError(f"Invalid domain syntax: {display_value!r}")

    candidate = val[:-1] if val.endswith(".") else val
    if not candidate or candidate.startswith(".") or candidate.endswith(".") or ".." in candidate:
        raise CanonicalizationError(f"Invalid domain label structure: {display_value!r}")

    # Reject IPv4/IPv6 literals masquerading as domains.
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        raise CanonicalizationError(f"IP address cannot be classified as domain: {display_value!r}")

    if _has_leading_zero_octet(candidate):
        raise CanonicalizationError(f"IP address cannot be classified as domain: {display_value!r}")

    if "." not in candidate:
        raise CanonicalizationError(
            f"Domain must have at least two labels (use 'hostname' for single-label hosts): "
            f"{display_value!r}"
        )

    raw_labels = candidate.split(".")
    if any(not lbl or lbl.startswith("-") or lbl.endswith("-") for lbl in raw_labels):
        raise CanonicalizationError(
            f"Invalid domain label hyphens or empty label: {display_value!r}"
        )

    try:
        encoded = idna.encode(candidate, uts46=True).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError, ValueError) as exc:
        raise CanonicalizationError(f"Invalid IDNA domain {display_value!r}: {exc}") from exc

    if len(encoded) > 253 or "." not in encoded:
        raise CanonicalizationError(f"Domain exceeds length limits or lacks TLD: {display_value!r}")

    encoded_labels = encoded.split(".")
    if any(
        not lbl or len(lbl) > 63 or lbl.startswith("-") or lbl.endswith("-")
        for lbl in encoded_labels
    ):
        raise CanonicalizationError(f"Invalid encoded domain label: {display_value!r}")
    if all(lbl.isdigit() for lbl in encoded_labels):
        raise CanonicalizationError(f"Numeric IP-like literal is not a domain: {display_value!r}")

    return encoded


def _canonicalize_url(val: str, display_value: str) -> str:
    if any(c.isspace() for c in val):
        raise CanonicalizationError(f"URL cannot contain whitespace: {display_value!r}")
    try:
        parts = urlsplit(val)
        port = parts.port
    except ValueError as exc:
        raise CanonicalizationError(f"Malformed URL {display_value!r}: {exc}") from exc

    if not parts.scheme or not parts.hostname:
        raise CanonicalizationError(f"URL requires scheme and hostname: {display_value!r}")

    scheme = parts.scheme.lower()
    raw_host = parts.hostname

    canon_host: str
    is_ip_literal = False
    try:
        ip = ipaddress.ip_address(raw_host)
        is_ip_literal = True
    except ValueError:
        ip = None

    if is_ip_literal and ip is not None:
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped is not None:
                canon_host = str(ip.ipv4_mapped)
            else:
                canon_host = f"[{ip.compressed}]"
        else:
            if _has_leading_zero_octet(raw_host):
                raise CanonicalizationError(f"Invalid octal IPv4 in URL: {display_value!r}")
            canon_host = ip.compressed
    else:
        canon_host = _canonicalize_domain(raw_host, display_value)

    userinfo = ""
    if "@" in parts.netloc:
        userinfo_raw, _, _ = parts.netloc.rpartition("@")
        userinfo = f"{userinfo_raw}@"

    port_suffix = ""
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        port_suffix = f":{port}"

    netloc = f"{userinfo}{canon_host}{port_suffix}"
    path = parts.path if parts.path else "/"
    return urlunsplit((scheme, netloc, path, parts.query, parts.fragment))


def _canonicalize_email(val: str, display_value: str) -> str:
    if any(c.isspace() for c in val):
        raise CanonicalizationError(f"Email cannot contain whitespace: {display_value!r}")
    local_part, sep, domain_part = val.rpartition("@")
    if not sep or not local_part or not domain_part:
        raise CanonicalizationError(f"Invalid email address: {display_value!r}")
    canon_domain = _canonicalize_domain(domain_part, display_value)
    return f"{_ascii_lower(local_part)}@{canon_domain}"


def _canonicalize_win_path(val: str) -> str:
    replaced = val.replace("/", "\\")
    is_unc = replaced.startswith("\\\\")
    if is_unc:
        rest = _MULTI_BACKSLASH_RE.sub(lambda _: "\\", replaced[2:])
        collapsed = f"\\\\{rest}"
    else:
        collapsed = _MULTI_BACKSLASH_RE.sub(lambda _: "\\", replaced)

    if len(collapsed) > 3 and not _DRIVE_ROOT_RE.fullmatch(collapsed):
        collapsed = collapsed.rstrip("\\") or collapsed
    elif is_unc and len(collapsed) > 2:
        collapsed = collapsed.rstrip("\\") or "\\\\"

    return _ascii_lower(collapsed)


def _canonicalize_reg_key(val: str) -> str:
    replaced = _MULTI_BACKSLASH_RE.sub(lambda _: "\\", val.replace("/", "\\")).strip("\\")
    if not replaced:
        raise CanonicalizationError("Registry key cannot be empty.")
    parts = replaced.split("\\")
    first_lower = _ascii_lower(parts[0])
    parts[0] = _REG_HIVE_ALIASES.get(first_lower, first_lower)
    rest = [_ascii_lower(p) for p in parts[1:] if p]
    return "\\".join([parts[0], *rest])


def _canonicalize_unix_path(val: str) -> str:
    collapsed = _MULTI_SLASH_RE.sub("/", val)
    if len(collapsed) > 1:
        collapsed = collapsed.rstrip("/") or "/"
    return collapsed


def canonicalize(kind: EntityKind | str, raw_value: str) -> CanonicalResult:
    """Deterministically canonicalize an observable while preserving trimmed `display_value`."""
    entity_kind = _coerce_kind(kind)
    display_value = raw_value.strip()
    if not display_value:
        raise CanonicalizationError(f"Observable value for {entity_kind.value} cannot be empty.")

    working = (
        refang(display_value)
        if entity_kind
        in {
            EntityKind.IPV4,
            EntityKind.IPV6,
            EntityKind.DOMAIN,
            EntityKind.URL,
            EntityKind.EMAIL,
        }
        else display_value
    )

    if entity_kind in {EntityKind.IPV4, EntityKind.IPV6}:
        return _canonicalize_ip(entity_kind, working, display_value)

    if entity_kind == EntityKind.DOMAIN:
        return CanonicalResult(
            kind=EntityKind.DOMAIN,
            canonical_value=_canonicalize_domain(working, display_value),
            display_value=display_value,
        )

    if entity_kind == EntityKind.URL:
        return CanonicalResult(
            kind=EntityKind.URL,
            canonical_value=_canonicalize_url(working, display_value),
            display_value=display_value,
        )

    if entity_kind == EntityKind.EMAIL:
        return CanonicalResult(
            kind=EntityKind.EMAIL,
            canonical_value=_canonicalize_email(working, display_value),
            display_value=display_value,
        )

    if entity_kind == EntityKind.MD5:
        if not _MD5_RE.fullmatch(working):
            raise CanonicalizationError(f"Invalid MD5 hex digest: {display_value!r}")
        return CanonicalResult(
            kind=EntityKind.MD5,
            canonical_value=working.lower(),
            display_value=display_value,
        )

    if entity_kind == EntityKind.SHA1:
        if not _SHA1_RE.fullmatch(working):
            raise CanonicalizationError(f"Invalid SHA-1 hex digest: {display_value!r}")
        return CanonicalResult(
            kind=EntityKind.SHA1,
            canonical_value=working.lower(),
            display_value=display_value,
        )

    if entity_kind == EntityKind.SHA256:
        if not _SHA256_RE.fullmatch(working):
            raise CanonicalizationError(f"Invalid SHA-256 hex digest: {display_value!r}")
        return CanonicalResult(
            kind=EntityKind.SHA256,
            canonical_value=working.lower(),
            display_value=display_value,
        )

    if entity_kind == EntityKind.WIN_PATH:
        return CanonicalResult(
            kind=EntityKind.WIN_PATH,
            canonical_value=_canonicalize_win_path(working),
            display_value=display_value,
        )

    if entity_kind == EntityKind.REG_KEY:
        return CanonicalResult(
            kind=EntityKind.REG_KEY,
            canonical_value=_canonicalize_reg_key(working),
            display_value=display_value,
        )

    if entity_kind == EntityKind.UNIX_PATH:
        return CanonicalResult(
            kind=EntityKind.UNIX_PATH,
            canonical_value=_canonicalize_unix_path(working),
            display_value=display_value,
        )

    if entity_kind == EntityKind.CVE:
        upper = working.upper()
        if not _CVE_RE.fullmatch(upper):
            raise CanonicalizationError(f"Invalid CVE identifier: {display_value!r}")
        return CanonicalResult(
            kind=EntityKind.CVE,
            canonical_value=upper,
            display_value=display_value,
        )

    if entity_kind == EntityKind.MITRE_ATTACK:
        upper = working.upper()
        if not _MITRE_RE.fullmatch(upper):
            raise CanonicalizationError(f"Invalid MITRE ATT&CK identifier: {display_value!r}")
        return CanonicalResult(
            kind=EntityKind.MITRE_ATTACK,
            canonical_value=upper,
            display_value=display_value,
        )

    if entity_kind == EntityKind.HOSTNAME:
        if "://" in working or "/" in working or any(c.isspace() for c in working):
            raise CanonicalizationError(f"Invalid hostname: {display_value!r}")
        return CanonicalResult(
            kind=EntityKind.HOSTNAME,
            canonical_value=_ascii_lower(working),
            display_value=display_value,
        )

    # USER, PROCESS, FILENAME, OTHER
    return CanonicalResult(
        kind=entity_kind,
        canonical_value=working,
        display_value=display_value,
    )


def _defang_last_char(value: str, char: str, replacement: str) -> str:
    idx = value.rfind(char)
    if idx == -1:
        return value
    return f"{value[:idx]}{replacement}{value[idx + 1:]}"


def defang(kind: EntityKind | str, value: str) -> str:
    """Safely defang network/email observables for human-readable exports."""
    entity_kind = _coerce_kind(kind)
    text = value.strip()
    if entity_kind in {EntityKind.DOMAIN, EntityKind.IPV4}:
        return _defang_last_char(text, ".", "[.]")
    if entity_kind == EntityKind.IPV6:
        return _defang_last_char(text, ":", "[:]")
    if entity_kind == EntityKind.EMAIL:
        local_part, sep, domain_part = text.rpartition("@")
        if not sep:
            return text
        return f"{local_part}[@]{_defang_last_char(domain_part, '.', '[.]')}"
    if entity_kind == EntityKind.URL:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        if scheme == "http":
            defanged_scheme = "hxxp"
        elif scheme == "https":
            defanged_scheme = "hxxps"
        else:
            defanged_scheme = parts.scheme

        netloc = parts.netloc
        if parts.hostname:
            host = parts.hostname
            if ":" in host:
                defanged_host = f"[{_defang_last_char(host, ':', '[:]')}]"
            else:
                defanged_host = _defang_last_char(host, ".", "[.]")

            userinfo = ""
            hostport = netloc
            if "@" in netloc:
                userinfo_raw, _, hostport = netloc.rpartition("@")
                userinfo = f"{userinfo_raw}@"

            port_suffix = ""
            if parts.port is not None:
                port_suffix = f":{parts.port}"
            netloc = f"{userinfo}{defanged_host}{port_suffix}"

        return urlunsplit((defanged_scheme, netloc, parts.path, parts.query, parts.fragment))
    return text


def entity_case_id(case_id: str, kind: str, canonical_value: str) -> str:
    """Build deterministic per-case primary key for `entities.id`."""
    return sha256_tuple("entity_case", case_id, kind, canonical_value)


def global_entity_key(kind: str, canonical_value: str) -> str:
    """Build deterministic cross-case lookup key for `entities.global_entity_key`."""
    return sha256_tuple("entity_global", kind, canonical_value)


def event_id(case_id: str, artifact_sha256: str, source_type: str, raw_offset: str | int) -> str:
    """Build provenance-stable deterministic `events.event_id`."""
    return sha256_tuple("event", case_id, artifact_sha256, source_type, str(raw_offset))


def audit_genesis_hash(case_id: str, case_created_at_iso: str) -> str:
    """Build deterministic genesis anchor hash (`seq = 0`) for a case audit log."""
    return sha256_tuple("audit_genesis", case_id, case_created_at_iso)


def audit_entry_hash(
    prev_hash: str,
    seq: int,
    case_id: str,
    timestamp_utc_iso: str,
    actor_id: str,
    action_type: str,
    tool_name: str | None,
    risk_tier: str | None,
    policy_decision: str | None,
    payload_json: str,
) -> str:
    """Compute the chained SHA-256 hash for an `audit_log` row."""
    return sha256_tuple(
        "audit_entry",
        prev_hash,
        str(seq),
        case_id,
        timestamp_utc_iso,
        actor_id,
        action_type,
        tool_name or "",
        risk_tier or "",
        policy_decision or "",
        payload_json,
    )
