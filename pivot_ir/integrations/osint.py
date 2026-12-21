"""Reference TLP-gated, SSRF-guarded OSINT enrichment providers and service."""

from __future__ import annotations

import io
import ipaddress
import json
import re
import socket
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Final, Protocol, runtime_checkable
from urllib.parse import quote

import httpx
from pydantic import Field

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.canonicalize import (
    canonicalize,
    entity_case_id,
    global_entity_key,
)
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import CanonicalizationError, OSINTError, PolicyDeniedError
from pivot_ir.core.models import (
    Artifact,
    Entity,
    EntityKind,
    EntityVerdict,
    IngestStatus,
    RiskTier,
    StrictModel,
    TLPLevel,
    UtcDateTime,
    new_prefixed_id,
    utc_now,
)
from pivot_ir.core.net import (
    IPResolver,
    build_ssrf_guarded_client,
    fetch_with_validated_redirects,
    unwrap_ip_candidates,
)
from pivot_ir.core.protocols import SecretStore
from pivot_ir.core.secrets import get_secret_store
from pivot_ir.policy.engine import PolicyEngine, PolicyRequest

_HASH_KINDS: Final[frozenset[EntityKind]] = frozenset(
    {EntityKind.MD5, EntityKind.SHA1, EntityKind.SHA256}
)
_MD5_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{32}$")
_SHA1_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{64}$")

_NON_PUBLIC_V4_NETS: Final[tuple[ipaddress.IPv4Network, ...]] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_NON_PUBLIC_V6_NETS: Final[tuple[ipaddress.IPv6Network, ...]] = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)

_VERDICT_RANK: Final[dict[EntityVerdict, int]] = {
    EntityVerdict.UNKNOWN: 0,
    EntityVerdict.BENIGN: 1,
    EntityVerdict.SUSPICIOUS: 2,
    EntityVerdict.MALICIOUS: 3,
}


def is_non_public_infrastructure_ip(value: str) -> bool:
    """Return True for private/internal/special IPs while preserving RFC 5737/3849 test IPs."""
    try:
        parsed = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    for candidate in unwrap_ip_candidates(parsed):
        if isinstance(candidate, ipaddress.IPv4Address):
            if any(candidate in net for net in _NON_PUBLIC_V4_NETS):
                return True
        else:
            if any(candidate in net for net in _NON_PUBLIC_V6_NETS):
                return True
    return False


def merge_verdicts(existing: EntityVerdict, incoming: EntityVerdict) -> EntityVerdict:
    """Conservatively merge verdicts without downgrading `MALICIOUS` or overwriting `INTERNAL`."""
    if existing == EntityVerdict.INTERNAL:
        return EntityVerdict.INTERNAL
    if incoming == EntityVerdict.INTERNAL:
        return EntityVerdict.INTERNAL if existing == EntityVerdict.UNKNOWN else existing
    if _VERDICT_RANK.get(incoming, 0) > _VERDICT_RANK.get(existing, 0):
        return incoming
    return existing


def _detect_kind_and_value(raw_target: str) -> tuple[EntityKind, str]:
    text = raw_target.strip()
    if not text:
        raise OSINTError("OSINT target cannot be empty.")
    if ":" in text and not text.startswith(("http://", "https://", "hxxp://", "hxxps://")):
        prefix, sep, rest = text.partition(":")
        if sep:
            try:
                candidate_kind = EntityKind(prefix.strip().lower())
                return candidate_kind, rest.strip()
            except ValueError:
                pass
    if text.lower().startswith(("http://", "https://", "hxxp://", "hxxps://")):
        return EntityKind.URL, text
    if _SHA256_RE.fullmatch(text):
        return EntityKind.SHA256, text
    if _SHA1_RE.fullmatch(text):
        return EntityKind.SHA1, text
    if _MD5_RE.fullmatch(text):
        return EntityKind.MD5, text
    try:
        ip = ipaddress.ip_address(text.replace("[.]", ".").replace("[:]", ":"))
        return (EntityKind.IPV4 if isinstance(ip, ipaddress.IPv4Address) else EntityKind.IPV6), text
    except ValueError:
        pass
    return EntityKind.DOMAIN, text


def _safe_json_loads(raw_bytes: bytes, *, provider: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise OSINTError(f"{provider} returned invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise OSINTError(f"{provider} returned non-object JSON payload.")
    return parsed


def _check_status(resp: httpx.Response, raw_bytes: bytes, *, provider: str) -> None:
    if resp.status_code >= 400 and resp.status_code != 404:
        snippet = raw_bytes.decode("utf-8", errors="replace")[:300]
        raise OSINTError(f"{provider} request failed with HTTP {resp.status_code}: {snippet}")


def _default_dns_resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return []
    ips: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        addr = sockaddr[0]
        if isinstance(addr, str) and addr not in ips:
            ips.append(addr)
    return ips


class OSINTResult(StrictModel):
    """Structured outcome returned by `OSINTEnrichmentService.enrich()`."""

    provider: str
    entity_id: str
    kind: str
    canonical_value: str
    verdict: EntityVerdict = EntityVerdict.UNKNOWN
    summary: str = ""
    artifact_id: str
    artifact_sha256: str
    data: dict[str, Any] = Field(default_factory=dict)
    fetched_at: UtcDateTime = Field(default_factory=utc_now)


@runtime_checkable
class OSINTProvider(Protocol):
    """Protocol implemented by built-in and custom OSINT enrichment adapters."""

    name: str
    supported_kinds: frozenset[EntityKind]
    secret_config_field: str | None
    secret_required: bool

    def lookup(
        self,
        entity: Entity,
        *,
        client: httpx.Client,
        api_key: str | None,
        resolver: IPResolver | None,
        max_bytes: int,
    ) -> tuple[bytes, dict[str, Any], EntityVerdict, str]:
        """Execute lookup and return `(raw_bytes, parsed_summary, verdict, human_summary)`."""
        ...


class DNSRDAPProvider:
    """Keyless DNS + RDAP enrichment provider supporting up to 3 validated HTTPS redirects."""

    name: str = "dns_rdap"
    supported_kinds: frozenset[EntityKind] = frozenset(
        {EntityKind.IPV4, EntityKind.IPV6, EntityKind.DOMAIN}
    )
    secret_config_field: str | None = None
    secret_required: bool = False

    def lookup(
        self,
        entity: Entity,
        *,
        client: httpx.Client,
        api_key: str | None,
        resolver: IPResolver | None,
        max_bytes: int,
    ) -> tuple[bytes, dict[str, Any], EntityVerdict, str]:
        _ = api_key
        kind = EntityKind(entity.kind)
        value = entity.canonical_value
        dns_ips: list[str] = []
        if kind == EntityKind.DOMAIN:
            active_resolver = resolver or _default_dns_resolve
            try:
                dns_ips = list(active_resolver(value, 443))
            except Exception:
                dns_ips = []
            url = f"https://rdap.org/domain/{quote(value, safe='')}"
        else:
            url = f"https://rdap.org/ip/{quote(value, safe='')}"

        resp, raw_bytes = fetch_with_validated_redirects(
            client,
            "GET",
            url,
            max_redirects=3,
            max_bytes=max_bytes,
            headers={"Accept": "application/rdap+json, application/json"},
            resolver=resolver,
            allow_local=False,
            error_cls=OSINTError,
        )
        _check_status(resp, raw_bytes, provider=self.name)
        rdap_json: dict[str, Any] = {}
        if resp.status_code == 200 and raw_bytes.strip():
            rdap_json = _safe_json_loads(raw_bytes, provider=self.name)

        registrar = ""
        entities = rdap_json.get("entities")
        if isinstance(entities, list):
            for ent in entities:
                if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
                    vcard = ent.get("vcardArray")
                    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                        for item in vcard[1]:
                            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                                registrar = str(item[3])
                                break
                    if not registrar:
                        registrar = str(ent.get("handle") or "")
                    break

        parsed: dict[str, Any] = {
            "dns_ips": dns_ips,
            "rdap_handle": rdap_json.get("handle"),
            "rdap_name": rdap_json.get("name"),
            "country": rdap_json.get("country"),
            "registrar": registrar or None,
            "events": rdap_json.get("events") if isinstance(rdap_json.get("events"), list) else [],
            "status_code": resp.status_code,
        }
        parts = []
        if dns_ips:
            parts.append(f"dns={','.join(dns_ips[:5])}")
        if parsed["rdap_name"]:
            parts.append(f"name={parsed['rdap_name']}")
        if parsed["country"]:
            parts.append(f"country={parsed['country']}")
        if parsed["registrar"]:
            parts.append(f"registrar={parsed['registrar']}")
        summary = f"dns_rdap: {' '.join(parts)}" if parts else "dns_rdap: lookup complete"
        envelope = {"dns_ips": dns_ips, "rdap": rdap_json}
        return (
            json.dumps(envelope, ensure_ascii=False, indent=2).encode("utf-8"),
            parsed,
            EntityVerdict.UNKNOWN,
            summary,
        )


class ThreatFoxProvider:
    """abuse.ch ThreatFox IOC lookup provider (optional `Auth-Key`)."""

    name: str = "threatfox"
    supported_kinds: frozenset[EntityKind] = frozenset(
        {
            EntityKind.IPV4,
            EntityKind.DOMAIN,
            EntityKind.URL,
            EntityKind.MD5,
            EntityKind.SHA256,
        }
    )
    secret_config_field: str | None = "threatfox_secret"  # noqa: S105
    secret_required: bool = False

    def lookup(
        self,
        entity: Entity,
        *,
        client: httpx.Client,
        api_key: str | None,
        resolver: IPResolver | None,
        max_bytes: int,
    ) -> tuple[bytes, dict[str, Any], EntityVerdict, str]:
        kind = EntityKind(entity.kind)
        query_type = "search_hash" if kind in _HASH_KINDS else "search_ioc"
        body = (
            {"query": query_type, "hash": entity.canonical_value}
            if kind in _HASH_KINDS
            else {"query": query_type, "search_term": entity.canonical_value}
        )
        headers: dict[str, str] = {"Accept": "application/json"}
        if api_key:
            headers["Auth-Key"] = api_key
        resp, raw_bytes = fetch_with_validated_redirects(
            client,
            "POST",
            "https://threatfox-api.abuse.ch/api/v1/",
            max_redirects=0,
            max_bytes=max_bytes,
            headers=headers,
            json_body=body,
            resolver=resolver,
            allow_local=False,
            error_cls=OSINTError,
        )
        _check_status(resp, raw_bytes, provider=self.name)
        payload = _safe_json_loads(raw_bytes, provider=self.name)
        status = str(payload.get("query_status") or "")
        matches = payload.get("data")
        match_list = matches if isinstance(matches, list) else []
        if status == "ok" and match_list:
            verdict = EntityVerdict.MALICIOUS
            malware = str(
                match_list[0].get("malware_printable") or match_list[0].get("malware") or ""
            )
            summary = f"threatfox: {len(match_list)} match(es)" + (
                f" ({malware})" if malware else ""
            )
        else:
            verdict = EntityVerdict.UNKNOWN
            summary = f"threatfox: {status or 'no_result'}"
        parsed = {
            "query_status": status,
            "match_count": len(match_list),
            "matches": match_list[:20],
        }
        return raw_bytes, parsed, verdict, summary


class URLhausProvider:
    """abuse.ch URLhaus lookup provider (optional `Auth-Key`)."""

    name: str = "urlhaus"
    supported_kinds: frozenset[EntityKind] = frozenset(
        {
            EntityKind.URL,
            EntityKind.DOMAIN,
            EntityKind.IPV4,
            EntityKind.MD5,
            EntityKind.SHA256,
        }
    )
    secret_config_field: str | None = "urlhaus_secret"  # noqa: S105
    secret_required: bool = False

    def lookup(
        self,
        entity: Entity,
        *,
        client: httpx.Client,
        api_key: str | None,
        resolver: IPResolver | None,
        max_bytes: int,
    ) -> tuple[bytes, dict[str, Any], EntityVerdict, str]:
        kind = EntityKind(entity.kind)
        if kind == EntityKind.URL:
            endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
            form_data = {"url": entity.canonical_value}
        elif kind in {EntityKind.DOMAIN, EntityKind.IPV4}:
            endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
            form_data = {"host": entity.canonical_value}
        elif kind == EntityKind.MD5:
            endpoint = "https://urlhaus-api.abuse.ch/v1/payload/"
            form_data = {"md5_hash": entity.canonical_value}
        else:
            endpoint = "https://urlhaus-api.abuse.ch/v1/payload/"
            form_data = {"sha256_hash": entity.canonical_value}

        headers: dict[str, str] = {"Accept": "application/json"}
        if api_key:
            headers["Auth-Key"] = api_key
        from urllib.parse import urlencode

        headers["Content-Type"] = "application/x-www-form-urlencoded"
        resp, raw_bytes = fetch_with_validated_redirects(
            client,
            "POST",
            endpoint,
            max_redirects=0,
            max_bytes=max_bytes,
            headers=headers,
            content=urlencode(form_data).encode("utf-8"),
            resolver=resolver,
            allow_local=False,
            error_cls=OSINTError,
        )
        _check_status(resp, raw_bytes, provider=self.name)
        payload = _safe_json_loads(raw_bytes, provider=self.name)
        status = str(payload.get("query_status") or "")
        if status == "ok":
            url_count = int(payload.get("url_count") or 0)
            verdict = (
                EntityVerdict.MALICIOUS
                if url_count > 0 or kind == EntityKind.URL
                else EntityVerdict.SUSPICIOUS
            )
            summary = f"urlhaus: ok (url_count={url_count})"
        else:
            verdict = EntityVerdict.UNKNOWN
            summary = f"urlhaus: {status or 'no_result'}"
        parsed = {
            "query_status": status,
            "url_status": payload.get("url_status"),
            "url_count": payload.get("url_count"),
            "threat": payload.get("threat"),
        }
        return raw_bytes, parsed, verdict, summary


class AbuseIPDBProvider:
    """AbuseIPDB v2 IP reputation provider (`Key` header)."""

    name: str = "abuseipdb"
    supported_kinds: frozenset[EntityKind] = frozenset({EntityKind.IPV4, EntityKind.IPV6})
    secret_config_field: str | None = "abuseipdb_secret"  # noqa: S105
    secret_required: bool = True

    def lookup(
        self,
        entity: Entity,
        *,
        client: httpx.Client,
        api_key: str | None,
        resolver: IPResolver | None,
        max_bytes: int,
    ) -> tuple[bytes, dict[str, Any], EntityVerdict, str]:
        if not api_key:
            raise OSINTError("AbuseIPDB requires an API key in SecretStore.")
        resp, raw_bytes = fetch_with_validated_redirects(
            client,
            "GET",
            "https://api.abuseipdb.com/api/v2/check",
            max_redirects=0,
            max_bytes=max_bytes,
            headers={"Accept": "application/json", "Key": api_key},
            params={"ipAddress": entity.canonical_value, "maxAgeInDays": "90"},
            resolver=resolver,
            allow_local=False,
            error_cls=OSINTError,
        )
        _check_status(resp, raw_bytes, provider=self.name)
        payload = _safe_json_loads(raw_bytes, provider=self.name)
        data = payload.get("data")
        data_dict = data if isinstance(data, dict) else {}
        score = int(data_dict.get("abuseConfidenceScore") or 0)
        reports = int(data_dict.get("totalReports") or 0)
        if score >= 75:
            verdict = EntityVerdict.MALICIOUS
        elif score >= 25:
            verdict = EntityVerdict.SUSPICIOUS
        elif score == 0 and reports == 0:
            verdict = EntityVerdict.UNKNOWN
        else:
            verdict = EntityVerdict.BENIGN
        parsed = {
            "abuse_confidence_score": score,
            "total_reports": reports,
            "country_code": data_dict.get("countryCode"),
            "isp": data_dict.get("isp"),
            "usage_type": data_dict.get("usageType"),
        }
        summary = f"abuseipdb: score={score} reports={reports}"
        return raw_bytes, parsed, verdict, summary


class VirusTotalProvider:
    """VirusTotal v3 read-only lookup provider (binary sample uploads hard-blocked)."""

    name: str = "virustotal"
    supported_kinds: frozenset[EntityKind] = frozenset(
        {
            EntityKind.MD5,
            EntityKind.SHA1,
            EntityKind.SHA256,
            EntityKind.IPV4,
            EntityKind.DOMAIN,
        }
    )
    secret_config_field: str | None = "virustotal_secret"  # noqa: S105
    secret_required: bool = True

    def lookup(
        self,
        entity: Entity,
        *,
        client: httpx.Client,
        api_key: str | None,
        resolver: IPResolver | None,
        max_bytes: int,
    ) -> tuple[bytes, dict[str, Any], EntityVerdict, str]:
        if not api_key:
            raise OSINTError("VirusTotal requires an API key in SecretStore.")
        kind = EntityKind(entity.kind)
        if kind in _HASH_KINDS:
            path = f"files/{quote(entity.canonical_value, safe='')}"
        elif kind == EntityKind.IPV4:
            path = f"ip_addresses/{quote(entity.canonical_value, safe='')}"
        else:
            path = f"domains/{quote(entity.canonical_value, safe='')}"

        resp, raw_bytes = fetch_with_validated_redirects(
            client,
            "GET",
            f"https://www.virustotal.com/api/v3/{path}",
            max_redirects=0,
            max_bytes=max_bytes,
            headers={"Accept": "application/json", "x-apikey": api_key},
            resolver=resolver,
            allow_local=False,
            error_cls=OSINTError,
        )
        _check_status(resp, raw_bytes, provider=self.name)
        if resp.status_code == 404:
            return (
                raw_bytes or b'{"status":"not_found"}',
                {"found": False},
                EntityVerdict.UNKNOWN,
                "virustotal: not_found",
            )
        payload = _safe_json_loads(raw_bytes, provider=self.name)
        attrs = (
            payload.get("data", {}).get("attributes", {})
            if isinstance(payload.get("data"), dict)
            else {}
        )
        stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else {}
        stats_dict = stats if isinstance(stats, dict) else {}
        malicious = int(stats_dict.get("malicious") or 0)
        suspicious = int(stats_dict.get("suspicious") or 0)
        harmless = int(stats_dict.get("harmless") or 0)
        if malicious > 0:
            verdict = EntityVerdict.MALICIOUS
        elif suspicious > 0:
            verdict = EntityVerdict.SUSPICIOUS
        elif harmless > 0:
            verdict = EntityVerdict.BENIGN
        else:
            verdict = EntityVerdict.UNKNOWN
        parsed = {
            "found": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "reputation": attrs.get("reputation") if isinstance(attrs, dict) else None,
        }
        summary = f"virustotal: malicious={malicious} suspicious={suspicious} harmless={harmless}"
        return raw_bytes, parsed, verdict, summary

    def upload_sample(
        self,
        handle: CaseHandle,
        artifact_id: str,
        *,
        policy_engine: PolicyEngine | None = None,
        approval_id: str | None = None,
        actor_id: str = "analyst",
    ) -> None:
        """Hard-blocked sample upload guard (always raises `PolicyDeniedError`)."""
        engine = policy_engine or PolicyEngine()
        engine.enforce(
            handle,
            PolicyRequest(
                tool_name="osint__virustotal_upload",
                risk_tier=RiskTier.EXTERNAL_OSINT,
                uploads_raw_artifact=True,
                proposed_args={"artifact_id": artifact_id},
                actor_id=actor_id,
            ),
            approval_id=approval_id,
        )
        raise PolicyDeniedError(
            "VirusTotal binary/sample uploads are hard-blocked in Pivot-IR."
        )


def default_osint_providers() -> dict[str, OSINTProvider]:
    """Return the built-in map of reference OSINT enrichment providers."""
    providers: tuple[OSINTProvider, ...] = (
        DNSRDAPProvider(),
        ThreatFoxProvider(),
        URLhausProvider(),
        AbuseIPDBProvider(),
        VirusTotalProvider(),
    )
    return {p.name: p for p in providers}


class OSINTEnrichmentService:
    """TLP-gated, OpSec-guarded, provenance-archiving OSINT enrichment orchestrator."""

    def __init__(
        self,
        config: GlobalConfig,
        *,
        policy_engine: PolicyEngine | None = None,
        secret_store: SecretStore | None = None,
        providers: Mapping[str, OSINTProvider] | None = None,
        transport: httpx.BaseTransport | None = None,
        resolver: IPResolver | None = None,
    ) -> None:
        self._config = config
        self._policy = policy_engine or PolicyEngine()
        self._secret_store = secret_store
        self._providers: dict[str, OSINTProvider] = (
            dict(providers) if providers is not None else default_osint_providers()
        )
        self._transport = transport
        self._resolver = resolver

    @property
    def providers(self) -> dict[str, OSINTProvider]:
        """Return registered OSINT providers keyed by provider name."""
        return dict(self._providers)

    def _resolve_secret_store(self) -> SecretStore:
        return self._secret_store or get_secret_store(self._config)

    def _resolve_entity_candidate(self, handle: CaseHandle, target: str) -> Entity:
        existing = handle.repo.get_entity(target)
        if existing is not None and existing.case_id == handle.case.id:
            return existing
        raw_kind, raw_val = _detect_kind_and_value(target)
        try:
            canon = canonicalize(raw_kind, raw_val)
        except CanonicalizationError as exc:
            raise OSINTError(f"Cannot canonicalize OSINT target {target!r}: {exc}") from exc
        eid = entity_case_id(handle.case.id, canon.kind.value, canon.canonical_value)
        by_id = handle.repo.get_entity(eid)
        if by_id is not None and by_id.case_id == handle.case.id:
            return by_id
        return Entity(
            id=eid,
            case_id=handle.case.id,
            global_entity_key=global_entity_key(canon.kind.value, canon.canonical_value),
            kind=canon.kind.value,
            canonical_value=canon.canonical_value,
            display_value=canon.display_value,
        )

    def _check_public_ip_opsec(
        self,
        handle: CaseHandle,
        provider_name: str,
        kind: EntityKind,
        canonical_value: str,
        *,
        actor_id: str,
    ) -> None:
        if kind in {EntityKind.IPV4, EntityKind.IPV6} and is_non_public_infrastructure_ip(
            canonical_value
        ):
            handle.audit.append(
                handle.case.id,
                actor_id,
                "osint_private_ip_blocked",
                tool_name=f"osint__{provider_name}",
                risk_tier=RiskTier.EXTERNAL_OSINT,
                payload={
                    "provider": provider_name,
                    "kind": kind.value,
                    "canonical_value": canonical_value,
                },
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            raise PolicyDeniedError(
                f"Refusing to query public OSINT for private/internal IP address {canonical_value}."
            )

    def enrich(
        self,
        handle: CaseHandle,
        entity_or_target: str,
        *,
        provider_name: str,
        approval_id: str | None = None,
        agent_run_id: str | None = None,
        actor_id: str = "analyst",
    ) -> OSINTResult:
        """Enrich an observable through deterministic OpSec, TLP, SSRF, and provenance gates."""
        provider = self._providers.get(provider_name)
        if provider is None:
            raise OSINTError(
                f"Unknown OSINT provider {provider_name!r}. "
                f"Available: {sorted(self._providers)}"
            )

        # Gate 1: Resolve entity candidate (do not mutate repo before policy passes)
        entity = self._resolve_entity_candidate(handle, entity_or_target)
        kind = EntityKind(entity.kind)

        # Gate 2: Provider kind support check
        if kind not in provider.supported_kinds:
            raise OSINTError(
                f"OSINT provider {provider.name!r} does not support observable kind {kind.value!r}."
            )

        # Gate 3: Private/internal IP OpSec guard
        self._check_public_ip_opsec(
            handle,
            provider.name,
            kind,
            entity.canonical_value,
            actor_id=actor_id,
        )

        # Gate 4: PolicyEngine enforcement BEFORE secret lookup or HTTP
        tool_name = f"osint__{provider.name}"
        proposed_args = {
            "provider": provider.name,
            "kind": kind.value,
            "value": entity.canonical_value,
        }
        is_hash_only = kind in _HASH_KINDS

        def _validate_effective(eff_args: dict[str, Any]) -> None:
            if eff_args.get("provider") != provider.name:
                raise PolicyDeniedError(
                    f"Edited approval cannot change OSINT provider to {eff_args.get('provider')!r}."
                )
            eff_kind_raw = str(eff_args.get("kind") or "")
            eff_val_raw = str(eff_args.get("value") or "")
            try:
                eff_canon = canonicalize(eff_kind_raw, eff_val_raw)
            except CanonicalizationError as exc:
                raise PolicyDeniedError(
                    f"Edited approval contains invalid observable: {exc}"
                ) from exc
            if eff_canon.kind not in provider.supported_kinds:
                raise OSINTError(
                    f"OSINT provider {provider.name!r} does not support "
                    f"edited observable kind {eff_canon.kind.value!r}."
                )
            if (
                handle.case.tlp_level in {TLPLevel.RED, TLPLevel.AMBER_STRICT}
                and is_hash_only
                and eff_canon.kind not in _HASH_KINDS
            ):
                raise PolicyDeniedError(
                    f"Edited approval cannot mutate a TLP:{handle.case.tlp_level.value} "
                    f"hash-only lookup into {eff_canon.kind.value!r}."
                )
            self._check_public_ip_opsec(
                handle,
                provider.name,
                eff_canon.kind,
                eff_canon.canonical_value,
                actor_id=actor_id,
            )

        enforcement = self._policy.enforce(
            handle,
            PolicyRequest(
                tool_name=tool_name,
                risk_tier=RiskTier.EXTERNAL_OSINT,
                is_hash_only_osint=is_hash_only,
                proposed_args=proposed_args,
                agent_run_id=agent_run_id,
                actor_id=actor_id,
            ),
            approval_id=approval_id,
            validate_effective_args=_validate_effective,
        )

        # Resolve effective entity from approved/edited args.
        eff_args = enforcement.effective_args
        eff_canon = canonicalize(str(eff_args["kind"]), str(eff_args["value"]))
        eff_id = entity_case_id(handle.case.id, eff_canon.kind.value, eff_canon.canonical_value)
        existing_ent = handle.repo.get_entity(eff_id)
        if existing_ent is not None and existing_ent.case_id == handle.case.id:
            target_entity = existing_ent
        else:
            target_entity = Entity(
                id=eff_id,
                case_id=handle.case.id,
                global_entity_key=global_entity_key(
                    eff_canon.kind.value, eff_canon.canonical_value
                ),
                kind=eff_canon.kind.value,
                canonical_value=eff_canon.canonical_value,
                display_value=eff_canon.display_value,
            )

        # Gate 5: Call-time SecretStore lookup (strictly after PolicyEngine!)
        api_key: str | None = None
        if provider.secret_config_field is not None:
            secret_name = str(getattr(self._config.osint, provider.secret_config_field))
            store = self._resolve_secret_store()
            api_key = store.get_secret(secret_name)
            if provider.secret_required and not api_key:
                raise OSINTError(
                    f"Required OSINT API key secret {secret_name!r} for provider "
                    f"{provider.name!r} was not found in SecretStore."
                )

        # Gate 6: SSRF-guarded HTTP request
        client = build_ssrf_guarded_client(
            allow_local=False,
            timeout_seconds=self._config.osint.timeout_seconds,
            transport=self._transport,
            resolver=self._resolver,
            error_cls=OSINTError,
        )
        try:
            raw_bytes, parsed_data, verdict, summary = provider.lookup(
                target_entity,
                client=client,
                api_key=api_key,
                resolver=self._resolver,
                max_bytes=self._config.osint.max_response_bytes,
            )
        finally:
            client.close()

        # Gate 7: Provenance archival & conservative entity enrichment merge
        fetched_at: datetime = utc_now()
        art_name = f"osint_{provider.name}_{target_entity.id[:12]}.json"
        sealed = handle.artifacts.stage_and_seal(io.BytesIO(raw_bytes), original_name=art_name)
        existing_art = handle.repo.get_artifact_by_sha256(handle.case.id, sealed.sha256)
        if existing_art is not None:
            artifact = existing_art
        else:
            artifact = handle.repo.upsert_artifact(
                Artifact(
                    id=new_prefixed_id("art"),
                    case_id=handle.case.id,
                    sha256=sealed.sha256,
                    original_name=art_name,
                    stored_relpath=sealed.stored_relpath,
                    size_bytes=sealed.size_bytes,
                    source_tool=tool_name,
                    tlp_level=handle.case.tlp_level,
                    ingest_status=IngestStatus.PENDING,
                    metadata={
                        "artifact_role": "osint_response",
                        "provider": provider.name,
                        "entity_id": target_entity.id,
                    },
                )
            )

        merged_verdict = merge_verdicts(target_entity.verdict, verdict)
        updated_entity = target_entity.model_copy(
            update={
                "verdict": merged_verdict,
                "enrichment": {
                    **target_entity.enrichment,
                    provider.name: {
                        "summary": summary,
                        "verdict": verdict.value,
                        "artifact_id": artifact.id,
                        "fetched_at": fetched_at.isoformat(),
                        "data": parsed_data,
                    },
                },
            }
        )
        saved_entity = handle.repo.upsert_entity(updated_entity)

        handle.audit.append(
            handle.case.id,
            actor_id,
            "osint_enriched",
            tool_name=tool_name,
            risk_tier=RiskTier.EXTERNAL_OSINT,
            payload={
                "provider": provider.name,
                "entity_id": saved_entity.id,
                "kind": saved_entity.kind,
                "canonical_value": saved_entity.canonical_value,
                "verdict": verdict.value,
                "merged_verdict": saved_entity.verdict.value,
                "artifact_id": artifact.id,
                "artifact_sha256": artifact.sha256,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)

        return OSINTResult(
            provider=provider.name,
            entity_id=saved_entity.id,
            kind=saved_entity.kind,
            canonical_value=saved_entity.canonical_value,
            verdict=verdict,
            summary=summary,
            artifact_id=artifact.id,
            artifact_sha256=artifact.sha256,
            data=parsed_data,
            fetched_at=fetched_at,
        )
