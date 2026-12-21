"""Tests for TLP-gated OSINT enrichment providers, OpSec guards, and verdict merging."""

from __future__ import annotations

import json

import httpx
import pytest

from pivot_ir.core.canonicalize import entity_case_id, global_entity_key
from pivot_ir.core.case_manager import CaseManager
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import ApprovalRequiredError, PolicyDeniedError
from pivot_ir.core.models import (
    ApprovalStatus,
    Entity,
    EntityKind,
    EntityVerdict,
    TLPLevel,
)
from pivot_ir.integrations.osint import (
    OSINTEnrichmentService,
    VirusTotalProvider,
    is_non_public_infrastructure_ip,
)


class _TrackingSecrets:
    def __init__(self, data: dict[str, str]) -> None:
        self._data = dict(data)
        self.reads: list[str] = []

    @property
    def backend_name(self) -> str:
        return "memory"

    def set_secret(self, name: str, value: str) -> None:
        self._data[name] = value

    def get_secret(self, name: str) -> str | None:
        self.reads.append(name)
        return self._data.get(name)

    def delete_secret(self, name: str) -> bool:
        return self._data.pop(name, None) is not None

    def list_secrets(self) -> list[str]:
        return sorted(self._data.keys())


def _mock_osint_transport(req: httpx.Request) -> httpx.Response:
    host = req.url.host
    if host == "rdap.org":
        return httpx.Response(
            200,
            json={"handle": "NET-198-51-100", "name": "TEST-NET-2", "country": "US"},
        )
    if host == "threatfox-api.abuse.ch":
        return httpx.Response(
            200,
            json={"query_status": "ok", "data": [{"malware_printable": "Cobalt Strike"}]},
        )
    if host == "urlhaus-api.abuse.ch":
        return httpx.Response(
            200,
            json={"query_status": "ok", "url_count": 3, "threat": "malware_download"},
        )
    if host == "api.abuseipdb.com":
        return httpx.Response(
            200,
            json={"data": {"abuseConfidenceScore": 90, "totalReports": 12, "countryCode": "US"}},
        )
    if host == "www.virustotal.com":
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 15, "suspicious": 2, "harmless": 40},
                        "reputation": -50,
                    }
                }
            },
        )
    return httpx.Response(404)


def test_private_ip_opsec_guard_allows_rfc5737() -> None:
    assert is_non_public_infrastructure_ip("10.1.2.3") is True
    assert is_non_public_infrastructure_ip("192.168.1.1") is True
    assert is_non_public_infrastructure_ip("127.0.0.1") is True
    assert is_non_public_infrastructure_ip("169.254.169.254") is True
    assert is_non_public_infrastructure_ip("100.64.0.1") is True
    assert is_non_public_infrastructure_ip("fc00::1") is True
    assert is_non_public_infrastructure_ip("198.51.100.24") is False
    assert is_non_public_infrastructure_ip("203.0.113.5") is False
    assert is_non_public_infrastructure_ip("2001:db8::1") is False


def test_osint_tlp_red_amber_strict_and_offline_zero_reads_zero_http(
    tmp_config: GlobalConfig,
) -> None:
    http_calls = 0

    def _counting_handler(req: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return _mock_osint_transport(req)

    secrets = _TrackingSecrets({"virustotal_api_key": "vt-secret"})
    svc = OSINTEnrichmentService(
        tmp_config,
        secret_store=secrets,
        transport=httpx.MockTransport(_counting_handler),
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    mgr = CaseManager(tmp_config)
    for tlp, offline in (
        (TLPLevel.RED, False),
        (TLPLevel.AMBER_STRICT, False),
        (TLPLevel.CLEAR, True),
    ):
        with mgr.init_case(
            f"Deny {tlp.value} {offline}", tlp_level=tlp, offline_only=offline
        ) as handle:
            with pytest.raises(PolicyDeniedError):
                svc.enrich(handle, "198.51.100.24", provider_name="virustotal")
    assert secrets.reads == []
    assert http_calls == 0


def test_osint_tlp_red_hash_only_override_and_edited_mutation_blocked(
    tmp_config: GlobalConfig,
) -> None:
    sha = "a" * 64
    secrets = _TrackingSecrets({"virustotal_api_key": "vt-super-secret"})
    svc = OSINTEnrichmentService(
        tmp_config,
        secret_store=secrets,
        transport=httpx.MockTransport(_mock_osint_transport),
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    mgr = CaseManager(tmp_config)
    with mgr.init_case("Hash Override", tlp_level=TLPLevel.RED) as handle:
        handle.repo.update_case_settings(handle.case.id, {"allow_hash_only_osint": True})
        handle.case = handle.repo.get_case(handle.case.id)  # type: ignore[assignment]

        # IP remains denied
        with pytest.raises(PolicyDeniedError):
            svc.enrich(handle, "198.51.100.24", provider_name="virustotal")

        # SHA-256 degrades to HITL
        with pytest.raises(ApprovalRequiredError) as exc_info:
            svc.enrich(handle, f"sha256:{sha}", provider_name="virustotal")
        appr_id = exc_info.value.approval_id

        # EDITED approval mutating hash -> IP MUST be blocked BEFORE approval_consumed!
        handle.repo.decide_approval(
            appr_id,
            status=ApprovalStatus.EDITED,
            decided_by="analyst",
            edited_args={"provider": "virustotal", "kind": "ipv4", "value": "198.51.100.24"},
        )
        with pytest.raises(PolicyDeniedError, match="hash-only"):
            svc.enrich(handle, f"sha256:{sha}", provider_name="virustotal", approval_id=appr_id)
        consumed = [
            e
            for e in handle.repo.list_audit_entries(handle.case.id)
            if e.action_type == "approval_consumed"
        ]
        assert len(consumed) == 0

        # Fresh approved hash-only lookup succeeds
        with pytest.raises(ApprovalRequiredError) as exc2:
            svc.enrich(handle, f"sha256:{sha}", provider_name="virustotal")
        handle.repo.decide_approval(
            exc2.value.approval_id, status=ApprovalStatus.APPROVED, decided_by="analyst"
        )
        res = svc.enrich(
            handle,
            f"sha256:{sha}",
            provider_name="virustotal",
            approval_id=exc2.value.approval_id,
        )
        assert res.verdict == EntityVerdict.MALICIOUS


def test_osint_all_five_providers_verdict_merge_and_no_secret_leak(
    tmp_config: GlobalConfig,
) -> None:
    secret_vals = {
        "virustotal_api_key": "VT-LEAK-CHECK-SECRET",
        "abuseipdb_api_key": "ABUSE-LEAK-CHECK-SECRET",
        "threatfox_api_key": "TF-LEAK-CHECK-SECRET",
        "urlhaus_api_key": "UH-LEAK-CHECK-SECRET",
    }
    secrets = _TrackingSecrets(secret_vals)
    svc = OSINTEnrichmentService(
        tmp_config,
        secret_store=secrets,
        transport=httpx.MockTransport(_mock_osint_transport),
        resolver=lambda _h, _p: ["93.184.216.34"],
    )
    mgr = CaseManager(tmp_config)
    with mgr.init_case("OSINT Clear", tlp_level=TLPLevel.CLEAR) as handle:
        # Private IP blocked even under TLP:CLEAR
        with pytest.raises(PolicyDeniedError, match="private/internal IP"):
            svc.enrich(handle, "10.1.2.3", provider_name="dns_rdap")

        # VirusTotal sample upload hard-blocked
        with pytest.raises(PolicyDeniedError):
            VirusTotalProvider().upload_sample(handle, "art_fake")

        # Enrich RFC 5737 test IP across all 5 providers
        r_rdap = svc.enrich(handle, "198.51.100.24", provider_name="dns_rdap")
        r_tf = svc.enrich(handle, "198.51.100.24", provider_name="threatfox")
        r_uh = svc.enrich(handle, "198.51.100.24", provider_name="urlhaus")
        r_ab = svc.enrich(handle, "198.51.100.24", provider_name="abuseipdb")
        r_vt = svc.enrich(handle, "198.51.100.24", provider_name="virustotal")

        assert r_rdap.verdict == EntityVerdict.UNKNOWN
        assert r_tf.verdict == EntityVerdict.MALICIOUS
        assert r_uh.verdict == EntityVerdict.MALICIOUS
        assert r_ab.verdict == EntityVerdict.MALICIOUS
        assert r_vt.verdict == EntityVerdict.MALICIOUS

        ent = handle.repo.get_entity(r_vt.entity_id)
        assert ent is not None
        assert ent.verdict == EntityVerdict.MALICIOUS
        assert set(ent.enrichment.keys()) == {
            "dns_rdap",
            "threatfox",
            "urlhaus",
            "abuseipdb",
            "virustotal",
        }

        # Existing MALICIOUS verdict is never downgraded by UNKNOWN (dns_rdap)
        eid = entity_case_id(handle.case.id, EntityKind.IPV4.value, "203.0.113.9")
        handle.repo.upsert_entity(
            Entity(
                id=eid,
                case_id=handle.case.id,
                global_entity_key=global_entity_key(EntityKind.IPV4.value, "203.0.113.9"),
                kind=EntityKind.IPV4.value,
                canonical_value="203.0.113.9",
                display_value="203.0.113.9",
                verdict=EntityVerdict.MALICIOUS,
            )
        )
        svc.enrich(handle, eid, provider_name="dns_rdap")
        still_mal = handle.repo.get_entity(eid)
        assert still_mal is not None and still_mal.verdict == EntityVerdict.MALICIOUS

        # Verify zero secrets persisted in audit_log or entity enrichment
        audit_blob = json.dumps(
            [e.model_dump(mode="json") for e in handle.repo.list_audit_entries(handle.case.id)]
        )
        ent_blob = json.dumps(
            [e.model_dump(mode="json") for e in handle.repo.list_entities(handle.case.id)]
        )
        for sec in secret_vals.values():
            assert sec not in audit_blob
            assert sec not in ent_blob
