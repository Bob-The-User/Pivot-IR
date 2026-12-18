"""Tests for ReDoS-safe deterministic IOCExtractor."""

from __future__ import annotations

import time
from datetime import UTC, datetime

from pivot_ir.core.models import EntityKind
from pivot_ir.ingest.base import NormalizedEdge, NormalizedRecord
from pivot_ir.ingest.ioc import IOCExtractor


def test_ioc_extractor_redos_resistance() -> None:
    """Adversarial long repetitive strings must complete well under 0.5s."""
    extractor = IOCExtractor()
    payloads = [
        "a" * 50000 + "!",
        ("sub." * 10000) + "!",
        ("/etc/" + "a/" * 10000) + "!",
        ("1.2." * 10000) + "!",
    ]
    start = time.monotonic()
    for p in payloads:
        extractor.extract_text_observables(p)
    elapsed = time.monotonic() - start
    assert elapsed < 0.5


def test_ioc_extractor_hashes_extensions_and_defanged_url_case() -> None:
    """SHA-256 suppresses substring SHA-1/MD5, cmd.exe ignored, URL query case preserved."""
    extractor = IOCExtractor()
    sha256_val = "A" * 64
    text = (
        f"Process cmd.exe downloaded payload {sha256_val} from "
        "hxxps://Evil[.]Example/CaseSensitive?Tok=AbC and contacted 198.51.100[.]99 "
        "referencing CVE-2026-12345 T1059.001 HKLM\\Software\\Evil C:\\Temp\\a.bin /var/log/drop"
    )
    rec = NormalizedRecord(
        timestamp_utc=datetime(2026, 1, 15, 10, 0, tzinfo=UTC),
        timestamp_raw="2026-01-15T10:00:00Z",
        source_type="jsonl",
        raw_offset="line:1",
        summary=text,
        structured_edges=[
            NormalizedEdge(
                source_kind=EntityKind.IPV4,
                source_value="198.51.100.99",
                relation_type="beaconed_to",
                target_kind=EntityKind.DOMAIN,
                target_value="evil.example",
            )
        ],
    )
    delta = extractor.extract_from_record(
        case_id="case_test",
        artifact_id="art_1",
        ev_id="ev_1",
        record=rec,
    )

    by_kind: dict[str, list[str]] = {}
    for ent in delta.entities:
        by_kind.setdefault(ent.kind, []).append(ent.canonical_value)

    assert by_kind.get("sha256") == ["a" * 64]
    assert "sha1" not in by_kind
    assert "md5" not in by_kind
    assert "cmd.exe" not in by_kind.get("domain", [])
    assert "https://evil.example/CaseSensitive?Tok=AbC" in by_kind.get("url", [])
    assert "evil.example" in by_kind.get("domain", [])
    assert "198.51.100.99" in by_kind.get("ipv4", [])
    assert "CVE-2026-12345" in by_kind.get("cve", [])
    assert "T1059.001" in by_kind.get("mitre_attack", [])
    assert "hkey_local_machine\\software\\evil" in by_kind.get("reg_key", [])
    assert "/var/log/drop" in by_kind.get("unix_path", [])
    assert len(delta.edges) == 1
    assert delta.edges[0].supporting_artifact_id == "art_1"
    assert delta.edges[0].id.startswith("edg_")
