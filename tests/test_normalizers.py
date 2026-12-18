"""Tests for all 6 deterministic normalizers, timestamp rules, and hostile parser traps."""

from __future__ import annotations

import gzip
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pivot_ir.core.canonicalize import event_id
from pivot_ir.core.errors import ArchiveBombError, IngestionError
from pivot_ir.core.models import EntityKind
from pivot_ir.ingest.base import ParseContext, parse_forensic_timestamp
from pivot_ir.ingest.normalizers import (
    CloudTrailNormalizer,
    CsvTsvNormalizer,
    EvtxNormalizer,
    JsonlNormalizer,
    SyslogCefNormalizer,
    TextEmlNormalizer,
)
from pivot_ir.ingest.registry import default_registry

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _ctx(name: str = "sample", *, assumed_tz: str = "UTC") -> ParseContext:
    return ParseContext(
        case_id="case_normtest",
        artifact_id="art_1",
        artifact_sha256="a" * 64,
        original_name=name,
        assumed_tz=assumed_tz,
    )


def test_timestamp_parser_naive_vs_aware() -> None:
    """Naive timestamps localize via assumed_tz; explicit offsets set tz_assumed=None."""
    dt1, raw1, tz1 = parse_forensic_timestamp(
        "2026-01-15 10:00:00",
        assumed_tz="America/New_York",
    )
    assert dt1 == datetime(2026, 1, 15, 15, 0, 0, tzinfo=UTC)
    assert raw1 == "2026-01-15 10:00:00"
    assert tz1 == "America/New_York"

    dt2, raw2, tz2 = parse_forensic_timestamp(
        "2026-01-15T10:00:00+02:00",
        assumed_tz="America/New_York",
    )
    assert dt2 == datetime(2026, 1, 15, 8, 0, 0, tzinfo=UTC)
    assert raw2 == "2026-01-15T10:00:00+02:00"
    assert tz2 is None


def test_binary_evtx_and_exported_xml_and_xxe_trap(tmp_path: Path) -> None:
    """Binary .evtx + exported Event XML normalize cleanly; XXE DTD is rejected."""
    norm = EvtxNormalizer()
    ctx = _ctx("sample.evtx")
    evtx_path = FIXTURES_DIR / "sample.evtx"
    assert default_registry().detect(evtx_path).name == "evtx"

    records = list(norm.parse(evtx_path, context=ctx))
    assert len(records) == 2
    r1, r2 = records
    assert r1.action == "EventID:4624"
    assert r1.host == "DC01.corp.local"
    assert r1.user_name == "alice"
    assert r1.src_ip == "198.51.100.42"
    assert r1.raw_offset == "record:1"
    # Provenance-stable event_id check
    eid1 = event_id(ctx.case_id, ctx.artifact_sha256, r1.source_type, r1.raw_offset)
    assert eid1 == event_id(ctx.case_id, ctx.artifact_sha256, "evtx", "record:1")

    assert r2.action == "EventID:1"
    assert r2.process_name == r"C:\Windows\Temp\dropper.exe"
    assert r2.dst_ip == "203.0.113.77"
    assert any(e.relation_type == "process_spawned" for e in r2.structured_edges)
    assert any(e.relation_type == "queried_domain" for e in r2.structured_edges)
    assert any(o.kind == EntityKind.SHA256 for o in r2.structured_observables)

    # Exported Event XML with "-" placeholder SubjectUserName
    xml_records = list(norm.parse(FIXTURES_DIR / "sample_events.xml", context=_ctx("sample.xml")))
    assert len(xml_records) == 1
    assert xml_records[0].user_name == "bob"
    assert xml_records[0].raw_offset == "record:101"

    # XXE trap
    xxe_path = tmp_path / "xxe.xml"
    xxe_path.write_text(
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<Events><Event><System><Computer>&xxe;</Computer></System></Event></Events>",
        encoding="utf-8",
    )
    with pytest.raises(IngestionError):
        list(norm.parse(xxe_path, context=_ctx("xxe.xml")))


def test_jsonl_csv_tsv_syslog_cef_cloudtrail_eml_and_text() -> None:
    """Verify all remaining built-in normalizers, placeholder stripping, and edge extraction."""
    # JSONL (with 1 corrupt line + naive timestamp using assumed_tz)
    jsonl_recs = list(
        JsonlNormalizer().parse(
            FIXTURES_DIR / "sample.jsonl",
            context=_ctx("sample.jsonl", assumed_tz="America/New_York"),
        )
    )
    assert len(jsonl_recs) == 3
    assert jsonl_recs[0].user_name == "www-data"
    assert jsonl_recs[0].src_ip == "198.51.100.50"
    assert jsonl_recs[1].action == "parse_error"
    assert jsonl_recs[1].severity == "warning"
    assert jsonl_recs[2].user_name is None  # "-" stripped!
    assert jsonl_recs[2].tz_assumed == "America/New_York"

    # CSV & TSV
    csv_recs = list(
        CsvTsvNormalizer().parse(FIXTURES_DIR / "sample.csv", context=_ctx("sample.csv"))
    )
    assert len(csv_recs) == 2
    assert csv_recs[0].source_type == "csv"
    assert csv_recs[1].user_name is None  # "-" stripped!

    tsv_recs = list(
        CsvTsvNormalizer().parse(FIXTURES_DIR / "sample.tsv", context=_ctx("sample.tsv"))
    )
    assert len(tsv_recs) == 1
    assert tsv_recs[0].source_type == "tsv"
    assert tsv_recs[0].raw_offset == "row:1"

    # Syslog (RFC 5424 + RFC 3164) & CEF with escaped \| and \=
    sys_recs = list(
        SyslogCefNormalizer().parse(FIXTURES_DIR / "sample.syslog", context=_ctx("sample.syslog"))
    )
    assert len(sys_recs) == 3
    assert sys_recs[0].source_type == "syslog"
    assert sys_recs[0].host == "bastion-01"
    assert sys_recs[1].source_type == "syslog"
    assert sys_recs[1].process_name == "sudo"
    cef = sys_recs[2]
    assert cef.source_type == "cef"
    assert cef.src_ip == "198.51.100.77"
    assert cef.dst_ip == "10.1.2.3"
    assert cef.severity == "high"
    assert cef.normalized_json["device_vendor"] == "Acme|Sec"
    assert cef.normalized_json["name"] == "Blocked|Conn"
    assert cef.normalized_json["extensions"]["msg"] == r"Blocked=rule\1"
    assert any(e.relation_type == "connected_to" for e in cef.structured_edges)

    # CloudTrail .json.gz (IP, service domain, and "AWS Internal")
    ct_recs = list(
        CloudTrailNormalizer().parse(
            FIXTURES_DIR / "sample_cloudtrail.json.gz",
            context=_ctx("sample_cloudtrail.json.gz"),
        )
    )
    assert len(ct_recs) == 3
    assert ct_recs[0].severity == "high"  # Root
    assert ct_recs[0].src_ip == "198.51.100.33"
    assert ct_recs[1].severity == "high"  # AccessDenied
    assert ct_recs[1].src_ip is None
    assert any(
        o.kind == EntityKind.DOMAIN and o.raw_value == "s3.amazonaws.com"
        for o in ct_recs[1].structured_observables
    )
    assert ct_recs[2].src_ip is None  # AWS Internal

    # EML (envelope + HTML body + in-memory attachment) & raw text
    eml_recs = list(
        TextEmlNormalizer().parse(FIXTURES_DIR / "sample.eml", context=_ctx("sample.eml"))
    )
    assert len(eml_recs) == 3
    assert eml_recs[0].source_type == "eml"
    assert eml_recs[0].raw_offset == "message:0"
    assert any(e.relation_type == "sent_email_to" for e in eml_recs[0].structured_edges)
    assert "alert(1)" not in eml_recs[1].summary
    assert any(e.relation_type == "attached_hash" for e in eml_recs[2].structured_edges)

    txt_recs = list(
        TextEmlNormalizer().parse(FIXTURES_DIR / "sample.txt", context=_ctx("sample.txt"))
    )
    assert len(txt_recs) == 2
    assert txt_recs[0].source_type == "text"
    assert txt_recs[1].tz_assumed == "MISSING"


def test_hostile_gzip_bomb_nested_depth_and_oversized_line(tmp_path: Path) -> None:
    """10 MiB zero-filled gzip bomb, 4-layer nested .gz, and 2 MiB single line fail safely."""
    # 1. 10 MiB zeroes gzip bomb (~10 KiB compressed, ratio ~1000x)
    bomb_path = tmp_path / "bomb.jsonl.gz"
    bomb_path.write_bytes(gzip.compress(b"\x00" * (10 * 1024 * 1024)))
    with pytest.raises(ArchiveBombError):
        list(JsonlNormalizer().parse(bomb_path, context=_ctx("bomb.jsonl.gz")))

    # 2. 4-layer nested .gz
    data = (
        json.dumps({"@timestamp": "2026-01-15T10:00:00Z", "action": "ok"}).encode("utf-8") + b"\n"
    )
    for _ in range(4):
        data = gzip.compress(data)
    nested_path = tmp_path / "nested4.jsonl.gz"
    nested_path.write_bytes(data)
    with pytest.raises(ArchiveBombError):
        list(JsonlNormalizer().parse(nested_path, context=_ctx("nested4.jsonl.gz")))

    # 3. 2 MiB single line truncated cleanly at 1 MiB, next line still parsed
    big_path = tmp_path / "bigline.txt"
    big_line = "2026-01-15T10:00:00Z " + ("A" * (2 * 1024 * 1024)) + "\n"
    ok_line = "2026-01-15T10:01:00Z normal_second_line\n"
    big_path.write_text(big_line + ok_line, encoding="utf-8")

    recs = list(TextEmlNormalizer().parse(big_path, context=_ctx("bigline.txt")))
    assert len(recs) == 2
    assert recs[0].normalized_json.get("truncated_record") is True
    assert len(recs[0].normalized_json["line"]) <= 1_048_576
    assert recs[1].normalized_json["line"] == "2026-01-15T10:01:00Z normal_second_line"
    assert "truncated_record" not in recs[1].normalized_json
