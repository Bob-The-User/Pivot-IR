"""Tests for declarative YAML field-mapping normalizer and hostile spec guards."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from pivot_ir.core.errors import IngestionError
from pivot_ir.ingest.base import ParseContext
from pivot_ir.ingest.mapping_normalizer import (
    load_mapping_normalizer,
    load_mapping_normalizer_yaml,
)


def test_mapping_normalizer_jsonl_and_json_array(tmp_path: Path) -> None:
    """Verify YAML mapping normalizer parses both JSONL and nested json_array inputs."""
    fixtures_dir = Path(__file__).parent / "fixtures"
    norm = load_mapping_normalizer(fixtures_dir / "sample_mapping.yaml")

    log_path = tmp_path / "telemetry.edr.jsonl"
    log_path.write_text(
        json.dumps(
            {
                "meta": {"ts": "2026-01-15T10:00:00Z"},
                "event_name": "proc_net",
                "detail": "Connected out",
                "sev": "HIGH",
                "endpoint": {"hostname": "ws-01"},
                "actor": {"user": "alice"},
                "proc": {"path": "evil.exe"},
                "net": {"src": "10.0.0.5", "dst": "198.51.100.10"},
                "ioc": {"hash": "b" * 64},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    ctx = ParseContext(
        case_id="case_m",
        artifact_id="art_m",
        artifact_sha256="c" * 64,
        original_name="telemetry.edr.jsonl",
    )
    assert norm.can_handle(log_path, b"") == 0.95
    records = list(norm.parse(log_path, context=ctx))
    assert len(records) == 1
    rec = records[0]
    assert rec.source_type == "custom_edr"
    assert rec.action == "proc_net"
    assert rec.host == "ws-01"
    assert rec.user_name == "alice"
    assert rec.process_name == "evil.exe"
    assert rec.src_ip == "10.0.0.5"
    assert rec.dst_ip == "198.51.100.10"
    assert rec.severity == "high"
    assert len(rec.structured_observables) == 1
    assert len(rec.structured_edges) == 1

    # json_array variant with records_path
    arr_norm = load_mapping_normalizer_yaml(
        """
name: arr_norm
input_format: json_array
records_path: data.items
source_type: custom_arr
timestamp:
  field: ts
  format: epoch_ms
fields:
  action: act
"""
    )
    arr_path = tmp_path / "arr.json"
    arr_path.write_text(
        json.dumps({"data": {"items": [{"ts": 1768471200000, "act": "alert"}]}}),
        encoding="utf-8",
    )
    arr_recs = list(arr_norm.parse(arr_path, context=ctx))
    assert len(arr_recs) == 1
    assert arr_recs[0].timestamp_utc == datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
    assert arr_recs[0].action == "alert"


def test_mapping_normalizer_rejects_symlinks_dunder_and_invalid_yaml(tmp_path: Path) -> None:
    """Reject symlinked YAML paths, __dunder__ dot-paths, and invalid schemas."""
    real_yaml = Path(__file__).parent / "fixtures" / "sample_mapping.yaml"
    sym_yaml = tmp_path / "evil_map.yaml"
    sym_yaml.symlink_to(real_yaml)
    with pytest.raises(IngestionError, match="symlink"):
        load_mapping_normalizer(sym_yaml)

    with pytest.raises(IngestionError, match="Dunder"):
        load_mapping_normalizer_yaml(
            """
name: bad_dunder
input_format: jsonl
source_type: x
timestamp:
  field: __class__.__init__
"""
        )

    with pytest.raises(IngestionError):
        load_mapping_normalizer_yaml("not: [valid")

    with pytest.raises(IngestionError):
        load_mapping_normalizer_yaml("name: INVALID_CAPS\ninput_format: jsonl\nsource_type: x\n")
