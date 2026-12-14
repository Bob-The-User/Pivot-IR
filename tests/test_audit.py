"""Tests for append-only audit_log triggers, hash chaining, and tamper detection."""

from __future__ import annotations

import sqlite3

import pytest

from pivot_ir.core.case_manager import CaseManager
from pivot_ir.core.errors import AuditVerificationError
from pivot_ir.core.models import PolicyDecision, RiskTier


def test_audit_triggers_block_update_and_delete(case_manager: CaseManager) -> None:
    """Raw SQL UPDATE or DELETE on audit_log raises sqlite3.IntegrityError."""
    with case_manager.init_case("AuditTriggers") as handle:
        cid = handle.case.id
        handle.audit.append(
            cid,
            "analyst",
            "tool_exec",
            tool_name="triage",
            risk_tier=RiskTier.LOCAL_READ,
            policy_decision=PolicyDecision.ALLOW,
            payload={"ok": True},
        )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            with handle.repo.transaction() as conn:
                conn.execute("UPDATE audit_log SET action_type = 'tampered' WHERE seq = 1")

        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            with handle.repo.transaction() as conn:
                conn.execute("DELETE FROM audit_log WHERE seq = 1")

        res = handle.audit.verify_chain(cid)
        assert res.valid is True
        assert res.entry_count == 2  # case_created + tool_exec


def test_audit_verify_catches_payload_edit_and_tail_truncation(
    case_manager: CaseManager,
) -> None:
    """Out-of-band payload mutation and tail deletion (after trigger drop) both fail verify."""
    # Payload edit
    h1 = case_manager.init_case("AuditTamperEdit")
    c1_dir, c1_id = h1.case_dir, h1.case.id
    h1.audit.append(c1_id, "analyst", "second_action", payload={"k": "v"})
    h1.close()

    conn1 = sqlite3.connect(str(c1_dir / "case.db"))
    conn1.execute("DROP TRIGGER audit_log_no_update")
    conn1.execute("UPDATE audit_log SET payload_json = '{\"k\":\"evil\"}' WHERE seq = 2")
    conn1.commit()
    conn1.close()

    with pytest.raises(AuditVerificationError):
        case_manager.verify_audit(c1_dir)

    # Tail truncation
    h2 = case_manager.init_case("AuditTailTrunc")
    c2_dir, c2_id = h2.case_dir, h2.case.id
    h2.audit.append(c2_id, "analyst", "second_action", payload={"k": "v"})
    h2.close()

    conn2 = sqlite3.connect(str(c2_dir / "case.db"))
    conn2.execute("DROP TRIGGER audit_log_no_delete")
    conn2.execute("DELETE FROM audit_log WHERE seq = 2")
    conn2.commit()
    conn2.close()

    with pytest.raises(AuditVerificationError):
        case_manager.verify_audit(c2_dir)
