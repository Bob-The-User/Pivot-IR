"""Hash-chained append-only audit logger and `case.json` head-anchor manager."""

from __future__ import annotations

import json
import os
import secrets
import stat
import uuid
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from pivot_ir.core.canonicalize import (
    audit_entry_hash,
    audit_genesis_hash,
    canonical_json,
)
from pivot_ir.core.errors import AuditVerificationError, CaseNotFoundError, PolicyDeniedError
from pivot_ir.core.models import (
    AuditEntry,
    AuditVerificationResult,
    CaseManifest,
    PolicyDecision,
    RiskTier,
    format_utc_iso,
    parse_utc_iso,
    utc_now,
)
from pivot_ir.core.sqlite_store import (
    CANONICAL_AUDIT_TRIGGERS,
    SQLiteCaseRepository,
    verify_audit_trigger_ddl,
)


def _fsync_dir(dir_path: Path) -> None:
    try:
        dir_fd = os.open(dir_path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def manifest_to_json_bytes(manifest: CaseManifest) -> bytes:
    """Serialize a `CaseManifest` with canonical UTC microsecond timestamps."""
    payload = {
        "case_id": manifest.case_id,
        "name": manifest.name,
        "description": manifest.description,
        "schema_version": manifest.schema_version,
        "tlp_level": manifest.tlp_level.value,
        "offline_only": manifest.offline_only,
        "sanitization_enabled": manifest.sanitization_enabled,
        "settings": manifest.settings,
        "external_refs": manifest.external_refs,
        "audit_head_seq": manifest.audit_head_seq,
        "audit_head_hash": manifest.audit_head_hash,
        "created_at": format_utc_iso(manifest.created_at),
        "updated_at": format_utc_iso(manifest.updated_at),
    }
    return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def write_case_manifest_atomic(case_dir: Path, manifest: CaseManifest) -> None:
    """Atomically write `case.json` via temp file + `fsync` + `os.replace`."""
    manifest_path = case_dir / "case.json"
    tmp_path = case_dir / f"case.json.tmp.{uuid.uuid4().hex}"
    data = manifest_to_json_bytes(manifest)
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, manifest_path)
        _fsync_dir(case_dir)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def load_case_manifest(case_dir: Path) -> CaseManifest:
    """Safely load and validate `case.json` from a case directory."""
    manifest_path = case_dir / "case.json"
    if not manifest_path.exists() and not manifest_path.is_symlink():
        raise AuditVerificationError(f"Missing case.json manifest in {case_dir}")
    st = os.lstat(manifest_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise AuditVerificationError(
            f"case.json must be a regular non-symlink file: {manifest_path}"
        )
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        return CaseManifest.model_validate(raw)
    except (json.JSONDecodeError, ValidationError, ValueError) as exc:
        raise AuditVerificationError(f"Invalid case.json manifest in {case_dir}: {exc}") from exc


class AuditLogger:
    """Appends and cryptographically verifies hash-chained entries in `audit_log`."""

    def __init__(self, repo: SQLiteCaseRepository, case_dir: Path) -> None:
        self._repo = repo
        self._case_dir = case_dir

    def append(
        self,
        case_id: str,
        actor_id: str,
        action_type: str,
        *,
        tool_name: str | None = None,
        risk_tier: RiskTier | None = None,
        policy_decision: PolicyDecision | None = None,
        payload: dict[str, Any] | None = None,
    ) -> AuditEntry:
        """Append an immutable entry to `audit_log` and anchor its head hash in `case.json`."""
        payload_dict = payload or {}
        p_json = canonical_json(payload_dict)
        now = utc_now()
        now_iso = format_utc_iso(now)

        with self._repo.transaction() as conn:
            case_row = conn.execute(
                "SELECT created_at FROM cases WHERE id = ?",
                (case_id,),
            ).fetchone()
            if case_row is None:
                raise CaseNotFoundError(f"Case not found: {case_id}")

            last_row = conn.execute(
                "SELECT seq, entry_hash FROM audit_log WHERE case_id = ? ORDER BY seq DESC LIMIT 1",
                (case_id,),
            ).fetchone()

            if last_row is None:
                seq = 1
                case_created_iso = format_utc_iso(parse_utc_iso(str(case_row["created_at"])))
                prev_hash = audit_genesis_hash(case_id, case_created_iso)
            else:
                seq = int(last_row["seq"]) + 1
                prev_hash = str(last_row["entry_hash"])

            e_hash = audit_entry_hash(
                prev_hash,
                seq,
                case_id,
                now_iso,
                actor_id,
                action_type,
                tool_name,
                risk_tier.value if risk_tier is not None else None,
                policy_decision.value if policy_decision is not None else None,
                p_json,
            )

            conn.execute(
                """
                INSERT INTO audit_log (
                    seq, case_id, timestamp_utc, actor_id, action_type,
                    tool_name, risk_tier, policy_decision, payload_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    seq,
                    case_id,
                    now_iso,
                    actor_id,
                    action_type,
                    tool_name,
                    risk_tier.value if risk_tier is not None else None,
                    policy_decision.value if policy_decision is not None else None,
                    p_json,
                    prev_hash,
                    e_hash,
                ),
            )

            manifest = load_case_manifest(self._case_dir)
            updated_manifest = manifest.model_copy(
                update={
                    "audit_head_seq": seq,
                    "audit_head_hash": e_hash,
                    "updated_at": now,
                }
            )
            write_case_manifest_atomic(self._case_dir, updated_manifest)

        return AuditEntry(
            seq=seq,
            case_id=case_id,
            timestamp_utc=now,
            actor_id=actor_id,
            action_type=action_type,
            tool_name=tool_name,
            risk_tier=risk_tier,
            policy_decision=policy_decision,
            payload=payload_dict,
            prev_hash=prev_hash,
            entry_hash=e_hash,
        )

    def consume_approval_once(
        self,
        case_id: str,
        actor_id: str,
        approval_id: str,
        *,
        tool_name: str,
        risk_tier: RiskTier,
        payload: dict[str, Any],
    ) -> AuditEntry:
        """Atomically check anti-replay and append `approval_consumed` in one transaction."""
        payload_dict = dict(payload)
        payload_dict["approval_id"] = approval_id
        p_json = canonical_json(payload_dict)
        now = utc_now()
        now_iso = format_utc_iso(now)

        with self._repo.transaction() as conn:
            existing = conn.execute(
                """
                SELECT seq FROM audit_log
                WHERE case_id = ?
                  AND action_type = 'approval_consumed'
                  AND json_extract(payload_json, '$.approval_id') = ?
                LIMIT 1
                """,
                (case_id, approval_id),
            ).fetchone()
            if existing is not None:
                raise PolicyDeniedError(f"Approval {approval_id} has already been consumed.")

            case_row = conn.execute(
                "SELECT created_at FROM cases WHERE id = ?",
                (case_id,),
            ).fetchone()
            if case_row is None:
                raise CaseNotFoundError(f"Case not found: {case_id}")

            last_row = conn.execute(
                "SELECT seq, entry_hash FROM audit_log WHERE case_id = ? ORDER BY seq DESC LIMIT 1",
                (case_id,),
            ).fetchone()

            if last_row is None:
                seq = 1
                case_created_iso = format_utc_iso(parse_utc_iso(str(case_row["created_at"])))
                prev_hash = audit_genesis_hash(case_id, case_created_iso)
            else:
                seq = int(last_row["seq"]) + 1
                prev_hash = str(last_row["entry_hash"])

            e_hash = audit_entry_hash(
                prev_hash,
                seq,
                case_id,
                now_iso,
                actor_id,
                "approval_consumed",
                tool_name,
                risk_tier.value,
                PolicyDecision.ALLOW.value,
                p_json,
            )

            conn.execute(
                """
                INSERT INTO audit_log (
                    seq, case_id, timestamp_utc, actor_id, action_type,
                    tool_name, risk_tier, policy_decision, payload_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    seq,
                    case_id,
                    now_iso,
                    actor_id,
                    "approval_consumed",
                    tool_name,
                    risk_tier.value,
                    PolicyDecision.ALLOW.value,
                    p_json,
                    prev_hash,
                    e_hash,
                ),
            )

            manifest = load_case_manifest(self._case_dir)
            updated_manifest = manifest.model_copy(
                update={
                    "audit_head_seq": seq,
                    "audit_head_hash": e_hash,
                    "updated_at": now,
                }
            )
            write_case_manifest_atomic(self._case_dir, updated_manifest)

        return AuditEntry(
            seq=seq,
            case_id=case_id,
            timestamp_utc=now,
            actor_id=actor_id,
            action_type="approval_consumed",
            tool_name=tool_name,
            risk_tier=risk_tier,
            policy_decision=PolicyDecision.ALLOW,
            payload=payload_dict,
            prev_hash=prev_hash,
            entry_hash=e_hash,
        )

    def verify_chain(self, case_id: str | None = None) -> AuditVerificationResult:
        """Verify append-only triggers, every `audit_log` hash link, and `case.json` head anchor."""
        manifest = load_case_manifest(self._case_dir)
        target_case_id = case_id or manifest.case_id
        if target_case_id != manifest.case_id:
            raise AuditVerificationError(
                f"Case ID mismatch: requested {target_case_id!r}, "
                f"manifest has {manifest.case_id!r}."
            )

        with self._repo.lock:
            trigger_rows = self._repo.connection.execute(
                """
                SELECT name, tbl_name, sql
                FROM sqlite_master
                WHERE type = 'trigger'
                """
            ).fetchall()
            trigger_names = {str(r["name"]) for r in trigger_rows}
            if trigger_names != CANONICAL_AUDIT_TRIGGERS:
                raise AuditVerificationError(
                    f"Missing or unexpected audit triggers: found {sorted(trigger_names)}, "
                    f"expected {sorted(CANONICAL_AUDIT_TRIGGERS)}."
                )
            for trow in trigger_rows:
                tname = str(trow["name"])
                ttbl = str(trow["tbl_name"])
                tsql = str(trow["sql"]) if trow["sql"] is not None else None
                if not verify_audit_trigger_ddl(tname, ttbl, tsql):
                    raise AuditVerificationError(
                        f"Audit trigger {trow['name']!r} is improperly configured."
                    )

            case_row = self._repo.connection.execute(
                "SELECT created_at FROM cases WHERE id = ?",
                (target_case_id,),
            ).fetchone()
            if case_row is None:
                raise AuditVerificationError(f"Case row missing in SQLite: {target_case_id}")

            other_rows = self._repo.connection.execute(
                "SELECT COUNT(*) FROM audit_log WHERE case_id != ?",
                (target_case_id,),
            ).fetchone()
            if other_rows is not None and int(other_rows[0]) > 0:
                raise AuditVerificationError(
                    "audit_log contains entries for an unexpected case_id."
                )

            entries = self._repo.list_audit_entries(target_case_id)

        genesis = audit_genesis_hash(
            target_case_id,
            format_utc_iso(parse_utc_iso(str(case_row["created_at"]))),
        )

        if not entries:
            if manifest.audit_head_seq != 0 or not secrets.compare_digest(
                manifest.audit_head_hash, genesis
            ):
                raise AuditVerificationError(
                    "Empty audit_log does not match case.json genesis anchor (possible truncation)."
                )
            return AuditVerificationResult(
                case_id=target_case_id,
                valid=True,
                entry_count=0,
                head_seq=0,
                head_hash=genesis,
            )

        expected_prev = genesis
        for expected_seq, entry in enumerate(entries, start=1):
            if entry.seq != expected_seq:
                raise AuditVerificationError(
                    f"Audit sequence gap or tamper at seq={entry.seq}, expected {expected_seq}."
                )
            if not secrets.compare_digest(entry.prev_hash, expected_prev):
                raise AuditVerificationError(
                    f"Audit prev_hash mismatch at seq={entry.seq}."
                )
            recomputed = audit_entry_hash(
                expected_prev,
                entry.seq,
                entry.case_id,
                format_utc_iso(entry.timestamp_utc),
                entry.actor_id,
                entry.action_type,
                entry.tool_name,
                entry.risk_tier.value if entry.risk_tier is not None else None,
                entry.policy_decision.value if entry.policy_decision is not None else None,
                canonical_json(entry.payload),
            )
            if not secrets.compare_digest(entry.entry_hash, recomputed):
                raise AuditVerificationError(
                    f"Audit entry_hash mismatch at seq={entry.seq} (tampered row)."
                )
            expected_prev = entry.entry_hash

        last = entries[-1]
        if manifest.audit_head_seq != last.seq or not secrets.compare_digest(
            manifest.audit_head_hash, last.entry_hash
        ):
            raise AuditVerificationError(
                f"Audit head anchor mismatch: SQLite head=({last.seq}, {last.entry_hash}), "
                f"case.json head=({manifest.audit_head_seq}, {manifest.audit_head_hash})."
            )

        return AuditVerificationResult(
            case_id=target_case_id,
            valid=True,
            entry_count=len(entries),
            head_seq=last.seq,
            head_hash=last.entry_hash,
        )
