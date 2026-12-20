"""Deterministic `TraceAnalyzer` staging quarantined proposals strictly from verified traces."""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Sequence

import yaml

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.models import (
    PolicyDecision,
    Proposal,
    ProposalKind,
    ProposalStatus,
    RiskTier,
)
from pivot_ir.crystallize.validator import DefaultProposalValidator, ProposalValidator


def _parameterize_sql(sql: str, case_id: str) -> tuple[str, list[dict[str, object]]]:
    params: list[dict[str, object]] = []
    updated = sql.strip()
    single_quoted = f"'{case_id}'"
    if single_quoted in updated:
        updated = updated.replace(single_quoted, "$case_id")
        params.append(
            {
                "name": "case_id",
                "type": "string",
                "required": True,
                "description": "Case identifier injected automatically at hunt execution.",
            }
        )
    return updated, params


class TraceAnalyzer:
    """Inspects verified `audit_log` traces and stages deterministic proposals in SQLite."""

    def __init__(self, validator: ProposalValidator | None = None) -> None:
        self._validator: ProposalValidator = validator or DefaultProposalValidator()

    def stage_proposal(
        self,
        handle: CaseHandle,
        *,
        kind: ProposalKind,
        name: str,
        description: str,
        content_yaml: str,
        declared_risk_tier: RiskTier,
        source_run_ids: Sequence[str] = (),
        actor_id: str = "analyst",
    ) -> Proposal:
        """Compute SHA-256, run initial validation, and stage a quarantined SQLite proposal."""
        content_sha = hashlib.sha256(content_yaml.encode("utf-8")).hexdigest()
        proposal = Proposal(
            case_id=handle.case.id,
            kind=kind,
            name=name,
            description=description,
            source_run_ids=list(source_run_ids),
            content_yaml=content_yaml,
            content_sha256=content_sha,
            declared_risk_tier=declared_risk_tier,
            status=ProposalStatus.STAGED,
        )
        report = self._validator.validate(proposal)
        status = ProposalStatus.VALIDATED if report.valid else ProposalStatus.VALIDATION_FAILED
        proposal = proposal.model_copy(
            update={
                "status": status,
                "validation_report": report.model_dump(mode="json"),
            }
        )
        saved = handle.repo.create_proposal(proposal)
        handle.audit.append(
            handle.case.id,
            actor_id,
            "proposal_staged",
            risk_tier=declared_risk_tier,
            payload={
                "proposal_id": saved.id,
                "kind": saved.kind.value,
                "name": saved.name,
                "content_sha256": saved.content_sha256,
                "validation_valid": report.valid,
                "status": saved.status.value,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)
        return saved

    def analyze(self, handle: CaseHandle, *, actor_id: str = "analyst") -> list[Proposal]:
        """Verify the audit chain and stage proposals for repeated succeeded SQL queries."""
        # Fail closed if the audit chain has been tampered with.
        handle.audit.verify_chain(handle.case.id)

        entries = handle.repo.list_audit_entries(handle.case.id)
        existing_keys: set[tuple[ProposalKind, str]] = {
            (p.kind, p.content_sha256)
            for p in handle.repo.list_proposals(handle.case.id)
        }

        query_counts: Counter[str] = Counter()
        for entry in entries:
            if entry.action_type != "sql_hunt_executed":
                continue
            if entry.policy_decision != PolicyDecision.ALLOW:
                continue
            if entry.tool_name != "core__query_events":
                continue
            raw_sql = entry.payload.get("sql")
            if isinstance(raw_sql, str) and raw_sql.strip():
                query_counts[raw_sql.strip()] += 1

        staged: list[Proposal] = []
        seq_idx = 0
        for sql, count in sorted(query_counts.items(), key=lambda kv: (-kv[1], kv[0])):
            if count < 2:
                continue
            param_sql, params_spec = _parameterize_sql(sql, handle.case.id)
            short_hash = hashlib.sha256(param_sql.encode("utf-8")).hexdigest()[:8]
            seq_idx += 1
            name = f"auto_hunt_{short_hash}"
            content_dict: dict[str, object] = {
                "name": name,
                "version": "1.0",
                "description": (
                    f"Crystallized from {count} succeeded ad-hoc core__query_events runs."
                ),
                "params": params_spec,
                "sql": param_sql,
            }
            content_yaml = yaml.safe_dump(content_dict, sort_keys=False, allow_unicode=True)
            content_sha = hashlib.sha256(content_yaml.encode("utf-8")).hexdigest()
            if (ProposalKind.SQL_HUNT, content_sha) in existing_keys:
                continue
            existing_keys.add((ProposalKind.SQL_HUNT, content_sha))
            prop = self.stage_proposal(
                handle,
                kind=ProposalKind.SQL_HUNT,
                name=name,
                description=f"Repeated SQL query ({count}x) from verified trace.",
                content_yaml=content_yaml,
                declared_risk_tier=RiskTier.LOCAL_READ,
                actor_id=actor_id,
            )
            staged.append(prop)
        return staged
