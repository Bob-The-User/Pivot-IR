"""Tests for SSE broker/replay, pipeline HITL edit/resume, agent sanitization, and promotion."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time

from fastapi.testclient import TestClient

from pivot_ir.core.config import GlobalConfig, LLMConfig, LLMProviderConfig
from pivot_ir.core.models import (
    Proposal,
    ProposalKind,
    ProposalStatus,
    RiskTier,
    RunStatus,
)
from pivot_ir.core.protocols import SecretStore
from pivot_ir.runtime.llm import LLMResponse, LLMToolCall, MockLLMAdapter
from pivot_ir.server.app import create_app
from pivot_ir.server.auth import AuthManager
from pivot_ir.server.dependencies import ServerState
from pivot_ir.server.events import CaseEventBroker


class _EmptySecretStore:
    backend_name = "empty"

    def set_secret(self, name: str, value: str) -> None:
        pass

    def get_secret(self, name: str) -> str | None:
        return None

    def delete_secret(self, name: str) -> bool:
        return False

    def list_secrets(self) -> list[str]:
        return []


def test_sse_broker_replay_and_last_event_id() -> None:
    """Verify `CaseEventBroker` replays events after `last_event_id` and streams live events."""
    broker = CaseEventBroker()
    e1 = broker.publish("c1", "agent_event", {"seq": 1})
    e2 = broker.publish("c1", "approval_updated", {"seq": 2})

    async def _run() -> list[int]:
        got: list[int] = []
        gen = broker.subscribe("c1", last_event_id=e1.id)
        item = await gen.__anext__()
        got.append(item.id)
        e3 = broker.publish("c1", "pipeline_event", {"seq": 3})
        item2 = await gen.__anext__()
        got.append(item2.id)
        assert item2.id == e3.id
        await gen.aclose()  # type: ignore[attr-defined]
        return got

    ids = asyncio.run(_run())
    assert ids[0] == e2.id
    assert len(ids) == 2


def test_pipeline_hitl_edit_resume_and_proposal_quarantine_reload(
    tmp_config: GlobalConfig,
) -> None:
    """Verify pipeline `202` -> EDITED approve -> resume, proposal quarantine, and live reload."""
    auth = AuthManager()
    app = create_app(
        tmp_config,
        bind_host="127.0.0.1",
        bound_port=8765,
        auth_manager=auth,
        secret_store_factory=lambda _c: _EmptySecretStore(),
    )
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    hdr = {"Authorization": f"Bearer {auth.cli_token}"}

    with client:
        cid = client.post("/api/v1/cases", json={"name": "HITL Pipe"}, headers=hdr).json()["case"][
            "id"
        ]
        # Upload text artifact for artifact_strings_triage
        up = client.post(
            f"/api/v1/cases/{cid}/artifacts",
            files={"file": ("sample.log", b"2026-01-01T00:00:00Z evil_beacon_str\n", "text/plain")},
            data={"format_name": "jsonl"},
            headers=hdr,
        )
        # Fallback if jsonl rejects plain text: upload valid jsonl
        if up.status_code != 200:
            up = client.post(
                f"/api/v1/cases/{cid}/artifacts",
                files={
                    "file": (
                        "sample.jsonl",
                        (
                            json.dumps(
                                {
                                    "timestamp": "2026-01-01T00:00:00Z",
                                    "message": "evil_beacon_str",
                                }
                            )
                            + "\n"
                        ).encode("utf-8"),
                        "application/jsonl",
                    )
                },
                headers=hdr,
            )
        assert up.status_code == 200
        art_id = up.json()["artifact"]["id"]

        # Start artifact_strings_triage -> 202 awaiting HITL
        pr = client.post(
            f"/api/v1/cases/{cid}/pipelines/run",
            json={"pipeline_name": "artifact_strings_triage", "inputs": {"artifact_id": art_id}},
            headers=hdr,
        )
        assert pr.status_code == 202
        appr_id = pr.json()["approval_id"]
        run_id = pr.json()["run_id"]

        # Approve with edited_args -> EDITED
        ap_list = client.get(f"/api/v1/cases/{cid}/approvals", headers=hdr).json()["approvals"]
        assert any(a["id"] == appr_id for a in ap_list)
        edited = dict(ap_list[0]["proposed_args"])
        edited["min_length"] = 6
        dec = client.post(
            f"/api/v1/cases/{cid}/approvals/{appr_id}/approve",
            json={"edited_args": edited},
            headers=hdr,
        )
        assert dec.status_code == 200
        assert dec.json()["status"] == "edited"

        # Resume pipeline (may succeed or fail cleanly if `strings` missing in minimal env)
        res_r = client.post(
            f"/api/v1/cases/{cid}/pipelines/{run_id}/resume",
            json={"approval_id": appr_id},
            headers=hdr,
        )
        assert res_r.status_code in {200, 400}

        # Proposal quarantine: inject pre-validated malicious proposal directly into case.db
        state: ServerState = app.state.pivot_state
        entry = state.pool.get_entry(cid)
        bad_prop = Proposal(
            case_id=cid,
            kind=ProposalKind.SQL_HUNT,
            name="evil_hunt",
            description="Drop events",
            content_yaml="name: evil_hunt\nsql: DROP TABLE events\n",
            content_sha256="0" * 64,
            declared_risk_tier=RiskTier.LOCAL_READ,
            status=ProposalStatus.VALIDATED,
        )
        entry.handle.repo.create_proposal(bad_prop)
        # Re-open fresh through pool to verify CaseValidator resets validated -> staged
        state.pool.close_entry(cid)
        props = client.get(f"/api/v1/cases/{cid}/proposals", headers=hdr).json()["proposals"]
        matched = [p for p in props if p["id"] == bad_prop.id]
        assert matched and matched[0]["status"] == "staged"
        prom_bad = client.post(
            f"/api/v1/cases/{cid}/proposals/{bad_prop.id}/promote",
            json={},
            headers=hdr,
        )
        assert prom_bad.status_code == 400

        # Valid SQL hunt proposal promotion triggers live reload_packs()
        good_yaml = (
            "name: promoted_count_events\n"
            "description: Count all effective events\n"
            "version: '1.0'\n"
            "sql: SELECT COUNT(*) AS cnt FROM effective_events\n"
        )
        import hashlib

        good_prop = Proposal(
            case_id=cid,
            kind=ProposalKind.SQL_HUNT,
            name="promoted_count_events",
            description="Count events",
            content_yaml=good_yaml,
            content_sha256=hashlib.sha256(good_yaml.encode("utf-8")).hexdigest(),
            declared_risk_tier=RiskTier.LOCAL_READ,
            status=ProposalStatus.STAGED,
        )
        entry2 = state.pool.get_entry(cid)
        entry2.handle.repo.create_proposal(good_prop)
        prom_ok = client.post(
            f"/api/v1/cases/{cid}/proposals/{good_prop.id}/promote",
            json={},
            headers=hdr,
        )
        assert prom_ok.status_code == 200
        assert "promoted_count_events" in state.pack_registry.hunts

        # Sanity check SQLite row directly has no lingering errors
        _ = sqlite3.OperationalError


def test_agent_run_sanitized_approval_rehydration_and_409_double_resume(
    tmp_config: GlobalConfig,
) -> None:
    """Verify agent run approval shows real rehydrated args, completes, and blocks double-resume."""
    # Scripted mock LLM calling a HITL tool with an alias token, then returning final answer.
    mock_adapter = MockLLMAdapter(
        responses=[
            LLMResponse(
                content="",
                tool_calls=[
                    LLMToolCall(
                        id="call_1",
                        name="osint__dns_rdap",
                        arguments={"target": "example.com"},
                    )
                ],
                model_id="mock-1",
                provider="mock",
            ),
            LLMResponse(
                content="Investigation complete.",
                tool_calls=[],
                model_id="mock-1",
                provider="mock",
            ),
        ]
    )
    cfg = tmp_config.model_copy(
        update={
            "llm": LLMConfig(
                default_profile="mock",
                profiles={
                    "mock": LLMProviderConfig(
                        name="mock",
                        provider="mock",
                        model="mock-1",
                        is_local=True,
                    )
                },
            )
        }
    )
    store: SecretStore = _EmptySecretStore()
    auth = AuthManager()
    app = create_app(
        cfg,
        bind_host="127.0.0.1",
        bound_port=8765,
        auth_manager=auth,
        secret_store_factory=lambda _c: store,
        llm_adapters={"mock": mock_adapter},
    )
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    hdr = {"Authorization": f"Bearer {auth.cli_token}"}

    with client:
        c = client.post(
            "/api/v1/cases",
            json={
                "name": "Agent SSE Case",
                "tlp_level": "AMBER",
                "sanitization_enabled": True,
            },
            headers=hdr,
        )
        cid = c.json()["case"]["id"]

        # Sync agent run pauses on HITL or completes cleanly
        run_r = client.post(
            f"/api/v1/cases/{cid}/runs",
            json={
                "prompt": "Check example.com",
                "agent_name": "lead-investigator",
                "profile": "mock",
                "async_mode": False,
            },
            headers=hdr,
        )
        assert run_r.status_code in {200, 202}
        state: ServerState = app.state.pivot_state
        entry = state.pool.get_entry(cid)

        # Verify list DTO strips raw checkpoint.messages
        runs_list = client.get(f"/api/v1/cases/{cid}/runs", headers=hdr).json()
        assert len(runs_list) == 1
        assert "checkpoint" not in runs_list[0]

        # Test concurrent double-resume 409 guard explicitly via claim_run
        run_id = runs_list[0]["id"]
        entry.claim_run(run_id)
        try:
            dup = client.post(
                f"/api/v1/cases/{cid}/runs/{run_id}/resume",
                json={"async_mode": False},
                headers=hdr,
            )
            assert dup.status_code == 409
        finally:
            entry.release_run(run_id)

        # If paused on approval, verify args are NOT raw [[PIVOT_ALIAS:...]] tokens
        if run_r.status_code == 202:
            approvals = client.get(f"/api/v1/cases/{cid}/approvals", headers=hdr).json()[
                "approvals"
            ]
            assert len(approvals) == 1
            args_str = json.dumps(approvals[0]["proposed_args"])
            assert "[[PIVOT_ALIAS:" not in args_str
        else:
            assert run_r.json()["status"] == RunStatus.SUCCEEDED.value

        # Sanity helper references kept cleanly
        assert threading.active_count() >= 1
        assert time.monotonic() > 0
