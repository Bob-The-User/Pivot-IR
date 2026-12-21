"""REST API tests covering upload, timeline, graph, findings, notes, exports, and secrets."""

from __future__ import annotations

import json
import stat

from fastapi.testclient import TestClient

from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import VaultLockedError
from pivot_ir.core.models import TLPLevel
from pivot_ir.core.protocols import SecretStore
from pivot_ir.server.app import create_app
from pivot_ir.server.auth import AuthManager


class _MemorySecretStore:
    backend_name = "memory"

    def __init__(self) -> None:
        self._data: dict[str, str] = {}

    def set_secret(self, name: str, value: str) -> None:
        self._data[name] = value

    def get_secret(self, name: str) -> str | None:
        return self._data.get(name)

    def delete_secret(self, name: str) -> bool:
        return self._data.pop(name, None) is not None

    def list_secrets(self) -> list[str]:
        return sorted(self._data.keys())


class _LockedSecretStore:
    backend_name = "vault"

    def set_secret(self, name: str, value: str) -> None:
        raise VaultLockedError("Vault is locked.")

    def get_secret(self, name: str) -> str | None:
        raise VaultLockedError("Vault is locked.")

    def delete_secret(self, name: str) -> bool:
        raise VaultLockedError("Vault is locked.")

    def list_secrets(self) -> list[str]:
        raise VaultLockedError("Vault is locked.")


def _setup(
    tmp_config: GlobalConfig,
    *,
    store: SecretStore | None = None,
    max_upload_bytes: int | None = None,
) -> tuple[TestClient, dict[str, str]]:
    cfg = tmp_config
    if max_upload_bytes is not None:
        cfg = tmp_config.model_copy(
            update={
                "server": tmp_config.server.model_copy(
                    update={"max_upload_bytes": max_upload_bytes}
                )
            }
        )
    auth = AuthManager()
    factory = (lambda _c: store) if store is not None else (lambda _c: _MemorySecretStore())
    app = create_app(
        cfg,
        bind_host="127.0.0.1",
        bound_port=8765,
        auth_manager=auth,
        secret_store_factory=factory,
    )
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    return client, {"Authorization": f"Bearer {auth.cli_token}"}


def test_full_rest_workflow_and_confinement(tmp_config: GlobalConfig) -> None:
    """Exercise upload, timeline/skew/hunt, graph/OSINT, findings, notes, exports, audit, SPA."""
    store = _MemorySecretStore()
    client, hdr = _setup(tmp_config, store=store)
    with client:
        # Create case (TLP:AMBER)
        c_resp = client.post("/api/v1/cases", json={"name": "REST Incident"}, headers=hdr)
        assert c_resp.status_code == 201
        cid = c_resp.json()["case"]["id"]

        # Multipart artifact upload
        jsonl = "\n".join(
            [
                json.dumps(
                    {
                        "timestamp": "2026-01-01T10:00:00Z",
                        "host": "ws-01",
                        "user": "alice",
                        "src_ip": "198.51.100.7",
                        "message": "Outbound beacon detected",
                    }
                ),
                json.dumps(
                    {
                        "timestamp": "2026-01-01T10:05:00Z",
                        "host": "ws-01",
                        "user": "bob",
                        "message": "Secondary event",
                    }
                ),
            ]
        ).encode("utf-8")
        up = client.post(
            f"/api/v1/cases/{cid}/artifacts",
            files={"file": ("events.jsonl", jsonl, "application/jsonl")},
            headers=hdr,
        )
        assert up.status_code == 200
        art_id = up.json()["artifact"]["id"]
        assert up.json()["events_inserted"] == 2

        # Artifact preview
        prev = client.get(
            f"/api/v1/cases/{cid}/artifacts/{art_id}/preview?max_bytes=40",
            headers=hdr,
        )
        assert prev.status_code == 200
        assert prev.json()["truncated"] is True

        # Timeline query + filters + facets
        tl = client.get(f"/api/v1/cases/{cid}/timeline?search=beacon", headers=hdr)
        assert tl.status_code == 200
        assert tl.json()["total"] == 1
        assert "source_type" in tl.json()["facets"]
        ev_id = tl.json()["events"][0]["event_id"]

        # Non-destructive clock skew
        orig_ts = tl.json()["events"][0]["timestamp_utc"]
        skew_r = client.patch(
            f"/api/v1/cases/{cid}/timeline/skew",
            json={"artifact_id": art_id, "clock_skew_ms": 60000},
            headers=hdr,
        )
        assert skew_r.status_code == 200
        tl2 = client.get(f"/api/v1/cases/{cid}/timeline?search=beacon", headers=hdr)
        assert tl2.json()["events"][0]["timestamp_utc"] == orig_ts
        assert tl2.json()["events"][0]["effective_timestamp_utc"] != orig_ts

        # Sandboxed SQL hunt allows SELECT, blocks DROP TABLE / read_csv
        ok_hunt = client.post(
            f"/api/v1/cases/{cid}/timeline/hunt",
            json={"sql": "SELECT COUNT(*) AS cnt FROM effective_events"},
            headers=hdr,
        )
        assert ok_hunt.status_code == 200
        assert ok_hunt.json()["result"]["rows"][0][0] == 2

        assert (
            client.post(
                f"/api/v1/cases/{cid}/timeline/hunt",
                json={"sql": "DROP TABLE events"},
                headers=hdr,
            ).status_code
            == 400
        )
        assert (
            client.post(
                f"/api/v1/cases/{cid}/timeline/hunt",
                json={"sql": "SELECT * FROM read_csv('/etc/passwd')"},
                headers=hdr,
            ).status_code
            == 400
        )

        # Graph pivot + entities
        ents = client.get(f"/api/v1/cases/{cid}/entities", headers=hdr).json()
        assert len(ents) >= 1
        graph = client.get(
            f"/api/v1/cases/{cid}/graph?entity_id={ents[0]['id']}&hops=2",
            headers=hdr,
        )
        assert graph.status_code == 200
        assert len(graph.json()["nodes"]) >= 1

        # OSINT enrich under TLP:AMBER pauses with 202 approval_id
        enr = client.post(
            f"/api/v1/cases/{cid}/entities/enrich",
            json={"provider": "dns_rdap", "value": "example.com"},
            headers=hdr,
        )
        assert enr.status_code == 202
        assert enr.json()["approval_id"].startswith("apr_")

        # Findings CRUD + confirm 409 without citation, 200 with verified citation
        f_r = client.post(
            f"/api/v1/cases/{cid}/findings",
            json={"title": "C2 Beacon", "summary": "Initial finding", "confidence": 0.8},
            headers=hdr,
        )
        assert f_r.status_code == 201
        fid = f_r.json()["finding"]["id"]
        assert f_r.json()["finding"]["status"] == "open"
        assert (
            client.post(f"/api/v1/cases/{cid}/findings/{fid}/confirm", headers=hdr).status_code
            == 409
        )
        assert (
            client.post(
                f"/api/v1/cases/{cid}/findings/{fid}/citations",
                json={"target_type": "event", "target_id": ev_id},
                headers=hdr,
            ).status_code
            == 200
        )
        conf = client.post(f"/api/v1/cases/{cid}/findings/{fid}/confirm", headers=hdr)
        assert conf.status_code == 200
        assert conf.json()["finding"]["status"] == "confirmed"

        # Notes confinement + 0o600
        assert (
            client.put(
                f"/api/v1/cases/{cid}/notes",
                json={"relpath": "../case.db", "content": "bad"},
                headers=hdr,
            ).status_code
            == 400
        )
        note_r = client.put(
            f"/api/v1/cases/{cid}/notes",
            json={"relpath": "notes/triage.md", "content": "# Triage\nOK\n"},
            headers=hdr,
        )
        assert note_r.status_code == 200
        note_path = tmp_config.cases_dir / cid / "notes" / "triage.md"
        assert stat.S_IMODE(note_path.stat().st_mode) == 0o600

        # Exports confinement + 0o600 + sandboxed octet-stream download
        assert (
            client.post(
                f"/api/v1/cases/{cid}/exports",
                json={"format": "html", "filename": "../case.json"},
                headers=hdr,
            ).status_code
            == 400
        )
        ex_r = client.post(
            f"/api/v1/cases/{cid}/exports",
            json={"format": "html", "filename": "final.html"},
            headers=hdr,
        )
        assert ex_r.status_code == 200
        rel = ex_r.json()["relpath"]
        ex_path = tmp_config.cases_dir / cid / rel
        assert stat.S_IMODE(ex_path.stat().st_mode) == 0o600

        dl = client.get(f"/api/v1/cases/{cid}/exports/download?relpath={rel}", headers=hdr)
        assert dl.status_code == 200
        assert dl.headers["content-type"].startswith("application/octet-stream")
        assert "attachment" in dl.headers["content-disposition"]
        assert dl.headers["content-security-policy"] == "default-src 'none'; sandbox"

        # Secrets write-only + names-only list
        s_set = client.post(
            "/api/v1/secrets",
            json={"name": "virustotal_api_key", "value": "SUPER_SECRET_VT_999"},
            headers=hdr,
        )
        assert s_set.status_code == 200
        assert "SUPER_SECRET_VT_999" not in s_set.text
        s_list = client.get("/api/v1/secrets", headers=hdr)
        assert s_list.status_code == 200
        assert s_list.json() == {"backend": "memory", "names": ["virustotal_api_key"]}
        assert client.delete("/api/v1/secrets/virustotal_api_key", headers=hdr).status_code == 200

        # Audit paginated + verify
        aud = client.get(f"/api/v1/cases/{cid}/audit?limit=10", headers=hdr)
        assert aud.status_code == 200
        assert aud.json()["total"] >= 5
        ver = client.get(f"/api/v1/cases/{cid}/audit/verify", headers=hdr)
        assert ver.status_code == 200
        assert ver.json()["valid"] is True

        # SPA fallback, unknown /api/v1/* JSON 404, traversal blocked
        assert "text/html" in client.get("/").headers["content-type"]
        assert "text/html" in client.get("/cases/some-spa-route").headers["content-type"]
        api_404 = client.get("/api/v1/does-not-exist", headers=hdr)
        assert api_404.status_code == 404
        assert api_404.headers["content-type"].startswith("application/json")
        assert client.get("/..%2F..%2Fetc/passwd").status_code in {400, 404}


def test_tlp_red_osint_denied_and_locked_vault_handling(tmp_config: GlobalConfig) -> None:
    """Verify TLP:RED OSINT `403`, locked vault `/secrets` `423`, and `/integrations` `200`."""
    client, hdr = _setup(tmp_config, store=_LockedSecretStore())
    with client:
        # Locked vault: /secrets -> 423, /integrations -> 200 with secret_store_locked=True
        sec = client.get("/api/v1/secrets", headers=hdr)
        assert sec.status_code == 423
        assert sec.json()["code"] == "vault_locked"
        integ = client.get("/api/v1/integrations", headers=hdr)
        assert integ.status_code == 200
        assert integ.json()["secret_store_locked"] is True

        # TLP:RED denies external_osint with 403
        red = client.post(
            "/api/v1/cases",
            json={"name": "Red Case", "tlp_level": TLPLevel.RED.value},
            headers=hdr,
        )
        cid = red.json()["case"]["id"]
        enr = client.post(
            f"/api/v1/cases/{cid}/entities/enrich",
            json={"provider": "dns_rdap", "value": "example.com"},
            headers=hdr,
        )
        assert enr.status_code == 403


def test_oversize_request_body_rejected_with_413(tmp_config: GlobalConfig) -> None:
    """Pre-parse ASGI body limit rejects oversized uploads with `413`."""
    client, hdr = _setup(tmp_config, max_upload_bytes=1024)
    with client:
        cid = client.post("/api/v1/cases", json={"name": "Big"}, headers=hdr).json()["case"]["id"]
        # Oversized JSON API payload (> 2 MiB)
        huge_json = b'{"x": "' + (b"a" * (2 * 1024 * 1024 + 512)) + b'"}'
        r = client.post(
            f"/api/v1/cases/{cid}/notes",
            content=huge_json,
            headers={**hdr, "Content-Type": "application/json"},
        )
        assert r.status_code == 413
