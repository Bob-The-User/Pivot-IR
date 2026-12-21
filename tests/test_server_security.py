"""Security tests for runtime descriptors, auth tokens, SSE tickets, middleware, and concurrency."""

from __future__ import annotations

import logging
import os
import stat
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.case_manager import CaseManager
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import DaemonError
from pivot_ir.core.models import utc_now
from pivot_ir.server.app import create_app
from pivot_ir.server.auth import AuthManager, TokenRedactingFilter
from pivot_ir.server.runtime_descriptor import (
    DaemonDescriptor,
    DaemonRuntimeLock,
    read_verified_descriptor,
)


def _make_client(tmp_config: GlobalConfig, **kwargs: object) -> tuple[TestClient, AuthManager]:
    auth = AuthManager(
        bootstrap_ttl_seconds=10,
        sse_ticket_ttl_seconds=10,
        session_ttl_seconds=600,
    )
    app = create_app(
        tmp_config,
        bind_host="127.0.0.1",
        bound_port=8765,
        auth_manager=auth,
        **kwargs,  # type: ignore[arg-type]
    )
    return TestClient(app, base_url="http://127.0.0.1:8765"), auth


def test_runtime_descriptor_modes_lock_and_symlink_guards(tmp_path: Path) -> None:
    """Verify `0700` dir, `0600` descriptor, double-lock block, `chmod 0644` and symlink traps."""
    rt_dir = tmp_path / "rt"
    lock1 = DaemonRuntimeLock(rt_dir)
    lock1.acquire()
    assert stat.S_IMODE(rt_dir.stat().st_mode) == 0o700

    desc = DaemonDescriptor(
        pid=os.getpid(),
        host="127.0.0.1",
        port=8765,
        token="tok_secret_value_1234567890",
        cases_dir=str(tmp_path / "cases"),
        started_at=utc_now(),
        version="0.1.0",
    )
    desc_path = lock1.write_descriptor(desc)
    assert stat.S_IMODE(desc_path.stat().st_mode) == 0o600

    loaded = read_verified_descriptor(rt_dir)
    assert loaded is not None and loaded.port == 8765

    # Second lock acquisition must fail fast
    lock2 = DaemonRuntimeLock(rt_dir)
    with pytest.raises(DaemonError):
        lock2.acquire()

    # World-readable chmod 0644 must be rejected
    os.chmod(desc_path, 0o644)
    with pytest.raises(DaemonError):
        read_verified_descriptor(rt_dir)
    os.chmod(desc_path, 0o600)

    # Dead PID treated as stale (None)
    dead_desc = desc.model_copy(update={"pid": 9999999})
    lock1.write_descriptor(dead_desc)
    assert read_verified_descriptor(rt_dir) is None

    # Release removes daemon.json
    lock1.release()
    assert not desc_path.exists()

    # Symlink daemon.json must fail closed
    real = tmp_path / "real.json"
    real.write_text(desc.model_dump_json(), encoding="utf-8")
    os.chmod(real, 0o600)
    desc_path.symlink_to(real)
    with pytest.raises(DaemonError):
        read_verified_descriptor(rt_dir)


def test_auth_bootstrap_exchange_replay_expiry_and_logout(tmp_config: GlobalConfig) -> None:
    """Verify unauth `401`, query token `401`, `#bootstrap` single-use/expiry, and logout."""
    client, auth = _make_client(tmp_config)
    with client:
        # Health is unauthenticated
        assert client.get("/api/v1/health").status_code == 200
        # Protected route rejects missing auth and query-param tokens
        assert client.get("/api/v1/cases").status_code == 401
        assert client.get(f"/api/v1/cases?token={auth.cli_token}").status_code == 401

        # Bootstrap code exchange works once, replay fails with 401
        code = auth.mint_bootstrap_code()
        r1 = client.post("/api/v1/auth/exchange", json={"code": code})
        assert r1.status_code == 200
        session_tok = r1.json()["access_token"]
        assert session_tok != auth.cli_token

        r_replay = client.post("/api/v1/auth/exchange", json={"code": code})
        assert r_replay.status_code == 401

        # Session token authenticates requests
        headers = {"Authorization": f"Bearer {session_tok}"}
        assert client.get("/api/v1/cases", headers=headers).status_code == 200
        me = client.get("/api/v1/auth/me", headers=headers)
        assert me.json()["auth_method"] == "session_token"

        # Logout revokes session token
        assert client.post("/api/v1/auth/logout", headers=headers).status_code == 200
        assert client.get("/api/v1/cases", headers=headers).status_code == 401

        # Expired bootstrap code rejected (simulate monotonic jump)
        exp_code = auth.mint_bootstrap_code()
        with auth._lock:
            auth._bootstrap_codes = {k: time.monotonic() - 1 for k in auth._bootstrap_codes}
        assert client.post("/api/v1/auth/exchange", json={"code": exp_code}).status_code == 401


def test_sse_ticket_single_use_case_scoped_and_rejects_bearer(tmp_config: GlobalConfig) -> None:
    """Verify SSE tickets are single-use, case-bound, and reject raw bearer/session tokens."""
    mgr = CaseManager(tmp_config)
    with mgr.init_case("Case A") as h1:
        case_a = h1.case.id
    with mgr.init_case("Case B") as h2:
        case_b = h2.case.id

    client, auth = _make_client(tmp_config)
    headers = {"Authorization": f"Bearer {auth.cli_token}"}
    with client:
        # Passing cli_token or session_token in ?ticket= fails 401
        r_tkt = client.get(f"/api/v1/cases/{case_a}/stream?ticket={auth.cli_token}")
        assert r_tkt.status_code == 401
        r_tok = client.get(f"/api/v1/cases/{case_a}/stream?token={auth.cli_token}")
        assert r_tok.status_code == 401

        # Ticket minted for case_a fails on case_b
        tkt_resp = client.post("/api/v1/auth/sse-ticket", json={"case_id": case_a}, headers=headers)
        assert tkt_resp.status_code == 200
        tkt = tkt_resp.json()["ticket"]
        assert client.get(f"/api/v1/cases/{case_b}/stream?ticket={tkt}").status_code == 401

        # Consumed ticket cannot be replayed on case_a either
        assert client.get(f"/api/v1/cases/{case_a}/stream?ticket={tkt}").status_code == 401

        # Fresh ticket works once then replay fails
        tkt2 = client.post(
            "/api/v1/auth/sse-ticket", json={"case_id": case_a}, headers=headers
        ).json()["ticket"]
        # Consume via auth manager + verify replay returns 401 (avoid blocking TestClient SSE loop)
        actor = auth.consume_sse_ticket(tkt2, case_a)
        assert actor.actor_id == "cli"
        assert client.get(f"/api/v1/cases/{case_a}/stream?ticket={tkt2}").status_code == 401


def test_host_origin_csrf_and_security_headers(tmp_config: GlobalConfig) -> None:
    """Verify spoofed Host/Origin/null/cross-site return 403 and CSP/no-store headers exist."""
    client, auth = _make_client(tmp_config)
    auth_hdr = {"Authorization": f"Bearer {auth.cli_token}"}
    with client:
        # Spoofed Host
        r_host = client.get("/api/v1/cases", headers={**auth_hdr, "Host": "evil.local:8765"})
        assert r_host.status_code == 403
        # Spoofed Origin
        r_orig = client.get("/api/v1/cases", headers={**auth_hdr, "Origin": "http://evil.local"})
        assert r_orig.status_code == 403
        # Origin: null
        r_null = client.get("/api/v1/cases", headers={**auth_hdr, "Origin": "null"})
        assert r_null.status_code == 403
        # Sec-Fetch-Site: cross-site on mutating POST
        r_csrf = client.post(
            "/api/v1/cases",
            json={"name": "Blocked"},
            headers={**auth_hdr, "Sec-Fetch-Site": "cross-site"},
        )
        assert r_csrf.status_code == 403

        # Valid responses carry strict CSP, nosniff, DENY, no-referrer, and no-store on /api/*
        ok_api = client.get("/api/v1/cases", headers=auth_hdr)
        assert ok_api.status_code == 200
        assert "default-src 'self'" in ok_api.headers["content-security-policy"]
        assert "object-src 'none'" in ok_api.headers["content-security-policy"]
        assert ok_api.headers["x-content-type-options"] == "nosniff"
        assert ok_api.headers["x-frame-options"] == "DENY"
        assert ok_api.headers["referrer-policy"] == "no-referrer"
        assert ok_api.headers["cache-control"] == "no-store"

        ok_spa = client.get("/")
        assert ok_spa.status_code == 200
        assert "default-src 'self'" in ok_spa.headers["content-security-policy"]


def test_token_redacting_filter_scrubs_uvicorn_access_args() -> None:
    """Verify `TokenRedactingFilter` scrubs `record.args` tuples used by `uvicorn.access`."""
    auth = AuthManager()
    boot = auth.mint_bootstrap_code()
    tkt, _exp = auth.mint_sse_ticket(auth.authenticate_bearer(f"Bearer {auth.cli_token}"), "c1")
    filt = TokenRedactingFilter(auth)

    rec = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=(
            "127.0.0.1:50000",
            "GET",
            f"/api/v1/cases/c1/stream?ticket={tkt}&extra={auth.cli_token}#{boot}",
            "1.1",
            200,
        ),
        exc_info=None,
    )
    assert filt.filter(rec) is True
    rendered = rec.getMessage()
    assert "?ticket=[REDACTED]" in rendered
    assert tkt not in rendered
    assert auth.cli_token not in rendered
    assert boot not in rendered


def test_concurrent_audit_append_and_settings_update_no_anchor_race(
    tmp_config: GlobalConfig,
) -> None:
    """8 threads hammering `AuditLogger.append()` + `update_case_settings()` keep chain valid."""
    mgr = CaseManager(tmp_config)
    with mgr.init_case("Concurrent Audit Case") as handle:
        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                for step in range(15):
                    handle.audit.append(
                        handle.case.id,
                        f"worker-{idx}",
                        "concurrent_test",
                        payload={"idx": idx, "step": step},
                    )
                    if step % 5 == 0:
                        mgr.update_case_settings(
                            handle,
                            {"allow_hash_only_osint": (step % 2 == 0)},
                            actor_id=f"worker-{idx}",
                        )
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        verify = handle.audit.verify_chain(handle.case.id)
        assert verify.valid is True
        manifest = load_case_manifest(handle.case_dir)
        entries = handle.repo.list_audit_entries(handle.case.id)
        assert manifest.audit_head_seq == max(e.seq for e in entries)
