"""Live uvicorn daemon + concurrent CLI proxy integration tests (zero DuckDB lock errors)."""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import uvicorn

from pivot_ir import __version__
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.models import utc_now
from pivot_ir.server.app import create_app
from pivot_ir.server.auth import AuthManager
from pivot_ir.server.runtime_descriptor import DaemonDescriptor, DaemonRuntimeLock


def _run_cli(
    args: list[str],
    env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-c", "from pivot_ir.cli.main import app; app()", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_live_daemon_cli_proxy_concurrency_and_fallback(
    tmp_config: GlobalConfig,
    tmp_path: Path,
) -> None:
    """Prove live `pivot serve` + concurrent CLI commands proxy over REST with 0 lock conflicts."""
    runtime_lock = DaemonRuntimeLock(tmp_config.runtime_dir)
    runtime_lock.acquire()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    sock.setblocking(False)
    bound_port = int(sock.getsockname()[1])

    auth_mgr = AuthManager()
    app = create_app(
        tmp_config,
        cases_dir=tmp_config.cases_dir,
        bind_host="127.0.0.1",
        bound_port=bound_port,
        auth_manager=auth_mgr,
    )
    desc = DaemonDescriptor(
        pid=os.getpid(),
        host="127.0.0.1",
        port=bound_port,
        token=auth_mgr.cli_token,
        cases_dir=str(tmp_config.cases_dir.resolve()),
        started_at=utc_now(),
        version=__version__,
    )
    desc_path = runtime_lock.write_descriptor(desc)
    assert stat.S_IMODE(desc_path.stat().st_mode) == 0o600

    uv_config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=bound_port,
        log_level="warning",
        proxy_headers=False,
    )
    server = uvicorn.Server(uv_config)
    thread = threading.Thread(
        target=lambda: server.run(sockets=[sock]),
        daemon=True,
    )
    thread.start()

    env = dict(os.environ)
    env["PIVOT_CONFIG_DIR"] = str(tmp_config.config_dir)
    env["PIVOT_DATA_DIR"] = str(tmp_config.data_dir)
    env["PIVOT_CASES_DIR"] = str(tmp_config.cases_dir)
    env["XDG_RUNTIME_DIR"] = str(tmp_config.runtime_dir.parent)
    # Force GlobalConfig to discover our exact runtime_dir if not XDG-suffixed
    pivot_yaml = tmp_config.config_dir / "pivot.yaml"
    pivot_yaml.write_text(
        f"cases_dir: {tmp_config.cases_dir}\n"
        f"runtime_dir: {tmp_config.runtime_dir}\n"
        f"data_dir: {tmp_config.data_dir}\n",
        encoding="utf-8",
    )

    try:
        # Wait for health check
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                r = httpx.get(
                    f"http://127.0.0.1:{bound_port}/api/v1/health",
                    trust_env=False,
                    timeout=1.0,
                )
                if r.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.05)
        else:
            raise AssertionError("Live daemon did not become healthy in time.")

        # 1. init via proxy
        init_r = _run_cli(["init", "Live Proxy Case", "--json"], env)
        assert init_r.returncode == 0, init_r.stderr
        cid = json.loads(init_r.stdout)["case_id"]

        # 2. ingest via proxy
        sample = tmp_path / "live.jsonl"
        sample.write_text(
            json.dumps(
                {
                    "timestamp": "2026-01-01T08:00:00Z",
                    "host": "srv-live",
                    "message": "Live proxy test event",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        ing_r = _run_cli(["ingest", cid, str(sample), "--json"], env)
        assert ing_r.returncode == 0, ing_r.stderr
        art_id = json.loads(ing_r.stdout)["artifact"]["id"]

        # 3. skew via proxy
        skew_r = _run_cli(["skew", cid, art_id, "30000", "--json"], env)
        assert skew_r.returncode == 0, skew_r.stderr

        # 4. query (inline + --hunt file) via proxy
        q_r = _run_cli(
            ["query", cid, "SELECT COUNT(*) FROM effective_events", "--json"],
            env,
        )
        assert q_r.returncode == 0, q_r.stderr
        assert json.loads(q_r.stdout)["rows"][0][0] == 1

        hunt_file = tmp_path / "count_hunt.sql"
        hunt_file.write_text(
            "-- name: live_count\nSELECT COUNT(*) AS cnt FROM effective_events;\n",
            encoding="utf-8",
        )
        qh_r = _run_cli(["query", cid, "--hunt", str(hunt_file), "--json"], env)
        assert qh_r.returncode == 0, qh_r.stderr
        assert json.loads(qh_r.stdout)["rows"][0][0] == 1

        # 5. entities via proxy
        ent_r = _run_cli(["entities", cid, "--json"], env)
        assert ent_r.returncode == 0, ent_r.stderr

        # 6. pipeline HITL pause MUST exit with code 2!
        pipe_r = _run_cli(
            [
                "pipeline",
                "run",
                cid,
                "artifact_strings_triage",
                "-p",
                f"artifact_id={art_id}",
                "--json",
            ],
            env,
        )
        assert pipe_r.returncode == 2, f"stdout={pipe_r.stdout} stderr={pipe_r.stderr}"
        appr_id = json.loads(pipe_r.stdout)["approval_id"]

        # 7. approvals list & approve --by alice via proxy
        ap_list_r = _run_cli(["approvals", "list", cid, "--json"], env)
        assert ap_list_r.returncode == 0, ap_list_r.stderr
        assert any(a["id"] == appr_id for a in json.loads(ap_list_r.stdout))
        ap_ok = _run_cli(
            ["approvals", "approve", cid, appr_id, "--by", "alice", "--json"],
            env,
        )
        assert ap_ok.returncode == 0, ap_ok.stderr
        assert json.loads(ap_ok.stdout)["decided_by"] == "alice"

        # 8. export to external --output writes 0o600 client-side with zero stray reports/ file
        ext_out = tmp_path / "external_report.md"
        ex_r = _run_cli(
            ["export", cid, "--format", "md", "--output", str(ext_out), "--json"],
            env,
        )
        assert ex_r.returncode == 0, ex_r.stderr
        assert ext_out.exists()
        assert stat.S_IMODE(ext_out.stat().st_mode) == 0o600
        reports_dir = tmp_config.cases_dir / cid / "reports"
        assert list(reports_dir.iterdir()) == []

        # 9. audit verify via proxy
        aud_r = _run_cli(["audit", "verify", cid, "--json"], env)
        assert aud_r.returncode == 0, aud_r.stderr
        assert json.loads(aud_r.stdout)["valid"] is True
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()
        runtime_lock.release()

    # After shutdown, daemon.json is removed and CLI falls back cleanly to direct local mode.
    assert not desc_path.exists()
    fallback_r = _run_cli(["case", "list", "--json"], env)
    assert fallback_r.returncode == 0, fallback_r.stderr
    assert any(c["case_id"] == cid for c in json.loads(fallback_r.stdout))
