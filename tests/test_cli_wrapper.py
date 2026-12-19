"""Adversarial and functional tests for SubprocessBackend, CLI wrappers, and binary resolution."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import textwrap
import time
from pathlib import Path

import pytest

from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import ApprovalRequiredError, ToolExecutionError
from pivot_ir.core.models import RiskTier
from pivot_ir.core.secrets import EncryptedVaultSecretStore
from pivot_ir.integrations.cli_wrapper import (
    CLIWrapperArgSpec,
    CLIWrapperDefinition,
    CLIWrapperParamSpec,
    CLIWrapperRunner,
    SubprocessBackend,
    resolve_wrapper_binary,
    validate_wrapper_params,
)
from pivot_ir.policy.engine import PolicyEngine
from tests.conftest import make_pipe_fd


def _write_local_script(
    config: GlobalConfig,
    name: str,
    body: str,
    *,
    write_checksum: bool = True,
) -> Path:
    bin_dir = config.data_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / name
    script.write_text(f"#!{sys.executable}\n{textwrap.dedent(body)}", encoding="utf-8")
    os.chmod(script, 0o700)
    if write_checksum:
        digest = hashlib.sha256(script.read_bytes()).hexdigest()
        checksum_file = bin_dir / "checksums.sha256"
        existing = checksum_file.read_text(encoding="utf-8") if checksum_file.exists() else ""
        checksum_file.write_text(f"{existing}{digest}  {name}\n", encoding="utf-8")
        os.chmod(checksum_file, 0o644)
    return script


def test_leading_dash_and_protected_path_guards(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
) -> None:
    """Leading-dash values, vault.enc, and runtime_dir paths are rejected before spawn."""
    vault = tmp_config.resolved_vault_path()
    vault.write_bytes(b"secret-vault-data")
    runtime_file = tmp_config.runtime_dir / "daemon.json"
    runtime_file.write_text('{"token":"secret"}', encoding="utf-8")

    wrapper = CLIWrapperDefinition(
        name="guardtest",
        binary="echo",
        risk_tier=RiskTier.LOCAL_SANDBOX,
        params=[
            CLIWrapperParamSpec(name="ioc", type="ioc_string", required=False),
            CLIWrapperParamSpec(name="target", type="path", required=False),
            CLIWrapperParamSpec(name="count", type="int", required=False),
        ],
        args=[
            CLIWrapperArgSpec(kind="end_of_options"),
            CLIWrapperArgSpec(kind="param", param="ioc"),
        ],
    )

    for bad in ({"ioc": "-o/tmp/pwn"}, {"ioc": "--rules=/tmp/evil"}, {"ioc": "-n"}, {"count": -5}):
        with pytest.raises(ToolExecutionError, match="Leading-dash|Negative"):
            validate_wrapper_params(wrapper, bad, case_handle, tmp_config)

    with pytest.raises(ToolExecutionError, match="vault"):
        validate_wrapper_params(wrapper, {"target": str(vault)}, case_handle, tmp_config)

    with pytest.raises(ToolExecutionError, match="runtime"):
        validate_wrapper_params(wrapper, {"target": str(runtime_file)}, case_handle, tmp_config)


def test_shell_metacharacters_passed_literally_without_shell(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """Shell metacharacters in `ioc_string` are never interpreted by a shell."""
    marker = tmp_path / "pwned_marker"
    _write_local_script(
        tmp_config,
        "argdump",
        """
        import sys
        print(sys.argv[1])
        """,
    )
    wrapper = CLIWrapperDefinition(
        name="argdump",
        binary="argdump",
        risk_tier=RiskTier.LOCAL_SANDBOX,
        params=[CLIWrapperParamSpec(name="ioc", type="ioc_string", required=True)],
        args=[CLIWrapperArgSpec(kind="param", param="ioc")],
    )
    payload = f"; touch {marker}; $(id) `uname`"
    runner = CLIWrapperRunner(tmp_config)
    with pytest.raises(ApprovalRequiredError) as exc_info:
        runner.run(case_handle, wrapper, {"ioc": payload})
    PolicyEngine().approve(case_handle, exc_info.value.approval_id)
    ptr = runner.run(
        case_handle,
        wrapper,
        {"ioc": payload},
        approval_id=exc_info.value.approval_id,
    )
    assert ptr.preview.strip() == payload
    assert not marker.exists()


def test_scrubbed_env_blocks_host_and_vault_secrets(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Subprocesses receive ONLY PATH, LANG, LC_ALL, HOME, and TMPDIR."""
    monkeypatch.setenv("SECRET_API_KEY", "supersecret-host-token")
    fd = make_pipe_fd(b"test-password\n")
    try:
        monkeypatch.setenv("PIVOT_VAULT_PASSPHRASE_FD", str(fd))
        vault = EncryptedVaultSecretStore(tmp_config.resolved_vault_path())
        vault.set_secret("VT_API_KEY", "supersecret-vault-value")
    finally:
        os.close(fd)
        monkeypatch.delenv("PIVOT_VAULT_PASSPHRASE_FD", raising=False)

    _write_local_script(
        tmp_config,
        "envdump",
        """
        import json, os
        print(json.dumps(dict(os.environ)))
        """,
    )
    wrapper = CLIWrapperDefinition(
        name="envdump",
        binary="envdump",
        risk_tier=RiskTier.LOCAL_SANDBOX,
    )
    runner = CLIWrapperRunner(tmp_config)
    with pytest.raises(ApprovalRequiredError) as exc_info:
        runner.run(case_handle, wrapper, {})
    PolicyEngine().approve(case_handle, exc_info.value.approval_id)
    ptr = runner.run(case_handle, wrapper, {}, approval_id=exc_info.value.approval_id)

    env_seen = json.loads(ptr.preview)
    assert set(env_seen.keys()) == {"PATH", "LANG", "LC_ALL", "HOME", "TMPDIR"}
    assert "supersecret" not in ptr.preview


def test_subprocess_timeout_and_output_cap_kill_process_group(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
    tmp_path: Path,
) -> None:
    """Timeouts and byte-cap breaches SIGKILL the entire process group cleanly."""
    pid_file = tmp_path / "child.pid"
    _write_local_script(
        tmp_config,
        "spawner",
        f"""
        import subprocess, sys, time
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        with open({str(pid_file)!r}, "w", encoding="utf-8") as fh:
            fh.write(str(child.pid))
            fh.flush()
        time.sleep(30)
        """,
    )
    backend = SubprocessBackend()
    started = time.monotonic()
    res = backend.execute(
        [str(tmp_config.data_dir / "bin" / "spawner")],
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        cwd=tmp_path,
        timeout_seconds=0.5,
        max_output_bytes=65536,
    )
    elapsed = time.monotonic() - started
    assert res.timed_out is True
    assert elapsed < 3.0

    child_pid = int(pid_file.read_text(encoding="utf-8"))
    # Wait briefly for kernel/reaper to clear the SIGKILL'd child (or confirm zombie state 'Z').
    terminated = False
    for _ in range(20):
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            terminated = True
            break
        stat_path = Path(f"/proc/{child_pid}/stat")
        if stat_path.exists():
            state = stat_path.read_text(encoding="utf-8").rsplit(")", 1)[-1].strip().split()[0]
            if state == "Z":
                terminated = True
                break
        time.sleep(0.05)
    assert terminated is True

    # Now test output byte cap via CLIWrapperRunner (should archive truncated output cleanly)
    _write_local_script(
        tmp_config,
        "flooder",
        """
        import sys
        chunk = "A" * 8192
        for _ in range(100):
            sys.stdout.write(chunk)
            sys.stdout.flush()
        """,
    )
    flood_wrapper = CLIWrapperDefinition(
        name="flooder",
        binary="flooder",
        risk_tier=RiskTier.LOCAL_SANDBOX,
        max_output_bytes=4096,
    )
    runner = CLIWrapperRunner(tmp_config)
    with pytest.raises(ApprovalRequiredError) as exc_info:
        runner.run(case_handle, flood_wrapper, {})
    PolicyEngine().approve(case_handle, exc_info.value.approval_id)
    ptr = runner.run(case_handle, flood_wrapper, {}, approval_id=exc_info.value.approval_id)
    assert ptr.output_truncated is True
    assert ptr.size_bytes <= 4096


def test_local_bin_checksum_pinning_fails_closed(tmp_config: GlobalConfig) -> None:
    """Missing/wrong SHA-256 in `<data_dir>/bin` fails closed without falling back to PATH."""
    script = _write_local_script(tmp_config, "customtool", "print('ok')", write_checksum=False)

    with pytest.raises(ToolExecutionError, match="Missing valid SHA-256"):
        resolve_wrapper_binary("customtool", tmp_config)

    # Wrong checksum
    checksum_file = tmp_config.data_dir / "bin" / "checksums.sha256"
    checksum_file.write_text(f"{'0' * 64}  customtool\n", encoding="utf-8")
    os.chmod(checksum_file, 0o644)
    with pytest.raises(ToolExecutionError, match="SHA-256 mismatch"):
        resolve_wrapper_binary("customtool", tmp_config)

    # World-writable rejected even with valid checksum
    real_sha = hashlib.sha256(script.read_bytes()).hexdigest()
    checksum_file.write_text(f"{real_sha}  customtool\n", encoding="utf-8")
    os.chmod(checksum_file, 0o644)
    os.chmod(script, 0o777)  # noqa: S103
    with pytest.raises(ToolExecutionError, match="world-writable"):
        resolve_wrapper_binary("customtool", tmp_config)

    # Valid mode + checksum -> local_verified
    os.chmod(script, 0o700)
    resolved = resolve_wrapper_binary("customtool", tmp_config)
    assert resolved.source == "local_verified"
    assert resolved.sha256 == real_sha


def test_pointer_first_10kib_archival_and_4kib_preview_cap(
    tmp_config: GlobalConfig,
    case_handle: CaseHandle,
) -> None:
    """Full 10 KiB stdout is sealed as `0444` while preview is capped at `<= 4096` UTF-8 bytes."""
    _write_local_script(
        tmp_config,
        "bigout",
        """
        print("X" * 10240, end="")
        """,
    )
    wrapper = CLIWrapperDefinition(name="bigout", binary="bigout", risk_tier=RiskTier.LOCAL_SANDBOX)
    runner = CLIWrapperRunner(tmp_config)
    with pytest.raises(ApprovalRequiredError) as exc_info:
        runner.run(case_handle, wrapper, {})
    PolicyEngine().approve(case_handle, exc_info.value.approval_id)
    ptr = runner.run(case_handle, wrapper, {}, approval_id=exc_info.value.approval_id)

    assert ptr.size_bytes == 10240
    assert ptr.preview_truncated is True
    assert len(ptr.preview.encode("utf-8")) <= 4096

    art = case_handle.repo.get_artifact(ptr.artifact_id)
    assert art is not None
    sealed_path = case_handle.case_dir / art.stored_relpath
    assert sealed_path.stat().st_size == 10240
    assert stat.S_IMODE(sealed_path.stat().st_mode) == 0o444
