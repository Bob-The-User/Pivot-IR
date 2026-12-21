"""Native hardened MCP client supporting scrubbed `stdio` and SSRF-guarded Streamable HTTP."""

from __future__ import annotations

import errno
import io
import json
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import urlsplit

import httpx
from pydantic import Field

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.canonicalize import canonical_json, sha256_tuple
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig, MCPServerConfig, MCPToolOverrideConfig
from pivot_ir.core.errors import MCPError, PolicyDeniedError
from pivot_ir.core.models import (
    Artifact,
    IngestStatus,
    PolicyDecision,
    RiskTier,
    StrictModel,
    ToolOutputPointer,
    new_prefixed_id,
)
from pivot_ir.core.net import (
    IPResolver,
    build_ssrf_guarded_client,
    read_bounded_response,
    validate_outbound_url,
)
from pivot_ir.core.protocols import SecretStore
from pivot_ir.core.secrets import get_secret_store
from pivot_ir.ingest.service import IngestionService
from pivot_ir.integrations.cli_wrapper import _truncate_utf8_preview
from pivot_ir.policy.engine import PolicyEngine, PolicyRequest

_RESERVED_TOOL_PREFIXES: Final[tuple[str, ...]] = (
    "core__",
    "hunt__",
    "cli__",
    "osint__",
    "mcp__",
)
_SLUG_RE: Final[re.Pattern[str]] = re.compile(r"[^a-z0-9_]+")
_WS_CTRL_RE: Final[re.Pattern[str]] = re.compile(r"[\r\n\t]+")
_CTRL_STRIP_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_MULTI_SPACE_RE: Final[re.Pattern[str]] = re.compile(r" {2,}")
_MAX_DESC_CHARS: Final[int] = 1024
_MAX_STDERR_BYTES: Final[int] = 65536
_MCP_PROTOCOL_VERSION: Final[str] = "2024-11-05"
_READ_CHUNK_BYTES: Final[int] = 65536


class MCPDiscoveredTool(StrictModel):
    """Normalized, schema-pinned metadata for a tool discovered from an MCP server."""

    server_name: str
    server_slug: str
    raw_name: str
    tool_slug: str
    full_name: str
    raw_description: str = ""
    sanitized_description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    tool_schema_hash: str
    risk_tier: RiskTier = RiskTier.EXTERNAL_OSINT
    explicit_risk_tier: RiskTier | None = None
    uploads_raw_artifact: bool = False
    is_hash_only_osint: bool = False
    output_normalizer: str | None = None
    output_filename_ext: str = ".json"
    pack_requires_hitl: bool = False


class MCPServerHealth(StrictModel):
    """Health and discovery summary returned by `MCPClientManager.health_check()`."""

    server_name: str
    transport: Literal["stdio", "http"]
    ok: bool
    protocol_version: str = ""
    tool_count: int = 0
    tools: list[MCPDiscoveredTool] = Field(default_factory=list)
    error: str | None = None


def compute_mcp_schema_hash(
    server_slug: str,
    raw_tool_name: str,
    raw_description: str,
    input_schema: Mapping[str, Any],
) -> str:
    """Compute collision-free SHA-256 hash over raw server-supplied tool metadata."""
    return sha256_tuple(
        "mcp_schema",
        server_slug,
        raw_tool_name,
        raw_description,
        canonical_json(dict(input_schema)),
    )


def sanitize_mcp_description(server_slug: str, raw_description: str) -> str:
    """Strip control characters, truncate to 1024 chars, and prefix untrusted marker."""
    cleaned = _WS_CTRL_RE.sub(" ", raw_description)
    cleaned = _CTRL_STRIP_RE.sub("", cleaned)
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned).strip()
    if len(cleaned) > _MAX_DESC_CHARS:
        cleaned = cleaned[: _MAX_DESC_CHARS - 3].rstrip() + "..."
    return f"[UNTRUSTED_MCP_TOOL_DESC server={server_slug}] {cleaned}"


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        pgid = os.getpgid(proc.pid)
    except (ProcessLookupError, PermissionError, OSError):
        pgid = None
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _resolve_stdio_command(command: str) -> Path:
    cmd = command.strip()
    if not cmd or cmd.startswith("-") or "\x00" in cmd:
        raise MCPError(f"Invalid stdio MCP command: {command!r}")
    has_sep = os.sep in cmd or (os.altsep is not None and os.altsep in cmd)
    if has_sep:
        candidate = Path(cmd).expanduser()
        try:
            st = os.stat(candidate)
        except OSError as exc:
            raise MCPError(f"MCP command not found: {cmd!r}: {exc}") from exc
        if not stat.S_ISREG(st.st_mode) or not os.access(candidate, os.X_OK):
            raise MCPError(f"MCP command is not an executable regular file: {candidate}")
        return candidate.resolve()
    found = shutil.which(cmd)
    if not found:
        raise MCPError(f"MCP command not found on PATH: {cmd!r}")
    return Path(found).resolve()


def _parse_local_target(url: str, *, is_local: bool) -> tuple[str, int] | None:
    if not is_local:
        return None
    parts = urlsplit(url)
    host = (parts.hostname or "").strip().strip("[]").lower().rstrip(".")
    scheme = parts.scheme.lower()
    port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    return (host, port)


def _parse_sse_jsonrpc_messages(body_text: str) -> list[dict[str, Any]]:
    """Parse multi-line `text/event-stream` SSE `data:` blocks into JSON-RPC objects."""
    messages: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        payload = "\n".join(data_lines).strip()
        data_lines.clear()
        if not payload or payload == "[DONE]":
            return
        try:
            obj = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise MCPError(f"Malformed JSON in MCP SSE data block: {exc}") from exc
        if isinstance(obj, dict):
            messages.append(obj)

    for raw_line in body_text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw_line == "":
            _flush()
            continue
        if raw_line.startswith(":"):
            continue
        if raw_line.startswith("data:"):
            val = raw_line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    _flush()
    return messages


def _normalize_discovered_tools(
    server: MCPServerConfig,
    raw_tools: list[Any],
) -> list[MCPDiscoveredTool]:
    discovered: list[MCPDiscoveredTool] = []
    seen_full_names: set[str] = set()
    server_slug = server.server_slug

    for item in raw_tools:
        if not isinstance(item, dict):
            raise MCPError(f"MCP server {server.name!r} returned non-object tool entry.")
        raw_name = item.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise MCPError(f"MCP server {server.name!r} returned tool without valid 'name'.")
        lower_raw = raw_name.strip().lower()
        for prefix in _RESERVED_TOOL_PREFIXES:
            if lower_raw.startswith(prefix):
                raise MCPError(
                    f"MCP tool {raw_name!r} from server {server.name!r} "
                    "cannot shadow reserved namespace."
                )
        tool_slug = _SLUG_RE.sub("_", lower_raw).strip("_")
        if not tool_slug:
            raise MCPError(
                f"MCP tool name {raw_name!r} from server {server.name!r} produced empty slug."
            )
        full_name = f"mcp__{server_slug}__{tool_slug}"
        if full_name in seen_full_names:
            raise MCPError(
                f"Duplicate normalized MCP tool name {full_name!r} from server {server.name!r}."
            )
        seen_full_names.add(full_name)

        raw_desc = item.get("description")
        desc_str = raw_desc if isinstance(raw_desc, str) else ""
        raw_schema = item.get("inputSchema")
        if raw_schema is None:
            input_schema: dict[str, Any] = {"type": "object", "properties": {}}
        elif isinstance(raw_schema, dict):
            input_schema = dict(raw_schema)
        else:
            raise MCPError(f"MCP tool {raw_name!r} returned non-object inputSchema.")

        schema_hash = compute_mcp_schema_hash(server_slug, raw_name, desc_str, input_schema)
        override: MCPToolOverrideConfig | None = server.tools.get(raw_name) or server.tools.get(
            tool_slug
        )

        if override is not None:
            explicit_tier: RiskTier | None = override.risk_tier
            effective_tier = override.risk_tier
            uploads_raw = override.uploads_raw_artifact
            is_hash_only = override.is_hash_only_osint
            output_normalizer = override.output_normalizer
            output_ext = override.output_filename_ext
            pack_requires_hitl = override.pack_requires_hitl
        else:
            explicit_tier = server.default_risk_tier
            effective_tier = (
                server.default_risk_tier
                if server.default_risk_tier is not None
                else RiskTier.EXTERNAL_OSINT
            )
            uploads_raw = False
            is_hash_only = False
            output_normalizer = None
            output_ext = ".json"
            pack_requires_hitl = False

        discovered.append(
            MCPDiscoveredTool(
                server_name=server.name,
                server_slug=server_slug,
                raw_name=raw_name,
                tool_slug=tool_slug,
                full_name=full_name,
                raw_description=desc_str,
                sanitized_description=sanitize_mcp_description(server_slug, desc_str),
                input_schema=input_schema,
                tool_schema_hash=schema_hash,
                risk_tier=effective_tier,
                explicit_risk_tier=explicit_tier,
                uploads_raw_artifact=uploads_raw,
                is_hash_only_osint=is_hash_only,
                output_normalizer=output_normalizer,
                output_filename_ext=output_ext,
                pack_requires_hitl=pack_requires_hitl,
            )
        )
    return discovered


class _StdioMCPSession:
    """Bounded, non-blocking, scrubbed-env JSON-RPC 2.0 session over `stdio`."""

    def __init__(
        self,
        server: MCPServerConfig,
        secret_store: SecretStore,
    ) -> None:
        self._server = server
        self._secret_store = secret_store
        self._tmp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._stdout_fd: int | None = None
        self._stderr_fd: int | None = None
        self._selector: selectors.BaseSelector | None = None
        self._stdout_buf = bytearray()
        self._stdout_total_bytes = 0
        self._stderr_total_bytes = 0
        self._next_id = 0
        self.protocol_version = ""

    def __enter__(self) -> _StdioMCPSession:
        resolved_cmd = _resolve_stdio_command(self._server.command)
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="pivot-mcp-")
        scratch_dir = Path(self._tmp_dir.name)
        os.chmod(scratch_dir, 0o700)

        env: dict[str, str] = {
            "PATH": str(resolved_cmd.parent),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": str(scratch_dir),
            "TMPDIR": str(scratch_dir),
        }
        for key, value in self._server.env_allowlist.items():
            env[key] = value
        for env_key, secret_name in self._server.env_secrets.items():
            secret_val = self._secret_store.get_secret(secret_name)
            if not secret_val:
                self._cleanup()
                raise MCPError(
                    f"Required MCP secret {secret_name!r} for server {self._server.name!r} "
                    "was not found in SecretStore."
                )
            env[env_key] = secret_val

        try:
            self._proc = subprocess.Popen(  # noqa: S603
                [str(resolved_cmd), *self._server.args],
                shell=False,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(scratch_dir),
                env=env,
                start_new_session=True,
            )
        except OSError as exc:
            self._cleanup()
            raise MCPError(
                f"Failed spawning stdio MCP server {self._server.name!r}: {exc}"
            ) from exc

        if self._proc.stdin is None or self._proc.stdout is None or self._proc.stderr is None:
            self._cleanup()
            raise MCPError(f"stdio MCP pipes failed to initialize for {self._server.name!r}.")

        self._stdout_fd = self._proc.stdout.fileno()
        self._stderr_fd = self._proc.stderr.fileno()
        os.set_blocking(self._stdout_fd, False)
        os.set_blocking(self._stderr_fd, False)
        self._selector = selectors.DefaultSelector()
        self._selector.register(self._stdout_fd, selectors.EVENT_READ, data="stdout")
        self._selector.register(self._stderr_fd, selectors.EVENT_READ, data="stderr")

        try:
            init_resp = self.request(
                "initialize",
                {
                    "protocolVersion": _MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "pivot-ir", "version": "0.1.0"},
                },
            )
            result = init_resp.get("result")
            if isinstance(result, dict):
                self.protocol_version = str(result.get("protocolVersion") or "")
            self.notify("notifications/initialized", {})
        except Exception:
            self._cleanup()
            raise
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._cleanup()

    def _cleanup(self) -> None:
        if self._selector is not None:
            try:
                self._selector.close()
            except OSError:
                pass
            self._selector = None
        if self._proc is not None:
            if self._proc.stdin is not None:
                try:
                    self._proc.stdin.close()
                except OSError:
                    pass
            _kill_process_group(self._proc)
            try:
                self._proc.wait(timeout=2.0)
            except (subprocess.TimeoutExpired, OSError):
                pass
            for pipe in (self._proc.stdout, self._proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            self._proc = None
        if self._tmp_dir is not None:
            try:
                self._tmp_dir.cleanup()
            except OSError:
                pass
            self._tmp_dir = None

    def _write_message(self, payload: Mapping[str, Any]) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise MCPError(f"stdio MCP session {self._server.name!r} is closed.")
        encoded = (json.dumps(dict(payload), ensure_ascii=False) + "\n").encode("utf-8")
        try:
            self._proc.stdin.write(encoded)
            self._proc.stdin.flush()
        except OSError as exc:
            raise MCPError(
                f"Failed writing JSON-RPC message to MCP server {self._server.name!r}: {exc}"
            ) from exc

    def notify(self, method: str, params: Mapping[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = dict(params)
        self._write_message(msg)

    def _read_next_jsonrpc(self, deadline: float) -> dict[str, Any]:
        if self._selector is None or self._stdout_fd is None:
            raise MCPError(f"stdio MCP session {self._server.name!r} is closed.")
        max_bytes = self._server.max_output_bytes

        while True:
            nl_idx = self._stdout_buf.find(b"\n")
            if nl_idx != -1:
                raw_line = bytes(self._stdout_buf[:nl_idx]).strip()
                del self._stdout_buf[: nl_idx + 1]
                if not raw_line:
                    continue
                try:
                    parsed = json.loads(raw_line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise MCPError(
                        f"MCP server {self._server.name!r} emitted invalid JSON-RPC line: {exc}"
                    ) from exc
                if not isinstance(parsed, dict):
                    raise MCPError(
                        f"MCP server {self._server.name!r} emitted non-object JSON-RPC message."
                    )
                return parsed

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                if self._proc is not None:
                    _kill_process_group(self._proc)
                raise MCPError(
                    f"stdio MCP server {self._server.name!r} timed out after "
                    f"{self._server.timeout_seconds}s."
                )

            events = self._selector.select(timeout=min(remaining, 0.25))
            if not events:
                if self._proc is not None and self._proc.poll() is not None:
                    raise MCPError(
                        f"stdio MCP server {self._server.name!r} exited unexpectedly "
                        f"with code {self._proc.returncode}."
                    )
                continue

            for key, _mask in events:
                fd = key.fd
                if key.data == "stderr":
                    try:
                        chunk = os.read(fd, _READ_CHUNK_BYTES)
                    except OSError as exc:
                        if exc.errno in {errno.EAGAIN, errno.EWOULDBLOCK}:
                            continue
                        chunk = b""
                    if not chunk:
                        try:
                            self._selector.unregister(fd)
                        except (KeyError, ValueError):
                            pass
                    else:
                        self._stderr_total_bytes += len(chunk)
                        if self._stderr_total_bytes > _MAX_STDERR_BYTES:
                            # Keep draining without buffering unbounded memory.
                            pass
                    continue

                # stdout chunk (never readline!)
                try:
                    chunk = os.read(fd, _READ_CHUNK_BYTES)
                except OSError as exc:
                    if exc.errno in {errno.EAGAIN, errno.EWOULDBLOCK}:
                        continue
                    raise MCPError(
                        f"Failed reading stdout from MCP server {self._server.name!r}: {exc}"
                    ) from exc
                if not chunk:
                    raise MCPError(
                        f"stdio MCP server {self._server.name!r} closed stdout unexpectedly."
                    )
                self._stdout_total_bytes += len(chunk)
                if self._stdout_total_bytes > max_bytes:
                    if self._proc is not None:
                        _kill_process_group(self._proc)
                    raise MCPError(
                        f"stdio MCP server {self._server.name!r} exceeded max_output_bytes "
                        f"({max_bytes} bytes)."
                    )
                self._stdout_buf.extend(chunk)

    def request(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        self._next_id += 1
        req_id = self._next_id
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = dict(params)
        self._write_message(payload)

        deadline = time.monotonic() + self._server.timeout_seconds
        while True:
            msg = self._read_next_jsonrpc(deadline)
            if msg.get("id") == req_id:
                return msg


class _HttpMCPSession:
    """SSRF-guarded Streamable HTTP JSON-RPC 2.0 session (JSON + multi-line SSE)."""

    def __init__(
        self,
        server: MCPServerConfig,
        secret_store: SecretStore,
        *,
        transport: httpx.BaseTransport | None = None,
        resolver: IPResolver | None = None,
    ) -> None:
        self._server = server
        self._secret_store = secret_store
        self._transport = transport
        self._resolver = resolver
        self._client: httpx.Client | None = None
        self._session_id: str | None = None
        self._headers: dict[str, str] = {}
        self._next_id = 0
        self.protocol_version = ""

    def __enter__(self) -> _HttpMCPSession:
        allow_local_target = _parse_local_target(self._server.url, is_local=self._server.is_local)
        validate_outbound_url(
            self._server.url,
            allow_local=self._server.is_local,
            allow_local_target=allow_local_target,
            resolver=self._resolver,
            error_cls=MCPError,
        )
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            **self._server.headers,
        }
        if self._server.api_key_secret:
            secret_val = self._secret_store.get_secret(self._server.api_key_secret)
            if not secret_val:
                raise MCPError(
                    f"Required MCP secret {self._server.api_key_secret!r} for server "
                    f"{self._server.name!r} was not found in SecretStore."
                )
            scheme = self._server.auth_scheme.strip()
            headers[self._server.auth_header] = f"{scheme} {secret_val}" if scheme else secret_val
        self._headers = headers
        self._client = build_ssrf_guarded_client(
            allow_local=self._server.is_local,
            allow_local_target=allow_local_target,
            timeout_seconds=self._server.timeout_seconds,
            transport=self._transport,
            resolver=self._resolver,
            error_cls=MCPError,
        )
        try:
            init_resp = self.request(
                "initialize",
                {
                    "protocolVersion": _MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "pivot-ir", "version": "0.1.0"},
                },
            )
            result = init_resp.get("result")
            if isinstance(result, dict):
                self.protocol_version = str(result.get("protocolVersion") or "")
            self.notify("notifications/initialized", {})
        except Exception:
            self._close()
            raise
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._close()

    def _close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def _post(self, payload: Mapping[str, Any], *, expect_id: int | None) -> dict[str, Any] | None:
        if self._client is None:
            raise MCPError(f"HTTP MCP session {self._server.name!r} is closed.")
        req_headers = dict(self._headers)
        if self._session_id:
            req_headers["Mcp-Session-Id"] = self._session_id

        try:
            with self._client.stream(
                "POST",
                self._server.url,
                headers=req_headers,
                json=dict(payload),
            ) as resp:
                if resp.is_redirect or 300 <= resp.status_code < 400:
                    raise MCPError(
                        f"HTTP redirect ({resp.status_code}) rejected for MCP server "
                        f"{self._server.name!r}."
                    )
                if resp.status_code == 202 and expect_id is None:
                    return None
                if resp.status_code >= 400:
                    err_body = read_bounded_response(
                        resp,
                        max_bytes=min(4096, self._server.max_output_bytes),
                        error_cls=MCPError,
                    )
                    snippet = err_body.decode("utf-8", errors="replace")[:300]
                    raise MCPError(
                        f"HTTP MCP server {self._server.name!r} returned HTTP "
                        f"{resp.status_code}: {snippet}"
                    )
                sess_hdr = resp.headers.get("mcp-session-id")
                if sess_hdr and not self._session_id:
                    self._session_id = sess_hdr.strip()

                raw_body = read_bounded_response(
                    resp,
                    max_bytes=self._server.max_output_bytes,
                    error_cls=MCPError,
                )
        except httpx.HTTPError as exc:
            raise MCPError(
                f"HTTP MCP request failed for server {self._server.name!r}: {exc}"
            ) from exc

        if expect_id is None:
            return None

        content_type = resp.headers.get("content-type", "").lower()
        body_text = raw_body.decode("utf-8", errors="replace")
        if "text/event-stream" in content_type:
            messages = _parse_sse_jsonrpc_messages(body_text)
            for msg in messages:
                if msg.get("id") == expect_id:
                    return msg
            raise MCPError(
                f"HTTP MCP SSE stream from {self._server.name!r} ended without "
                f"matching response id={expect_id}."
            )

        if not body_text.strip():
            raise MCPError(f"HTTP MCP server {self._server.name!r} returned empty body.")
        try:
            parsed = json.loads(body_text)
        except json.JSONDecodeError as exc:
            raise MCPError(
                f"HTTP MCP server {self._server.name!r} returned invalid JSON: {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise MCPError(f"HTTP MCP server {self._server.name!r} returned non-object JSON.")
        if parsed.get("id") is not None and parsed.get("id") != expect_id:
            raise MCPError(
                f"HTTP MCP server {self._server.name!r} returned mismatched id "
                f"(expected {expect_id}, got {parsed.get('id')!r})."
            )
        return parsed

    def notify(self, method: str, params: Mapping[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = dict(params)
        self._post(payload, expect_id=None)

    def request(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        self._next_id += 1
        req_id = self._next_id
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = dict(params)
        resp = self._post(payload, expect_id=req_id)
        if resp is None:
            raise MCPError(f"HTTP MCP server {self._server.name!r} returned no JSON-RPC response.")
        return resp


def _serialize_mcp_result(result_obj: Mapping[str, Any]) -> tuple[str, int]:
    """Extract readable serialized payload and item count from an MCP `tools/call` result."""
    structured = result_obj.get("structuredContent")
    content = result_obj.get("content")
    row_count = 0
    if isinstance(structured, (dict, list)):
        row_count = len(structured) if isinstance(structured, list) else 1
        return json.dumps(structured, ensure_ascii=False, indent=2), row_count
    if isinstance(content, list):
        row_count = len(content)
        texts: list[str] = []
        all_text = True
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                texts.append(str(item.get("text") or ""))
            else:
                all_text = False
                break
        if all_text and texts:
            return "\n".join(texts), row_count
        return json.dumps(content, ensure_ascii=False, indent=2), row_count
    return json.dumps(dict(result_obj), ensure_ascii=False, indent=2), 1


def _validate_required_schema_args(
    tool: MCPDiscoveredTool,
    eff_args: dict[str, Any],
) -> None:
    if not isinstance(eff_args, dict):
        raise MCPError(f"Arguments for MCP tool {tool.full_name!r} must be a JSON object.")
    required = tool.input_schema.get("required")
    if isinstance(required, list):
        missing = [k for k in required if isinstance(k, str) and k not in eff_args]
        if missing:
            raise MCPError(
                f"MCP tool {tool.full_name!r} missing required argument(s): {missing}"
            )


class MCPClientManager:
    """Manages namespaced, schema-pinned, policy-gated MCP tool discovery and execution."""

    def __init__(
        self,
        config: GlobalConfig,
        *,
        policy_engine: PolicyEngine | None = None,
        secret_store: SecretStore | None = None,
        ingestion_service: IngestionService | None = None,
        transport: httpx.BaseTransport | None = None,
        resolver: IPResolver | None = None,
    ) -> None:
        self._config = config
        self._policy = policy_engine or PolicyEngine()
        self._secret_store = secret_store
        self._ingestion = ingestion_service
        self._transport = transport
        self._resolver = resolver

    def _resolve_secret_store(self) -> SecretStore:
        return self._secret_store or get_secret_store(self._config)

    def _get_server(self, server_name: str) -> MCPServerConfig:
        server = self._config.mcp_servers.get(server_name)
        if server is None:
            for candidate in self._config.mcp_servers.values():
                if candidate.server_slug == server_name or candidate.name == server_name:
                    server = candidate
                    break
        if server is None:
            raise MCPError(f"Unknown MCP server: {server_name!r}")
        if not server.enabled:
            raise MCPError(f"MCP server {server.name!r} is disabled in configuration.")
        return server

    def _get_server_for_tool(self, full_tool_name: str) -> MCPServerConfig:
        parts = full_tool_name.split("__", 2)
        if len(parts) != 3 or parts[0] != "mcp":
            raise MCPError(
                f"Invalid namespaced MCP tool name {full_tool_name!r}; "
                "expected 'mcp__<server_slug>__<tool_slug>'."
            )
        server_slug = parts[1]
        for candidate in self._config.mcp_servers.values():
            if candidate.server_slug == server_slug:
                if not candidate.enabled:
                    raise MCPError(f"MCP server {candidate.name!r} is disabled in configuration.")
                return candidate
        raise MCPError(f"No configured MCP server matches slug {server_slug!r}.")

    def _open_session(self, server: MCPServerConfig) -> _StdioMCPSession | _HttpMCPSession:
        store = self._resolve_secret_store()
        if server.transport == "stdio":
            return _StdioMCPSession(server, store)
        return _HttpMCPSession(
            server,
            store,
            transport=self._transport,
            resolver=self._resolver,
        )

    def _fetch_tools_in_session(
        self,
        server: MCPServerConfig,
        session: _StdioMCPSession | _HttpMCPSession,
    ) -> list[MCPDiscoveredTool]:
        resp = session.request("tools/list", {})
        if "error" in resp and resp["error"] is not None:
            raise MCPError(
                f"MCP server {server.name!r} tools/list error: {resp['error']}"
            )
        result = resp.get("result")
        if not isinstance(result, dict):
            raise MCPError(
                f"MCP server {server.name!r} returned non-object tools/list result."
            )
        raw_tools = result.get("tools")
        if not isinstance(raw_tools, list):
            raise MCPError(
                f"MCP server {server.name!r} tools/list response missing 'tools' list."
            )
        return _normalize_discovered_tools(server, raw_tools)

    def discover_tools(self, server_name: str) -> list[MCPDiscoveredTool]:
        """Connect to `server_name`, discover tools, validate namespaces, and pin hashes."""
        server = self._get_server(server_name)
        with self._open_session(server) as session:
            return self._fetch_tools_in_session(server, session)

    def health_check(self, server_name: str) -> MCPServerHealth:
        """Probe an MCP server and return its protocol version and discovered tool summary."""
        server = self._config.mcp_servers.get(server_name)
        if server is None:
            return MCPServerHealth(
                server_name=server_name,
                transport="stdio",
                ok=False,
                error=f"Unknown MCP server: {server_name!r}",
            )
        if not server.enabled:
            return MCPServerHealth(
                server_name=server.name,
                transport=server.transport,
                ok=False,
                error="disabled",
            )
        try:
            with self._open_session(server) as session:
                tools = self._fetch_tools_in_session(server, session)
                return MCPServerHealth(
                    server_name=server.name,
                    transport=server.transport,
                    ok=True,
                    protocol_version=session.protocol_version,
                    tool_count=len(tools),
                    tools=tools,
                )
        except MCPError as exc:
            return MCPServerHealth(
                server_name=server.name,
                transport=server.transport,
                ok=False,
                error=str(exc),
            )

    def call_tool(
        self,
        handle: CaseHandle,
        full_tool_name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        approval_id: str | None = None,
        agent_run_id: str | None = None,
        actor_id: str = "analyst",
        max_preview_bytes: int = 4096,
    ) -> ToolOutputPointer:
        """Re-verify live schema hash, enforce TLP/HITL policy, invoke tool, and archive output."""
        # Gate A: Resolve enabled server config and pre-check policy before opening HTTP session
        server = self._get_server_for_tool(full_tool_name)
        if handle.case.offline_only and server.transport == "http":
            reason = (
                f"HTTP MCP server {server.name!r} is prohibited while case offline_only=True."
            )
            handle.audit.append(
                handle.case.id,
                actor_id,
                "policy_denied",
                tool_name=full_tool_name,
                risk_tier=server.default_risk_tier or RiskTier.EXTERNAL_OSINT,
                policy_decision=PolicyDecision.DENY,
                payload={"reason": reason, "server": server.name, "stage": "pre_flight"},
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            raise PolicyDeniedError(reason)
        proposed_args = dict(arguments or {})
        if server.transport == "http":
            parts = full_tool_name.split("__", 2)
            override = server.get_tool_override(parts[2])
            pre_tier = override.risk_tier if override is not None else server.default_risk_tier
            pre_eval = self._policy.evaluate(
                handle.case,
                PolicyRequest(
                    tool_name=full_tool_name,
                    risk_tier=pre_tier,
                    uploads_raw_artifact=override.uploads_raw_artifact if override else False,
                    is_hash_only_osint=override.is_hash_only_osint if override else False,
                    pack_requires_hitl=override.pack_requires_hitl if override else False,
                    proposed_args=proposed_args,
                    actor_id=actor_id,
                ),
            )
            if pre_eval.decision == PolicyDecision.DENY:
                handle.audit.append(
                    handle.case.id,
                    actor_id,
                    "policy_denied",
                    tool_name=full_tool_name,
                    risk_tier=pre_tier or RiskTier.EXTERNAL_OSINT,
                    policy_decision=PolicyDecision.DENY,
                    payload={
                        "reason": pre_eval.reason,
                        "server": server.name,
                        "stage": "pre_flight",
                    },
                )
                handle.manifest = load_case_manifest(handle.case_dir)
                raise PolicyDeniedError(pre_eval.reason)

        # Gate B: ALWAYS freshly fetch live tools/list from the active session
        with self._open_session(server) as session:
            live_tools = self._fetch_tools_in_session(server, session)
            current_tool = next((t for t in live_tools if t.full_name == full_tool_name), None)
            if current_tool is None:
                raise MCPError(
                    f"MCP tool {full_tool_name!r} not advertised by server {server.name!r}."
                )

            # Gate C: Enforce PolicyEngine + rug-pull schema hash verification BEFORE tools/call
            def _validate_effective(eff_args: dict[str, Any]) -> None:
                _validate_required_schema_args(current_tool, eff_args)

            try:
                enforcement = self._policy.enforce(
                    handle,
                    PolicyRequest(
                        tool_name=current_tool.full_name,
                        risk_tier=current_tool.explicit_risk_tier,  # None -> external_osint
                        uploads_raw_artifact=current_tool.uploads_raw_artifact,
                        is_hash_only_osint=current_tool.is_hash_only_osint,
                        pack_requires_hitl=current_tool.pack_requires_hitl,
                        proposed_args=proposed_args,
                        tool_schema_hash=current_tool.tool_schema_hash,
                        agent_run_id=agent_run_id,
                        actor_id=actor_id,
                    ),
                    approval_id=approval_id,
                    validate_effective_args=_validate_effective,
                )
            except PolicyDeniedError as exc:
                if "tool_schema_hash mismatch" in str(exc) and approval_id is not None:
                    existing_appr = handle.repo.get_approval(approval_id)
                    expected_hash = (
                        existing_appr.tool_schema_hash if existing_appr is not None else ""
                    )
                    handle.audit.append(
                        handle.case.id,
                        actor_id,
                        "mcp_rug_pull_blocked",
                        tool_name=current_tool.full_name,
                        risk_tier=current_tool.risk_tier,
                        payload={
                            "server_name": server.name,
                            "approval_id": approval_id,
                            "expected_schema_hash": expected_hash,
                            "actual_schema_hash": current_tool.tool_schema_hash,
                            "reason": str(exc),
                        },
                    )
                    handle.manifest = load_case_manifest(handle.case_dir)
                raise

            # Gate D: Execute tools/call with effective arguments
            rpc_resp = session.request(
                "tools/call",
                {
                    "name": current_tool.raw_name,
                    "arguments": enforcement.effective_args,
                },
            )

        if "error" in rpc_resp and rpc_resp["error"] is not None:
            err_msg = str(rpc_resp["error"])
            handle.audit.append(
                handle.case.id,
                actor_id,
                "mcp_tool_failed",
                tool_name=current_tool.full_name,
                risk_tier=current_tool.risk_tier,
                payload={
                    "server_name": server.name,
                    "reason": "jsonrpc_error",
                    "error": err_msg[:512],
                },
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            raise MCPError(f"MCP tool {current_tool.full_name!r} failed: {err_msg}")

        result_obj = rpc_resp.get("result")
        if not isinstance(result_obj, dict):
            raise MCPError(
                f"MCP tool {current_tool.full_name!r} returned non-object result."
            )
        if result_obj.get("isError") is True:
            err_text, _ = _serialize_mcp_result(result_obj)
            handle.audit.append(
                handle.case.id,
                actor_id,
                "mcp_tool_failed",
                tool_name=current_tool.full_name,
                risk_tier=current_tool.risk_tier,
                payload={
                    "server_name": server.name,
                    "reason": "is_error",
                    "error": err_text[:512],
                },
            )
            handle.manifest = load_case_manifest(handle.case_dir)
            raise MCPError(f"MCP tool {current_tool.full_name!r} returned isError=true: {err_text}")

        # Gate E: Pointer-First archival (+ optional normalizer ingestion)
        serialized, row_count = _serialize_mcp_result(result_obj)
        raw_bytes = serialized.encode("utf-8")
        out_ext = current_tool.output_filename_ext or ".json"
        if not out_ext.startswith("."):
            out_ext = f".{out_ext}"
        out_name = f"{server.server_slug}_{current_tool.tool_slug}_output{out_ext}"

        events_inserted = 0
        entities_extracted = 0
        if current_tool.output_normalizer and len(raw_bytes) > 0:
            ingestion = self._ingestion or IngestionService()
            with tempfile.TemporaryDirectory(prefix="pivot-mcp-out-") as tmp_dir:
                out_file = Path(tmp_dir) / out_name
                out_file.write_bytes(raw_bytes)
                ingest_res = ingestion.ingest_file(
                    handle,
                    out_file,
                    format_name=current_tool.output_normalizer,
                    source_tool=current_tool.full_name,
                    actor_id=actor_id,
                )
            artifact = ingest_res.artifact
            events_inserted = ingest_res.events_inserted
            entities_extracted = ingest_res.entities_extracted
        else:
            sealed = handle.artifacts.stage_and_seal(
                io.BytesIO(raw_bytes),
                original_name=out_name,
            )
            existing_art = handle.repo.get_artifact_by_sha256(handle.case.id, sealed.sha256)
            if existing_art is not None:
                artifact = existing_art
            else:
                artifact = handle.repo.upsert_artifact(
                    Artifact(
                        id=new_prefixed_id("art"),
                        case_id=handle.case.id,
                        sha256=sealed.sha256,
                        original_name=out_name,
                        stored_relpath=sealed.stored_relpath,
                        size_bytes=sealed.size_bytes,
                        source_tool=current_tool.full_name,
                        tlp_level=handle.case.tlp_level,
                        ingest_status=IngestStatus.PENDING,
                        metadata={"artifact_role": "mcp_raw_output", "server_name": server.name},
                    )
                )

        preview, preview_truncated = _truncate_utf8_preview(serialized, max_preview_bytes)
        handle.audit.append(
            handle.case.id,
            actor_id,
            "mcp_tool_executed",
            tool_name=current_tool.full_name,
            risk_tier=current_tool.risk_tier,
            payload={
                "server_name": server.name,
                "artifact_id": artifact.id,
                "artifact_sha256": artifact.sha256,
                "tool_schema_hash": current_tool.tool_schema_hash,
                "events_inserted": events_inserted,
                "entities_extracted": entities_extracted,
                "size_bytes": artifact.size_bytes,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)

        return ToolOutputPointer(
            tool_name=current_tool.full_name,
            artifact_id=artifact.id,
            artifact_sha256=artifact.sha256,
            size_bytes=artifact.size_bytes,
            row_count=row_count,
            events_inserted=events_inserted,
            entities_extracted=entities_extracted,
            preview=preview,
            preview_truncated=preview_truncated,
            next_query_hint=(
                f"SELECT * FROM effective_events WHERE artifact_id = '{artifact.id}' LIMIT 50"  # noqa: S608
            ),
        )
