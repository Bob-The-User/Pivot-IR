"""Transparent daemon-aware REST proxy client for single-writer DuckDB CLI concurrency."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any, Literal

import httpx

from pivot_ir.core.config import GlobalConfig
from pivot_ir.core.errors import (
    ApprovalRequiredError,
    AuthenticationError,
    CaseIntegrityError,
    CaseNotFoundError,
    CitationIntegrityError,
    DaemonError,
    ExportError,
    PolicyDeniedError,
    SQLSandboxError,
)
from pivot_ir.core.models import SQLHuntDefinition
from pivot_ir.integrations.exporters import atomic_write_bytes
from pivot_ir.server.runtime_descriptor import DaemonDescriptor, read_verified_descriptor


def _connect_host_for(host: str) -> str:
    clean = host.strip().lower()
    if clean in {"0.0.0.0", "::", "[::]"}:  # noqa: S104
        return "127.0.0.1"
    if ":" in clean and not clean.startswith("["):
        return f"[{clean}]"
    return clean


def _is_explicit_external_case_path(case_ref: str | None, cases_dir: Path) -> bool:
    if not case_ref:
        return False
    candidate = Path(case_ref).expanduser()
    if not candidate.exists():
        return False
    if "/" in case_ref or "\\" in case_ref or case_ref.startswith("."):
        try:
            resolved = candidate.resolve()
            root = cases_dir.expanduser().resolve()
            return resolved.parent != root
        except OSError:
            return True
    return False


class DaemonProxyClient:
    """HTTP REST client routing CLI commands through an active local `pivot serve` daemon."""

    def __init__(self, descriptor: DaemonDescriptor, client: httpx.Client) -> None:
        self._descriptor = descriptor
        self._client = client

    @property
    def descriptor(self) -> DaemonDescriptor:
        """Return the verified `DaemonDescriptor` backing this proxy client."""
        return self._descriptor

    def close(self) -> None:
        """Close the underlying `httpx.Client`."""
        self._client.close()

    def __enter__(self) -> DaemonProxyClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @classmethod
    def detect(
        cls,
        config: GlobalConfig,
        *,
        cases_dir: Path | None = None,
        case_ref: str | None = None,
    ) -> DaemonProxyClient | None:
        """Detect and health-check an active daemon matching `cases_dir`, or return `None`."""
        target_cases_dir = (cases_dir or config.cases_dir).expanduser().resolve()
        if _is_explicit_external_case_path(case_ref, target_cases_dir):
            return None

        desc = read_verified_descriptor(config.runtime_dir)
        if desc is None:
            return None

        if Path(desc.cases_dir).expanduser().resolve() != target_cases_dir:
            return None

        connect_host = _connect_host_for(desc.host)
        client = httpx.Client(
            base_url=f"http://{connect_host}:{desc.port}",
            headers={"Authorization": f"Bearer {desc.token}"},
            timeout=120.0,
            trust_env=False,
            follow_redirects=False,
        )
        try:
            resp = client.get("/api/v1/health", timeout=1.5)
            if resp.status_code != 200:
                client.close()
                return None
        except httpx.HTTPError:
            client.close()
            return None
        return cls(desc, client)

    def _raise_for_response(self, resp: httpx.Response) -> None:
        if resp.status_code < 400:
            return
        detail = ""
        code = ""
        try:
            body = resp.json()
            if isinstance(body, dict):
                detail = str(body.get("detail") or body.get("message") or resp.text)
                code = str(body.get("code") or "")
        except ValueError:
            detail = resp.text

        if resp.status_code == 401:
            raise AuthenticationError(detail or "Daemon authentication failed.")
        if resp.status_code == 403:
            raise PolicyDeniedError(detail or "Forbidden by daemon policy.")
        if resp.status_code == 404:
            raise CaseNotFoundError(detail or "Resource not found.")
        if resp.status_code == 409:
            if code == "citation_integrity":
                raise CitationIntegrityError(detail)
            raise DaemonError(detail)
        if code == "sql_sandbox" or "SQL" in detail:
            raise SQLSandboxError(detail)
        raise DaemonError(f"Daemon API error ({resp.status_code}): {detail}")

    def request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        allow_202: bool = False,
    ) -> tuple[int, Any]:
        """Issue an authenticated JSON request to the daemon API."""
        resp = self._client.request(method, path, json=json_body, params=params)
        if resp.status_code == 202 and allow_202:
            return 202, resp.json()
        self._raise_for_response(resp)
        return resp.status_code, resp.json()

    def resolve_case_id(self, case_ref: str) -> str:
        """Resolve a case ID, case name, or path inside `cases_dir` to its canonical `case_id`."""
        _code, items = self.request_json("GET", "/api/v1/cases")
        if not isinstance(items, list):
            raise DaemonError("Unexpected /api/v1/cases response format.")
        for item in items:
            if item.get("case_id") == case_ref:
                return str(item["case_id"])
        # Match by directory basename if user passed a path inside cases_dir
        base_name = Path(case_ref).name
        for item in items:
            if item.get("case_id") == base_name:
                return str(item["case_id"])
        matches = [
            str(item["case_id"])
            for item in items
            if str(item.get("name") or "").lower() == case_ref.lower()
        ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise CaseIntegrityError(
                f"Ambiguous case name {case_ref!r}; matches: {', '.join(matches)}"
            )
        raise CaseNotFoundError(f"Case not found: {case_ref}")

    def upload_file(
        self,
        path: str,
        source_path: Path,
        *,
        data: dict[str, str] | None = None,
    ) -> Any:
        """Stream a local regular non-symlink file to a multipart daemon upload endpoint."""
        st = os.lstat(source_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise CaseIntegrityError(f"Upload source must be a regular non-symlink: {source_path}")
        with source_path.open("rb") as fh:
            resp = self._client.post(
                path,
                files={"file": (source_path.name, fh, "application/octet-stream")},
                data=data or {},
            )
        self._raise_for_response(resp)
        return resp.json()

    def run_hunt_query(
        self,
        case_id: str,
        *,
        sql: str | None = None,
        hunt_definition: SQLHuntDefinition | None = None,
        params: dict[str, Any] | None = None,
        timeout_seconds: float | None = None,
        max_rows: int | None = None,
    ) -> dict[str, Any]:
        """Proxy inline SQL or parsed local `SQLHuntDefinition` to `/timeline/hunt`."""
        body: dict[str, Any] = {"params": params or {}}
        if hunt_definition is not None:
            body["hunt_definition"] = hunt_definition.model_dump(mode="json")
        else:
            body["sql"] = sql
        if timeout_seconds is not None:
            body["timeout_seconds"] = timeout_seconds
        if max_rows is not None:
            body["max_rows"] = max_rows
        _status, data = self.request_json(
            "POST", f"/api/v1/cases/{case_id}/timeline/hunt", json_body=body
        )
        return dict(data)

    def maybe_raise_approval(self, status_code: int, data: Any) -> None:
        """Raise `ApprovalRequiredError` when daemon responds with `202 awaiting_approval`."""
        if (
            status_code == 202
            and isinstance(data, dict)
            and data.get("status") == "awaiting_approval"
        ):
            raise ApprovalRequiredError(
                str(data.get("detail") or "Action requires HITL approval."),
                approval_id=str(data.get("approval_id") or ""),
                approval=data.get("approval"),
            )

    def export_case(
        self,
        case_id: str,
        *,
        fmt: Literal["md", "html", "stix", "timesketch-csv", "timesketch-jsonl"],
        output_path: Path | None,
        title: str | None = None,
        defang_iocs: bool = True,
        strict_citations: bool = True,
    ) -> dict[str, Any]:
        """Proxy export; external `--output` uses inline content + `0o600` local write."""
        ext_map = {
            "md": "md",
            "html": "html",
            "stix": "json",
            "timesketch-csv": "csv",
            "timesketch-jsonl": "jsonl",
        }
        persist = True
        filename: str | None = None
        case_root = (Path(self._descriptor.cases_dir).expanduser().resolve() / case_id)
        local_write_path: Path | None = None

        if output_path is not None:
            expanded = output_path.expanduser()
            probe = expanded if expanded.is_absolute() else (Path.cwd() / expanded)
            for parent in (probe, *probe.parents):
                if parent.is_symlink():
                    raise ExportError(f"Refusing to export through symlink path: {parent}")
            resolved = probe.resolve()
            if resolved == case_root or resolved.is_relative_to(case_root):
                rel = resolved.relative_to(case_root)
                if rel.parts[:1] != ("reports",) or len(rel.parts) != 2:
                    raise ExportError(
                        f"Exports inside a case directory must be directly under reports/: {rel}"
                    )
                persist = True
                filename = rel.name
            else:
                if resolved.name.lower() in {"vault.enc", "pivot.yaml"}:
                    raise ExportError(
                        f"Refusing to overwrite protected configuration/secret file: {resolved}"
                    )
                persist = False
                filename = resolved.name
                local_write_path = resolved
        else:
            filename = f"export_{fmt.replace('-', '_')}_{case_id}.{ext_map[fmt]}"

        _status, data = self.request_json(
            "POST",
            f"/api/v1/cases/{case_id}/exports",
            json_body={
                "format": fmt,
                "filename": filename,
                "title": title,
                "defang_iocs": defang_iocs,
                "strict_citations": strict_citations,
                "persist_to_reports": persist,
            },
        )
        result = dict(data)
        if not persist and local_write_path is not None:
            content = result.get("content")
            if not isinstance(content, str):
                raise ExportError("Daemon did not return inline export content.")
            atomic_write_bytes(local_write_path, content.encode("utf-8"))
            result["output_path"] = str(local_write_path)
            result["relpath"] = None
        else:
            relpath = result.get("relpath")
            result["output_path"] = (
                str(case_root / relpath)
                if relpath
                else str(case_root / "reports" / str(filename))
            )
        return result
