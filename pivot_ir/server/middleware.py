"""Pure ASGI Host/Origin DNS-rebinding, CSRF, security headers, and body-cap middleware."""

from __future__ import annotations

import json
from collections.abc import Iterable, MutableMapping
from typing import Any, Final
from urllib.parse import urlsplit

_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"127.0.0.1", "localhost", "::1"})
_MUTATING_METHODS: Final[frozenset[str]] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_DEFAULT_API_BODY_CAP: Final[int] = 2 * 1024 * 1024  # 2 MiB
_MULTIPART_OVERHEAD_BYTES: Final[int] = 1 * 1024 * 1024  # 1 MiB

DEFAULT_CSP_HEADER: Final[str] = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
    "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def _normalize_origin(raw: str) -> str:
    stripped = raw.strip()
    if not stripped or stripped == "*" or stripped.lower() == "null":
        raise ValueError(f"Wildcard or null Origin is forbidden: {raw!r}")
    parts = urlsplit(stripped)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"Invalid Origin URL: {raw!r}")
    hostname = parts.hostname.lower()
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    if parts.port is not None:
        return f"{scheme}://{hostname}:{parts.port}"
    return f"{scheme}://{hostname}"


def _format_host_for_header(host: str) -> str:
    clean = host.strip().lower()
    if ":" in clean and not clean.startswith("["):
        return f"[{clean}]"
    return clean


def compute_allowed_hosts_and_origins(
    bind_host: str,
    port: int,
    *,
    extra_hosts: Iterable[str] = (),
    extra_origins: Iterable[str] = (),
) -> tuple[frozenset[str], frozenset[str]]:
    """Build strict Host and Origin allowlists without wildcard entries."""
    clean_bind = bind_host.strip().lower()
    hosts: set[str] = set()

    if clean_bind in _LOOPBACK_HOSTS:
        for base in ("127.0.0.1", "localhost", "[::1]"):
            hosts.add(f"{base}:{port}")
            if port == 80:
                hosts.add(base)
    else:
        for base in ("127.0.0.1", "localhost"):
            hosts.add(f"{base}:{port}")
            if port == 80:
                hosts.add(base)
        if clean_bind != "0.0.0.0":  # noqa: S104
            formatted = _format_host_for_header(clean_bind)
            hosts.add(f"{formatted}:{port}")
            if port == 80:
                hosts.add(formatted)

    for extra_h in extra_hosts:
        h = extra_h.strip().lower()
        if not h or "*" in h:
            raise ValueError(f"Wildcard or empty Host entry is forbidden: {extra_h!r}")
        hosts.add(h)

    origins: set[str] = {f"http://{h}" for h in hosts}
    for extra_o in extra_origins:
        origins.add(_normalize_origin(extra_o))

    return frozenset(hosts), frozenset(origins)


def _is_upload_post(method: str, path: str) -> bool:
    if method != "POST":
        return False
    return path.endswith("/artifacts") or path.endswith("/imports")


class _BodyLimitExceededError(Exception):
    """Internal sentinel raised when streamed ASGI request bytes exceed the configured cap."""


class HostOriginSecurityMiddleware:
    """Pure ASGI middleware enforcing Host/Origin allowlists, CSRF guards, CSP, and body caps."""

    def __init__(
        self,
        app: Any,
        *,
        allowed_hosts: Iterable[str],
        allowed_origins: Iterable[str],
        max_upload_bytes: int = 512 * 1024 * 1024,
        max_api_body_bytes: int = _DEFAULT_API_BODY_CAP,
    ) -> None:
        self._app = app
        self._allowed_hosts = frozenset(h.strip().lower() for h in allowed_hosts if h.strip())
        self._allowed_origins = frozenset(
            _normalize_origin(o) for o in allowed_origins if o.strip()
        )
        self._max_upload_bytes = max(1024, max_upload_bytes)
        self._max_api_body_bytes = max(1024, max_api_body_bytes)

    async def _send_json_error(self, send: Any, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"content-security-policy", DEFAULT_CSP_HEADER.encode("latin-1")),
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"no-referrer"),
            (b"cache-control", b"no-store"),
        ]
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def __call__(
        self,
        scope: MutableMapping[str, Any],
        receive: Any,
        send: Any,
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        raw_headers: list[tuple[bytes, bytes]] = list(scope.get("headers") or [])
        host_vals: list[str] = []
        origin_vals: list[str] = []
        sec_fetch_site: str | None = None
        content_length_raw: str | None = None

        for name_b, val_b in raw_headers:
            name = name_b.decode("latin-1").lower()
            val = val_b.decode("latin-1").strip()
            if name == "host":
                host_vals.append(val)
            elif name == "origin":
                origin_vals.append(val)
            elif name == "sec-fetch-site":
                sec_fetch_site = val.lower()
            elif name == "content-length":
                content_length_raw = val

        # 1. Exactly one Host header, strictly allowlisted (DNS rebinding guard)
        if len(host_vals) != 1:
            await self._send_json_error(send, 403, "Invalid Host header.")
            return
        if host_vals[0].lower() not in self._allowed_hosts:
            await self._send_json_error(send, 403, "Host not allowed.")
            return

        # 2. Origin allowlist (blocks null and cross-origin browsers)
        if len(origin_vals) > 1:
            await self._send_json_error(send, 403, "Multiple Origin headers not allowed.")
            return
        normalized_origin: str | None = None
        if len(origin_vals) == 1:
            try:
                normalized_origin = _normalize_origin(origin_vals[0])
            except ValueError:
                await self._send_json_error(send, 403, "Origin not allowed.")
                return
            if normalized_origin not in self._allowed_origins:
                await self._send_json_error(send, 403, "Origin not allowed.")
                return

        # 3. Sec-Fetch-Site CSRF guard on mutating methods
        method = str(scope.get("method") or "GET").upper()
        if (
            method in _MUTATING_METHODS
            and sec_fetch_site == "cross-site"
            and (normalized_origin is None or normalized_origin not in self._allowed_origins)
        ):
            await self._send_json_error(send, 403, "Cross-site request blocked.")
            return

        # 4. Pre-parse streaming ASGI request-body byte cap (DoS / tmp spool defense)
        path = str(scope.get("path") or "")
        is_api = path.startswith("/api/")
        cap_bytes = (
            self._max_upload_bytes + _MULTIPART_OVERHEAD_BYTES
            if _is_upload_post(method, path)
            else self._max_api_body_bytes
        )
        if is_api and content_length_raw is not None:
            try:
                declared_len = int(content_length_raw)
            except ValueError:
                await self._send_json_error(send, 400, "Invalid Content-Length header.")
                return
            if declared_len < 0:
                await self._send_json_error(send, 400, "Invalid Content-Length header.")
                return
            if declared_len > cap_bytes:
                await self._send_json_error(send, 413, "Request body exceeds size limit.")
                return

        bytes_seen = 0
        response_started = False

        async def _guarded_receive() -> dict[str, Any]:
            nonlocal bytes_seen
            message: dict[str, Any] = await receive()
            if is_api and message.get("type") == "http.request":
                chunk = message.get("body") or b""
                bytes_seen += len(chunk)
                if bytes_seen > cap_bytes:
                    raise _BodyLimitExceededError()
            return message

        async def _secured_send(message: MutableMapping[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
                headers = list(message.get("headers") or [])
                existing_names = {k.decode("latin-1").lower() for k, _ in headers}
                if "content-security-policy" not in existing_names:
                    headers.append(
                        (b"content-security-policy", DEFAULT_CSP_HEADER.encode("latin-1"))
                    )
                if "x-content-type-options" not in existing_names:
                    headers.append((b"x-content-type-options", b"nosniff"))
                if "x-frame-options" not in existing_names:
                    headers.append((b"x-frame-options", b"DENY"))
                if "referrer-policy" not in existing_names:
                    headers.append((b"referrer-policy", b"no-referrer"))
                if is_api and "cache-control" not in existing_names:
                    headers.append((b"cache-control", b"no-store"))
                message["headers"] = headers
            await send(message)

        try:
            await self._app(scope, _guarded_receive, _secured_send)
        except _BodyLimitExceededError:
            if not response_started:
                await self._send_json_error(send, 413, "Request body exceeds size limit.")
