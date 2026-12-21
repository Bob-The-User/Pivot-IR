"""Shared outbound SSRF URL validation, connect-time IP pinning, and bounded HTTP helpers."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import typing
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any, Final
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

from pivot_ir.core.errors import PivotIRError

CGNAT_NET: Final[ipaddress.IPv4Network] = ipaddress.IPv4Network("100.64.0.0/10")
_CTRL_URL_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_REDIRECT_STATUSES: Final[frozenset[int]] = frozenset({301, 302, 303, 307, 308})
_SENSITIVE_REDIRECT_HEADERS: Final[frozenset[str]] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-apikey",
        "api-key",
        "apikey",
        "key",
        "auth-key",
    }
)
_DEFAULT_CHUNK_BYTES: Final[int] = 65536

IPResolver = Callable[[str, int], Sequence[str]]


def _default_resolve_ips(
    host: str,
    port: int,
    *,
    error_cls: type[PivotIRError] = PivotIRError,
) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise error_cls(f"DNS resolution failed for {host!r}:{port}: {exc}") from exc
    ips: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        addr = sockaddr[0]
        if isinstance(addr, str) and addr not in ips:
            ips.append(addr)
    return ips


def _normalize_host(host: str) -> str:
    return host.strip().strip("[]").lower().rstrip(".")


def _effective_port(scheme: str, port: int | None) -> int:
    if port is not None:
        return port
    return 443 if scheme == "https" else 80


def _is_local_allowed(
    host: str,
    port: int,
    *,
    allow_local: bool,
    allow_local_target: tuple[str, int] | None,
) -> bool:
    if not allow_local:
        return False
    if allow_local_target is None:
        return True
    target_host, target_port = allow_local_target
    return (_normalize_host(host), port) == (_normalize_host(target_host), target_port)


def unwrap_ip_candidates(
    parsed: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Return `parsed` plus any embedded IPv4 addresses (mapped, 6to4, Teredo)."""
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [parsed]
    if isinstance(parsed, ipaddress.IPv6Address):
        if parsed.ipv4_mapped is not None:
            candidates.append(parsed.ipv4_mapped)
        if parsed.sixtofour is not None:
            candidates.append(parsed.sixtofour)
        if parsed.teredo is not None:
            server_ip, client_ip = parsed.teredo
            candidates.append(server_ip)
            candidates.append(client_ip)
    return candidates


def validate_resolved_ip(
    raw_ip: str,
    *,
    host: str,
    allow_local: bool,
    error_cls: type[PivotIRError] = PivotIRError,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate a single resolved IP (including IPv6-embedded IPv4 variants) against SSRF rules."""
    try:
        parsed = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise error_cls(f"Invalid resolved IP {raw_ip!r} for host {host!r}.") from exc

    candidates = unwrap_ip_candidates(parsed)
    for candidate in candidates:
        # Unconditionally blocked even when allow_local=True.
        if (
            candidate.is_link_local
            or candidate.is_multicast
            or candidate.is_unspecified
            or candidate.is_reserved
        ):
            raise error_cls(
                f"Outbound target {host!r} resolved to prohibited IP {candidate}."
            )
        if not allow_local:
            if candidate.is_loopback or candidate.is_private:
                raise error_cls(
                    f"Outbound target {host!r} resolved to private/loopback IP {candidate} "
                    "(set is_local=True only for explicitly configured local services)."
                )
            if isinstance(candidate, ipaddress.IPv4Address) and candidate in CGNAT_NET:
                raise error_cls(
                    f"Outbound target {host!r} resolved to CGNAT IP {candidate}."
                )

    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def validate_outbound_url(
    url: str,
    *,
    allow_local: bool = False,
    allow_local_target: tuple[str, int] | None = None,
    resolver: IPResolver | None = None,
    error_cls: type[PivotIRError] = PivotIRError,
) -> str:
    """Validate an outbound HTTP(S) endpoint URL against SSRF and metadata-IP attacks."""
    if not url or _CTRL_URL_RE.search(url) is not None:
        raise error_cls(f"Invalid outbound URL: {url!r}")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise error_cls(f"Invalid outbound URL {url!r}: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise error_cls(
            f"Unsupported URL scheme {parts.scheme!r} for outbound endpoint; expected http/https."
        )
    if parts.username is not None or parts.password is not None:
        raise error_cls("Embedded credentials in outbound endpoint URLs are prohibited.")
    host = parts.hostname
    if not host:
        raise error_cls(f"Outbound endpoint URL missing hostname: {url!r}")

    try:
        port = _effective_port(scheme, parts.port)
    except ValueError as exc:
        raise error_cls(f"Invalid port in outbound URL {url!r}: {exc}") from exc

    effective_allow_local = _is_local_allowed(
        host,
        port,
        allow_local=allow_local,
        allow_local_target=allow_local_target,
    )

    resolved_ips = (
        list(resolver(host, port))
        if resolver is not None
        else _default_resolve_ips(host, port, error_cls=error_cls)
    )
    if not resolved_ips:
        raise error_cls(f"DNS resolution returned no addresses for {host!r}.")
    for raw_ip in resolved_ips:
        validate_resolved_ip(
            raw_ip,
            host=host,
            allow_local=effective_allow_local,
            error_cls=error_cls,
        )
    return url


class SSRFGuardedNetworkBackend(httpcore.NetworkBackend):
    """`httpcore.NetworkBackend` enforcing connect-time IP pinning against DNS rebinding."""

    def __init__(
        self,
        *,
        allow_local: bool = False,
        allow_local_target: tuple[str, int] | None = None,
        resolver: IPResolver | None = None,
        inner: httpcore.NetworkBackend | None = None,
        error_cls: type[PivotIRError] = PivotIRError,
    ) -> None:
        self._allow_local = allow_local
        self._allow_local_target = allow_local_target
        self._resolver = resolver
        self._inner = inner or httpcore.SyncBackend()
        self._error_cls = error_cls

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.NetworkStream:
        """Resolve, validate against SSRF ranges, and connect directly to the pinned IP."""
        effective_allow_local = _is_local_allowed(
            host,
            port,
            allow_local=self._allow_local,
            allow_local_target=self._allow_local_target,
        )
        resolved_ips = (
            list(self._resolver(host, port))
            if self._resolver is not None
            else _default_resolve_ips(host, port, error_cls=self._error_cls)
        )
        if not resolved_ips:
            raise self._error_cls(f"DNS resolution returned no addresses for {host!r}.")
        validated_ips = [
            validate_resolved_ip(
                raw_ip,
                host=host,
                allow_local=effective_allow_local,
                error_cls=self._error_cls,
            )
            for raw_ip in resolved_ips
        ]
        # Connect directly to the first validated IP literal (preserving TLS SNI separately).
        pinned_ip = str(validated_ips[0])
        return self._inner.connect_tcp(
            pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.NetworkStream:
        """Block Unix domain sockets for outbound HTTP clients."""
        raise self._error_cls("Unix domain socket connections are prohibited for outbound calls.")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class _CoreResponseStream(httpx.SyncByteStream):
    def __init__(self, core_response: httpcore.Response) -> None:
        self._core_response = core_response

    def __iter__(self) -> Iterator[bytes]:
        yield from self._core_response.iter_stream()

    def close(self) -> None:
        self._core_response.close()


class SSRFGuardedTransport(httpx.BaseTransport):
    """`httpx.BaseTransport` backed by `SSRFGuardedNetworkBackend`."""

    def __init__(
        self,
        *,
        allow_local: bool = False,
        allow_local_target: tuple[str, int] | None = None,
        resolver: IPResolver | None = None,
        ssl_context: ssl.SSLContext | None = None,
        error_cls: type[PivotIRError] = PivotIRError,
    ) -> None:
        backend = SSRFGuardedNetworkBackend(
            allow_local=allow_local,
            allow_local_target=allow_local_target,
            resolver=resolver,
            error_cls=error_cls,
        )
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context or httpx.create_ssl_context(),
            network_backend=backend,
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        core_req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        core_resp = self._pool.handle_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_CoreResponseStream(core_resp),
            extensions=core_resp.extensions,
            request=request,
        )

    def close(self) -> None:
        self._pool.close()


def build_ssrf_guarded_client(
    *,
    allow_local: bool = False,
    allow_local_target: tuple[str, int] | None = None,
    timeout_seconds: float = 30.0,
    transport: httpx.BaseTransport | None = None,
    resolver: IPResolver | None = None,
    error_cls: type[PivotIRError] = PivotIRError,
) -> httpx.Client:
    """Build an `httpx.Client` with SSRF pinning and `follow_redirects=False`."""
    active_transport = transport or SSRFGuardedTransport(
        allow_local=allow_local,
        allow_local_target=allow_local_target,
        resolver=resolver,
        error_cls=error_cls,
    )
    return httpx.Client(
        transport=active_transport,
        timeout=timeout_seconds,
        follow_redirects=False,
    )


def read_bounded_response(
    response: httpx.Response,
    *,
    max_bytes: int,
    error_cls: type[PivotIRError] = PivotIRError,
) -> bytes:
    """Read an HTTP response body in chunks, raising `error_cls` if it exceeds `max_bytes`."""
    if max_bytes <= 0:
        raise error_cls("max_bytes must be > 0.")
    buf = bytearray()
    for chunk in response.iter_bytes(chunk_size=_DEFAULT_CHUNK_BYTES):
        if len(buf) + len(chunk) > max_bytes:
            raise error_cls(
                f"Outbound HTTP response exceeded max_bytes limit ({max_bytes} bytes)."
            )
        buf.extend(chunk)
    return bytes(buf)


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = _normalize_host(parts.hostname or "")
    port = _effective_port(scheme, parts.port)
    return (scheme, host, port)


def fetch_with_validated_redirects(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    max_redirects: int = 0,
    max_bytes: int = 5 * 1024 * 1024,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, Any] | None = None,
    json_body: Any = None,
    content: bytes | str | None = None,
    resolver: IPResolver | None = None,
    allow_local: bool = False,
    allow_local_target: tuple[str, int] | None = None,
    error_cls: type[PivotIRError] = PivotIRError,
) -> tuple[httpx.Response, bytes]:
    """Execute an SSRF-validated HTTP request with opt-in per-hop redirect validation."""
    if max_redirects < 0:
        raise error_cls("max_redirects must be >= 0.")

    current_method = method.upper()
    current_url = validate_outbound_url(
        url,
        allow_local=allow_local,
        allow_local_target=allow_local_target,
        resolver=resolver,
        error_cls=error_cls,
    )
    current_headers = dict(headers or {})
    current_params = params
    current_json = json_body
    current_content = content

    hops = 0
    while True:
        current_origin = _origin_tuple(current_url)
        try:
            with client.stream(
                current_method,
                current_url,
                headers=current_headers,
                params=current_params,
                json=current_json,
                content=current_content,
            ) as response:
                if response.status_code in _REDIRECT_STATUSES:
                    if hops >= max_redirects:
                        raise error_cls(
                            f"HTTP redirect ({response.status_code}) rejected "
                            f"(max_redirects={max_redirects})."
                        )
                    location = response.headers.get("location")
                    if not location:
                        raise error_cls(
                            f"HTTP redirect ({response.status_code}) missing Location header."
                        )
                    next_url = urljoin(current_url, location)
                    # Never allow redirects to local/private targets.
                    validate_outbound_url(
                        next_url,
                        allow_local=False,
                        allow_local_target=None,
                        resolver=resolver,
                        error_cls=error_cls,
                    )
                    next_origin = _origin_tuple(next_url)
                    if next_origin != current_origin:
                        if max_redirects > 0 and next_origin[0] != "https":
                            raise error_cls(
                                f"Cross-origin redirect to non-HTTPS URL rejected: {next_url!r}"
                            )
                        current_headers = {
                            k: v
                            for k, v in current_headers.items()
                            if k.lower() not in _SENSITIVE_REDIRECT_HEADERS
                        }
                    if response.status_code == 303 or (
                        response.status_code in {301, 302}
                        and current_method not in {"GET", "HEAD"}
                    ):
                        current_method = "GET"
                        current_json = None
                        current_content = None
                        current_headers = {
                            k: v
                            for k, v in current_headers.items()
                            if k.lower() not in {"content-type", "content-length"}
                        }
                    current_url = next_url
                    current_params = None
                    hops += 1
                    continue

                if response.is_redirect or 300 <= response.status_code < 400:
                    raise error_cls(f"Unsupported HTTP redirect ({response.status_code}) rejected.")

                body = read_bounded_response(response, max_bytes=max_bytes, error_cls=error_cls)
                return response, body
        except httpx.HTTPError as exc:
            raise error_cls(f"Outbound HTTP request failed for {current_url!r}: {exc}") from exc
