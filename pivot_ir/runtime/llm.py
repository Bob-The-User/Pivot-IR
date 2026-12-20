"""Model-agnostic SSRF-guarded `LLMRouter` and provider adapters."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import typing
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any, Final, Literal, Protocol, runtime_checkable
from urllib.parse import quote, urlsplit

import httpcore
import httpx
from pydantic import Field

from pivot_ir.core.audit import load_case_manifest
from pivot_ir.core.case_manager import CaseHandle
from pivot_ir.core.config import GlobalConfig, LLMProviderConfig
from pivot_ir.core.errors import LLMError
from pivot_ir.core.models import RiskTier, StrictModel
from pivot_ir.core.protocols import SecretStore
from pivot_ir.core.secrets import get_secret_store
from pivot_ir.policy.engine import PolicyEngine, PolicyRequest
from pivot_ir.runtime.sanitizer import ReversibleSanitizer

_CGNAT_NET: Final[ipaddress.IPv4Network] = ipaddress.IPv4Network("100.64.0.0/10")
_CTRL_URL_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")

IPResolver = Callable[[str, int], Sequence[str]]


def _default_resolve_ips(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise LLMError(f"DNS resolution failed for {host!r}:{port}: {exc}") from exc
    ips: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        addr = sockaddr[0]
        if isinstance(addr, str) and addr not in ips:
            ips.append(addr)
    return ips


def _validate_resolved_ip(
    raw_ip: str,
    *,
    host: str,
    allow_local: bool,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        parsed = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise LLMError(f"Invalid resolved IP {raw_ip!r} for host {host!r}.") from exc

    effective: ipaddress.IPv4Address | ipaddress.IPv6Address = parsed
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        effective = parsed.ipv4_mapped

    # Always blocked even when allow_local=True (cloud metadata, link-local, multicast, etc.).
    if (
        effective.is_link_local
        or effective.is_multicast
        or effective.is_unspecified
        or effective.is_reserved
    ):
        raise LLMError(
            f"Outbound LLM target {host!r} resolved to prohibited IP {effective}."
        )

    if not allow_local:
        if effective.is_loopback or effective.is_private:
            raise LLMError(
                f"Outbound LLM target {host!r} resolved to private/loopback IP {effective} "
                "(set is_local=True only for explicitly configured local models)."
            )
        if isinstance(effective, ipaddress.IPv4Address) and effective in _CGNAT_NET:
            raise LLMError(
                f"Outbound LLM target {host!r} resolved to CGNAT IP {effective}."
            )
    return effective


def validate_outbound_url(
    url: str,
    *,
    allow_local: bool = False,
    resolver: IPResolver | None = None,
) -> str:
    """Validate an outbound LLM endpoint URL against SSRF and metadata-IP attacks."""
    if not url or _CTRL_URL_RE.search(url) is not None:
        raise LLMError(f"Invalid outbound LLM URL: {url!r}")
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"}:
        raise LLMError(
            f"Unsupported URL scheme {parts.scheme!r} for LLM endpoint; expected http/https."
        )
    if parts.username is not None or parts.password is not None:
        raise LLMError("Embedded credentials in LLM endpoint URLs are prohibited.")
    host = parts.hostname
    if not host:
        raise LLMError(f"LLM endpoint URL missing hostname: {url!r}")

    port = parts.port
    if port is None:
        port = 443 if parts.scheme == "https" else 80

    active_resolver = resolver or _default_resolve_ips
    resolved_ips = list(active_resolver(host, port))
    if not resolved_ips:
        raise LLMError(f"DNS resolution returned no addresses for {host!r}.")
    for raw_ip in resolved_ips:
        _validate_resolved_ip(raw_ip, host=host, allow_local=allow_local)
    return url


class SSRFGuardedNetworkBackend(httpcore.NetworkBackend):
    """`httpcore.NetworkBackend` enforcing connect-time IP pinning against DNS rebinding."""

    def __init__(
        self,
        *,
        allow_local: bool = False,
        resolver: IPResolver | None = None,
        inner: httpcore.NetworkBackend | None = None,
    ) -> None:
        self._allow_local = allow_local
        self._resolver = resolver or _default_resolve_ips
        self._inner = inner or httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[typing.Any] | None = None,
    ) -> httpcore.NetworkStream:
        """Resolve, validate against SSRF ranges, and connect directly to the pinned IP."""
        resolved_ips = list(self._resolver(host, port))
        if not resolved_ips:
            raise LLMError(f"DNS resolution returned no addresses for {host!r}.")
        validated_ips = [
            _validate_resolved_ip(raw_ip, host=host, allow_local=self._allow_local)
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
        """Block Unix domain sockets for outbound LLM clients."""
        raise LLMError("Unix domain socket connections are prohibited for outbound LLM calls.")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class _CoreResponseStream(httpx.SyncByteStream):
    def __init__(self, core_response: httpcore.Response) -> None:
        self._core_response = core_response

    def __iter__(self) -> Iterator[bytes]:
        yield from self._core_response.iter_stream()

    def close(self) -> None:
        self._core_response.close()


class _SSRFGuardedTransport(httpx.BaseTransport):
    def __init__(
        self,
        *,
        allow_local: bool = False,
        resolver: IPResolver | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        backend = SSRFGuardedNetworkBackend(allow_local=allow_local, resolver=resolver)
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


def _build_http_client(
    profile: LLMProviderConfig,
    *,
    transport: httpx.BaseTransport | None = None,
    resolver: IPResolver | None = None,
) -> httpx.Client:
    active_transport = transport or _SSRFGuardedTransport(
        allow_local=bool(profile.is_local),
        resolver=resolver,
    )
    return httpx.Client(
        transport=active_transport,
        timeout=profile.timeout_seconds,
        follow_redirects=False,
    )


def _check_response_status(resp: httpx.Response, provider: str) -> None:
    if resp.is_redirect or 300 <= resp.status_code < 400:
        raise LLMError(
            f"HTTP redirect ({resp.status_code}) rejected for {provider} LLM endpoint."
        )
    if resp.status_code >= 400:
        snippet = resp.text[:300]
        raise LLMError(
            f"{provider} LLM request failed with HTTP {resp.status_code}: {snippet}"
        )


def _parse_json_object(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        if not raw.strip():
            return {}
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise LLMError(f"Malformed JSON tool arguments from LLM: {exc}") from exc
        if isinstance(parsed, dict):
            return parsed
    raise LLMError(f"Expected JSON object for tool call arguments, got {type(raw).__name__}.")


class LLMToolCall(StrictModel):
    """Normalized tool invocation emitted by an LLM provider."""

    id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class LLMMessage(StrictModel):
    """Provider-agnostic chat message."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[LLMToolCall] = Field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None


class LLMToolSpec(StrictModel):
    """Provider-agnostic JSON-Schema tool declaration."""

    name: str
    description: str
    parameters: dict[str, Any] = Field(default_factory=dict)


class LLMResponse(StrictModel):
    """Normalized completion response with reproducibility and usage metadata."""

    content: str = ""
    tool_calls: list[LLMToolCall] = Field(default_factory=list)
    model_id: str
    provider: str
    finish_reason: str = "stop"
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    temperature: float | None = None
    seed: int | None = None


@runtime_checkable
class LLMProvider(Protocol):
    """Protocol implemented by every model-agnostic LLM adapter."""

    def complete(
        self,
        profile: LLMProviderConfig,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolSpec] = (),
        api_key: str | None = None,
        on_text_delta: Callable[[str], None] | None = None,
        stream: bool = False,
    ) -> LLMResponse:
        """Execute a completion request against the backing provider."""
        ...


class OpenAICompatibleAdapter:
    """Adapter for OpenAI-compatible `/chat/completions` endpoints."""

    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        resolver: IPResolver | None = None,
    ) -> None:
        self._transport = transport
        self._resolver = resolver

    def complete(
        self,
        profile: LLMProviderConfig,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolSpec] = (),
        api_key: str | None = None,
        on_text_delta: Callable[[str], None] | None = None,
        stream: bool = False,
    ) -> LLMResponse:
        base = profile.base_url.rstrip("/")
        url = f"{base}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        payload_messages: list[dict[str, Any]] = []
        for msg in messages:
            if msg.role == "tool":
                payload_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": msg.tool_call_id or "",
                        "content": msg.content,
                    }
                )
            elif msg.role == "assistant" and msg.tool_calls:
                payload_messages.append(
                    {
                        "role": "assistant",
                        "content": msg.content or None,
                        "tool_calls": [
                            {
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": json.dumps(tc.arguments),
                                },
                            }
                            for tc in msg.tool_calls
                        ],
                    }
                )
            else:
                payload_messages.append({"role": msg.role, "content": msg.content})

        body: dict[str, Any] = {
            "model": profile.model,
            "messages": payload_messages,
            "temperature": profile.temperature,
            "max_tokens": profile.max_tokens,
            "stream": stream,
        }
        if profile.seed is not None:
            body["seed"] = profile.seed
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    },
                }
                for t in tools
            ]

        with _build_http_client(
            profile,
            transport=self._transport,
            resolver=self._resolver,
        ) as client:
            if stream:
                return self._stream_request(client, url, headers, body, profile, on_text_delta)
            try:
                resp = client.post(url, headers=headers, json=body)
            except httpx.HTTPError as exc:
                raise LLMError(f"OpenAI-compatible request error: {exc}") from exc
            _check_response_status(resp, "openai_compatible")
            data = resp.json()

        choices = data.get("choices") or []
        if not choices:
            raise LLMError("OpenAI-compatible response contained no choices.")
        choice = choices[0]
        msg_obj = choice.get("message") or {}
        content = str(msg_obj.get("content") or "")
        tool_calls: list[LLMToolCall] = []
        for idx, raw_tc in enumerate(msg_obj.get("tool_calls") or []):
            fn = raw_tc.get("function") or {}
            tool_calls.append(
                LLMToolCall(
                    id=str(raw_tc.get("id") or f"call_{idx}"),
                    name=str(fn.get("name") or ""),
                    arguments=_parse_json_object(fn.get("arguments") or "{}"),
                )
            )
        if content and on_text_delta is not None:
            on_text_delta(content)
        usage = data.get("usage") or {}
        prompt_t = int(usage.get("prompt_tokens") or 0)
        comp_t = int(usage.get("completion_tokens") or 0)
        total_t = int(usage.get("total_tokens") or (prompt_t + comp_t))
        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            model_id=str(data.get("model") or profile.model),
            provider=profile.provider,
            finish_reason=str(choice.get("finish_reason") or "stop"),
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=total_t,
            temperature=profile.temperature,
            seed=profile.seed,
        )

    def _stream_request(
        self,
        client: httpx.Client,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        profile: LLMProviderConfig,
        on_text_delta: Callable[[str], None] | None,
    ) -> LLMResponse:
        chunks: list[str] = []
        tc_acc: dict[int, dict[str, str]] = {}
        finish_reason = "stop"
        prompt_t = 0
        comp_t = 0
        total_t = 0
        model_id = profile.model
        try:
            with client.stream("POST", url, headers=headers, json=body) as resp:
                if resp.is_redirect or 300 <= resp.status_code < 400:
                    raise LLMError(
                        f"HTTP redirect ({resp.status_code}) rejected for "
                        "openai_compatible LLM endpoint."
                    )
                if resp.status_code >= 400:
                    resp.read()
                    raise LLMError(
                        f"openai_compatible stream failed with HTTP {resp.status_code}: "
                        f"{resp.text[:300]}"
                    )
                for line in resp.iter_lines():
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if not data_str or data_str == "[DONE]":
                        continue
                    event = json.loads(data_str)
                    if event.get("model"):
                        model_id = str(event["model"])
                    usage = event.get("usage")
                    if isinstance(usage, dict):
                        prompt_t = int(usage.get("prompt_tokens") or prompt_t)
                        comp_t = int(usage.get("completion_tokens") or comp_t)
                        total_t = int(usage.get("total_tokens") or (prompt_t + comp_t))
                    for choice in event.get("choices") or []:
                        if choice.get("finish_reason"):
                            finish_reason = str(choice["finish_reason"])
                        delta = choice.get("delta") or {}
                        text_delta = delta.get("content")
                        if text_delta:
                            s = str(text_delta)
                            chunks.append(s)
                            if on_text_delta is not None:
                                on_text_delta(s)
                        for raw_tc in delta.get("tool_calls") or []:
                            idx = int(raw_tc.get("index", 0))
                            slot = tc_acc.setdefault(
                                idx,
                                {"id": f"call_{idx}", "name": "", "args": ""},
                            )
                            if raw_tc.get("id"):
                                slot["id"] = str(raw_tc["id"])
                            fn = raw_tc.get("function") or {}
                            if fn.get("name"):
                                slot["name"] += str(fn["name"])
                            if fn.get("arguments"):
                                slot["args"] += str(fn["arguments"])
        except httpx.HTTPError as exc:
            raise LLMError(f"OpenAI-compatible stream error: {exc}") from exc

        tool_calls = [
            LLMToolCall(
                id=slot["id"],
                name=slot["name"],
                arguments=_parse_json_object(slot["args"] or "{}"),
            )
            for _idx, slot in sorted(tc_acc.items())
        ]
        return LLMResponse(
            content="".join(chunks),
            tool_calls=tool_calls,
            model_id=model_id,
            provider=profile.provider,
            finish_reason=finish_reason,
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=total_t or (prompt_t + comp_t),
            temperature=profile.temperature,
            seed=profile.seed,
        )


class AnthropicAdapter:
    """Adapter for Anthropic `/v1/messages` API."""

    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        resolver: IPResolver | None = None,
    ) -> None:
        self._transport = transport
        self._resolver = resolver

    def complete(
        self,
        profile: LLMProviderConfig,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolSpec] = (),
        api_key: str | None = None,
        on_text_delta: Callable[[str], None] | None = None,
        stream: bool = False,
    ) -> LLMResponse:
        base = profile.base_url.rstrip("/")
        url = f"{base}/v1/messages"
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "anthropic-version": "2023-06-01",
        }
        if api_key:
            headers["x-api-key"] = api_key

        system_parts: list[str] = []
        payload_messages: list[dict[str, Any]] = []
        for msg in messages:
            if msg.role == "system":
                system_parts.append(msg.content)
            elif msg.role == "tool":
                payload_messages.append(
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": msg.tool_call_id or "",
                                "content": msg.content,
                            }
                        ],
                    }
                )
            elif msg.role == "assistant" and msg.tool_calls:
                blocks: list[dict[str, Any]] = []
                if msg.content:
                    blocks.append({"type": "text", "text": msg.content})
                for tc in msg.tool_calls:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": tc.arguments,
                        }
                    )
                payload_messages.append({"role": "assistant", "content": blocks})
            else:
                payload_messages.append({"role": msg.role, "content": msg.content})

        body: dict[str, Any] = {
            "model": profile.model,
            "messages": payload_messages,
            "max_tokens": profile.max_tokens,
            "temperature": profile.temperature,
            "stream": stream,
        }
        if system_parts:
            body["system"] = "\n\n".join(system_parts)
        if tools:
            body["tools"] = [
                {
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters,
                }
                for t in tools
            ]

        with _build_http_client(
            profile,
            transport=self._transport,
            resolver=self._resolver,
        ) as client:
            if stream:
                return self._stream_request(client, url, headers, body, profile, on_text_delta)
            try:
                resp = client.post(url, headers=headers, json=body)
            except httpx.HTTPError as exc:
                raise LLMError(f"Anthropic request error: {exc}") from exc
            _check_response_status(resp, "anthropic")
            data = resp.json()

        texts: list[str] = []
        tool_calls: list[LLMToolCall] = []
        for block in data.get("content") or []:
            btype = block.get("type")
            if btype == "text":
                texts.append(str(block.get("text") or ""))
            elif btype == "tool_use":
                tool_calls.append(
                    LLMToolCall(
                        id=str(block.get("id") or ""),
                        name=str(block.get("name") or ""),
                        arguments=_parse_json_object(block.get("input") or {}),
                    )
                )
        content = "".join(texts)
        if content and on_text_delta is not None:
            on_text_delta(content)
        usage = data.get("usage") or {}
        prompt_t = int(usage.get("input_tokens") or 0)
        comp_t = int(usage.get("output_tokens") or 0)
        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            model_id=str(data.get("model") or profile.model),
            provider=profile.provider,
            finish_reason=str(data.get("stop_reason") or "stop"),
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=prompt_t + comp_t,
            temperature=profile.temperature,
            seed=profile.seed,
        )

    def _stream_request(
        self,
        client: httpx.Client,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        profile: LLMProviderConfig,
        on_text_delta: Callable[[str], None] | None,
    ) -> LLMResponse:
        texts: list[str] = []
        tc_acc: dict[int, dict[str, str]] = {}
        finish_reason = "stop"
        prompt_t = 0
        comp_t = 0
        try:
            with client.stream("POST", url, headers=headers, json=body) as resp:
                if resp.is_redirect or 300 <= resp.status_code < 400:
                    raise LLMError(
                        f"HTTP redirect ({resp.status_code}) rejected for anthropic LLM endpoint."
                    )
                if resp.status_code >= 400:
                    resp.read()
                    raise LLMError(
                        f"anthropic stream failed with HTTP {resp.status_code}: {resp.text[:300]}"
                    )
                for line in resp.iter_lines():
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if not data_str:
                        continue
                    event = json.loads(data_str)
                    etype = event.get("type")
                    if etype == "message_start":
                        usage = (event.get("message") or {}).get("usage") or {}
                        prompt_t = int(usage.get("input_tokens") or prompt_t)
                    elif etype == "content_block_start":
                        idx = int(event.get("index", 0))
                        block = event.get("content_block") or {}
                        if block.get("type") == "tool_use":
                            tc_acc[idx] = {
                                "id": str(block.get("id") or f"call_{idx}"),
                                "name": str(block.get("name") or ""),
                                "args": "",
                            }
                    elif etype == "content_block_delta":
                        idx = int(event.get("index", 0))
                        delta = event.get("delta") or {}
                        if delta.get("type") == "text_delta":
                            text_delta = str(delta.get("text") or "")
                            if text_delta:
                                texts.append(text_delta)
                                if on_text_delta is not None:
                                    on_text_delta(text_delta)
                        elif delta.get("type") == "input_json_delta" and idx in tc_acc:
                            tc_acc[idx]["args"] += str(delta.get("partial_json") or "")
                    elif etype == "message_delta":
                        delta = event.get("delta") or {}
                        if delta.get("stop_reason"):
                            finish_reason = str(delta["stop_reason"])
                        usage = event.get("usage") or {}
                        comp_t = int(usage.get("output_tokens") or comp_t)
        except httpx.HTTPError as exc:
            raise LLMError(f"Anthropic stream error: {exc}") from exc

        tool_calls = [
            LLMToolCall(
                id=slot["id"],
                name=slot["name"],
                arguments=_parse_json_object(slot["args"] or "{}"),
            )
            for _idx, slot in sorted(tc_acc.items())
        ]
        return LLMResponse(
            content="".join(texts),
            tool_calls=tool_calls,
            model_id=profile.model,
            provider=profile.provider,
            finish_reason=finish_reason,
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=prompt_t + comp_t,
            temperature=profile.temperature,
            seed=profile.seed,
        )


class GeminiAdapter:
    """Adapter for Gemini REST API using header-only `x-goog-api-key` authentication."""

    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        resolver: IPResolver | None = None,
    ) -> None:
        self._transport = transport
        self._resolver = resolver

    def complete(
        self,
        profile: LLMProviderConfig,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolSpec] = (),
        api_key: str | None = None,
        on_text_delta: Callable[[str], None] | None = None,
        stream: bool = False,
    ) -> LLMResponse:
        base = profile.base_url.rstrip("/")
        model_slug = quote(profile.model, safe="-_.")
        if stream:
            url = f"{base}/v1beta/models/{model_slug}:streamGenerateContent?alt=sse"
        else:
            url = f"{base}/v1beta/models/{model_slug}:generateContent"

        # API key MUST travel strictly via header — never query string!
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if api_key:
            headers["x-goog-api-key"] = api_key

        system_parts: list[str] = []
        contents: list[dict[str, Any]] = []
        for msg in messages:
            if msg.role == "system":
                system_parts.append(msg.content)
            elif msg.role == "tool":
                contents.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    "name": msg.name or msg.tool_call_id or "tool",
                                    "response": {"result": msg.content},
                                }
                            }
                        ],
                    }
                )
            elif msg.role == "assistant":
                parts: list[dict[str, Any]] = []
                if msg.content:
                    parts.append({"text": msg.content})
                for tc in msg.tool_calls:
                    parts.append({"functionCall": {"name": tc.name, "args": tc.arguments}})
                contents.append({"role": "model", "parts": parts})
            else:
                contents.append({"role": "user", "parts": [{"text": msg.content}]})

        body: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {
                "temperature": profile.temperature,
                "maxOutputTokens": profile.max_tokens,
            },
        }
        if profile.seed is not None:
            body["generationConfig"]["seed"] = profile.seed
        if system_parts:
            body["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}
        if tools:
            body["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters,
                        }
                        for t in tools
                    ]
                }
            ]

        with _build_http_client(
            profile,
            transport=self._transport,
            resolver=self._resolver,
        ) as client:
            if stream:
                return self._stream_request(client, url, headers, body, profile, on_text_delta)
            try:
                resp = client.post(url, headers=headers, json=body)
            except httpx.HTTPError as exc:
                raise LLMError(f"Gemini request error: {exc}") from exc
            _check_response_status(resp, "gemini")
            data = resp.json()

        texts, tool_calls, finish_reason = self._extract_candidate(data)
        content = "".join(texts)
        if content and on_text_delta is not None:
            on_text_delta(content)
        usage = data.get("usageMetadata") or {}
        prompt_t = int(usage.get("promptTokenCount") or 0)
        comp_t = int(usage.get("candidatesTokenCount") or 0)
        total_t = int(usage.get("totalTokenCount") or (prompt_t + comp_t))
        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            model_id=profile.model,
            provider=profile.provider,
            finish_reason=finish_reason,
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=total_t,
            temperature=profile.temperature,
            seed=profile.seed,
        )

    @staticmethod
    def _extract_candidate(data: Mapping[str, Any]) -> tuple[list[str], list[LLMToolCall], str]:
        candidates = data.get("candidates") or []
        if not candidates:
            return [], [], "stop"
        cand = candidates[0]
        texts: list[str] = []
        tool_calls: list[LLMToolCall] = []
        content_obj = cand.get("content") or {}
        for idx, part in enumerate(content_obj.get("parts") or []):
            if "text" in part:
                texts.append(str(part["text"]))
            elif "functionCall" in part:
                fc = part["functionCall"]
                tool_calls.append(
                    LLMToolCall(
                        id=str(fc.get("id") or f"call_{idx}"),
                        name=str(fc.get("name") or ""),
                        arguments=_parse_json_object(fc.get("args") or {}),
                    )
                )
        return texts, tool_calls, str(cand.get("finishReason") or "stop")

    def _stream_request(
        self,
        client: httpx.Client,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        profile: LLMProviderConfig,
        on_text_delta: Callable[[str], None] | None,
    ) -> LLMResponse:
        texts: list[str] = []
        tool_calls: list[LLMToolCall] = []
        finish_reason = "stop"
        prompt_t = 0
        comp_t = 0
        total_t = 0
        try:
            with client.stream("POST", url, headers=headers, json=body) as resp:
                if resp.is_redirect or 300 <= resp.status_code < 400:
                    raise LLMError(
                        f"HTTP redirect ({resp.status_code}) rejected for gemini LLM endpoint."
                    )
                if resp.status_code >= 400:
                    resp.read()
                    raise LLMError(
                        f"gemini stream failed with HTTP {resp.status_code}: {resp.text[:300]}"
                    )
                for line in resp.iter_lines():
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if not data_str:
                        continue
                    event = json.loads(data_str)
                    part_texts, part_tcs, fr = self._extract_candidate(event)
                    if fr:
                        finish_reason = fr
                    for t in part_texts:
                        texts.append(t)
                        if on_text_delta is not None:
                            on_text_delta(t)
                    tool_calls.extend(part_tcs)
                    usage = event.get("usageMetadata")
                    if isinstance(usage, dict):
                        prompt_t = int(usage.get("promptTokenCount") or prompt_t)
                        comp_t = int(usage.get("candidatesTokenCount") or comp_t)
                        total_t = int(usage.get("totalTokenCount") or (prompt_t + comp_t))
        except httpx.HTTPError as exc:
            raise LLMError(f"Gemini stream error: {exc}") from exc

        return LLMResponse(
            content="".join(texts),
            tool_calls=tool_calls,
            model_id=profile.model,
            provider=profile.provider,
            finish_reason=finish_reason,
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=total_t or (prompt_t + comp_t),
            temperature=profile.temperature,
            seed=profile.seed,
        )


class OllamaAdapter:
    """Adapter for local Ollama `/api/chat` endpoints with NDJSON streaming."""

    def __init__(
        self,
        *,
        transport: httpx.BaseTransport | None = None,
        resolver: IPResolver | None = None,
    ) -> None:
        self._transport = transport
        self._resolver = resolver

    def complete(
        self,
        profile: LLMProviderConfig,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolSpec] = (),
        api_key: str | None = None,
        on_text_delta: Callable[[str], None] | None = None,
        stream: bool = False,
    ) -> LLMResponse:
        _ = api_key
        base = (profile.base_url or "http://127.0.0.1:11434").rstrip("/")
        url = f"{base}/api/chat"
        payload_messages: list[dict[str, Any]] = []
        for msg in messages:
            item: dict[str, Any] = {"role": msg.role, "content": msg.content}
            if msg.tool_calls:
                item["tool_calls"] = [
                    {"function": {"name": tc.name, "arguments": tc.arguments}}
                    for tc in msg.tool_calls
                ]
            payload_messages.append(item)

        options: dict[str, Any] = {"temperature": profile.temperature}
        if profile.seed is not None:
            options["seed"] = profile.seed
        body: dict[str, Any] = {
            "model": profile.model,
            "messages": payload_messages,
            "options": options,
            "stream": stream,
        }
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    },
                }
                for t in tools
            ]

        with _build_http_client(
            profile,
            transport=self._transport,
            resolver=self._resolver,
        ) as client:
            if stream:
                return self._stream_request(client, url, body, profile, on_text_delta)
            try:
                resp = client.post(url, json=body)
            except httpx.HTTPError as exc:
                raise LLMError(f"Ollama request error: {exc}") from exc
            _check_response_status(resp, "ollama")
            data = resp.json()

        msg_obj = data.get("message") or {}
        content = str(msg_obj.get("content") or "")
        tool_calls = [
            LLMToolCall(
                id=f"call_{idx}",
                name=str((tc.get("function") or {}).get("name") or ""),
                arguments=_parse_json_object((tc.get("function") or {}).get("arguments") or {}),
            )
            for idx, tc in enumerate(msg_obj.get("tool_calls") or [])
        ]
        if content and on_text_delta is not None:
            on_text_delta(content)
        prompt_t = int(data.get("prompt_eval_count") or 0)
        comp_t = int(data.get("eval_count") or 0)
        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            model_id=str(data.get("model") or profile.model),
            provider=profile.provider,
            finish_reason=str(data.get("done_reason") or "stop"),
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=prompt_t + comp_t,
            temperature=profile.temperature,
            seed=profile.seed,
        )

    def _stream_request(
        self,
        client: httpx.Client,
        url: str,
        body: dict[str, Any],
        profile: LLMProviderConfig,
        on_text_delta: Callable[[str], None] | None,
    ) -> LLMResponse:
        chunks: list[str] = []
        tool_calls: list[LLMToolCall] = []
        prompt_t = 0
        comp_t = 0
        finish_reason = "stop"
        try:
            with client.stream("POST", url, json=body) as resp:
                if resp.is_redirect or 300 <= resp.status_code < 400:
                    raise LLMError(
                        f"HTTP redirect ({resp.status_code}) rejected for ollama LLM endpoint."
                    )
                if resp.status_code >= 400:
                    resp.read()
                    raise LLMError(
                        f"ollama stream failed with HTTP {resp.status_code}: {resp.text[:300]}"
                    )
                for line in resp.iter_lines():
                    stripped = line.strip()
                    if not stripped:
                        continue
                    data = json.loads(stripped)
                    msg_obj = data.get("message") or {}
                    delta_text = msg_obj.get("content")
                    if delta_text:
                        s = str(delta_text)
                        chunks.append(s)
                        if on_text_delta is not None:
                            on_text_delta(s)
                    for idx, tc in enumerate(msg_obj.get("tool_calls") or []):
                        fn = tc.get("function") or {}
                        tool_calls.append(
                            LLMToolCall(
                                id=f"call_{idx}",
                                name=str(fn.get("name") or ""),
                                arguments=_parse_json_object(fn.get("arguments") or {}),
                            )
                        )
                    if data.get("done"):
                        prompt_t = int(data.get("prompt_eval_count") or prompt_t)
                        comp_t = int(data.get("eval_count") or comp_t)
                        finish_reason = str(data.get("done_reason") or "stop")
        except httpx.HTTPError as exc:
            raise LLMError(f"Ollama stream error: {exc}") from exc

        return LLMResponse(
            content="".join(chunks),
            tool_calls=tool_calls,
            model_id=profile.model,
            provider=profile.provider,
            finish_reason=finish_reason,
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=prompt_t + comp_t,
            temperature=profile.temperature,
            seed=profile.seed,
        )


ScriptedStep = LLMResponse | Callable[..., LLMResponse]


class MockLLMAdapter:
    """Deterministic scripted adapter recording exact outbound requests for leak tests."""

    def __init__(
        self,
        responses: Sequence[ScriptedStep] = (),
        *,
        stream_chunks: Sequence[Sequence[str]] = (),
    ) -> None:
        self._responses: list[ScriptedStep] = list(responses)
        self._stream_chunks: list[list[str]] = [list(c) for c in stream_chunks]
        self._index: int = 0
        self.captured_requests: list[dict[str, Any]] = []

    def complete(
        self,
        profile: LLMProviderConfig,
        messages: Sequence[LLMMessage],
        *,
        tools: Sequence[LLMToolSpec] = (),
        api_key: str | None = None,
        on_text_delta: Callable[[str], None] | None = None,
        stream: bool = False,
    ) -> LLMResponse:
        turn_idx = self._index
        self.captured_requests.append(
            {
                "profile": profile.name,
                "provider": profile.provider,
                "model": profile.model,
                "messages": [m.model_dump(mode="json") for m in messages],
                "tools": [t.model_dump(mode="json") for t in tools],
                "has_api_key": api_key is not None,
                "stream": stream,
            }
        )
        if self._index >= len(self._responses):
            raise LLMError(f"MockLLMAdapter exhausted after {len(self._responses)} turn(s).")
        step = self._responses[self._index]
        self._index += 1
        if callable(step):
            resp = step(messages=messages, tools=tools, profile=profile)
        else:
            resp = step

        if on_text_delta is not None:
            if turn_idx < len(self._stream_chunks):
                for chunk in self._stream_chunks[turn_idx]:
                    on_text_delta(chunk)
            elif resp.content:
                on_text_delta(resp.content)
        return resp


class LLMRouter:
    """Policy-gated, SSRF-guarded, sanitizing router for multi-provider LLM calls."""

    def __init__(
        self,
        config: GlobalConfig,
        *,
        policy_engine: PolicyEngine | None = None,
        secret_store: SecretStore | None = None,
        adapters: Mapping[str, LLMProvider] | None = None,
        transport: httpx.BaseTransport | None = None,
        resolver: IPResolver | None = None,
    ) -> None:
        self._config = config
        self._policy = policy_engine or PolicyEngine()
        self._secret_store = secret_store
        self._adapters: dict[str, LLMProvider] = {
            "openai_compatible": OpenAICompatibleAdapter(transport=transport, resolver=resolver),
            "anthropic": AnthropicAdapter(transport=transport, resolver=resolver),
            "gemini": GeminiAdapter(transport=transport, resolver=resolver),
            "ollama": OllamaAdapter(transport=transport, resolver=resolver),
            "mock": MockLLMAdapter(),
        }
        if adapters:
            self._adapters.update(adapters)

    def resolve_profile(
        self,
        *,
        role: str,
        override_profile: str | None = None,
        agent_profile: str | None = None,
    ) -> LLMProviderConfig:
        """Resolve effective `LLMProviderConfig` using precedence rules."""
        candidates = (
            override_profile,
            self._config.llm.role_profiles.get(role),
            agent_profile,
            self._config.llm.default_profile,
        )
        for name in candidates:
            if name and name in self._config.llm.profiles:
                return self._config.llm.profiles[name]
        raise LLMError(
            f"No configured LLM profile found for role={role!r} "
            f"(override={override_profile!r}, agent_profile={agent_profile!r}, "
            f"default={self._config.llm.default_profile!r})."
        )

    def _get_secret(self, key_name: str) -> str:
        store = self._secret_store or get_secret_store(self._config)
        val = store.get_secret(key_name)
        if not val:
            raise LLMError(
                f"Required LLM API key secret {key_name!r} was not found in SecretStore."
            )
        return val

    def complete(
        self,
        handle: CaseHandle,
        messages: Sequence[LLMMessage],
        *,
        role: str,
        tools: Sequence[LLMToolSpec] = (),
        override_profile: str | None = None,
        agent_profile: str | None = None,
        sanitizer: ReversibleSanitizer | None = None,
        force_sanitize: bool = False,
        uploads_raw_artifact: bool = False,
        agent_run_id: str | None = None,
        actor_id: str = "agent",
        stream: bool = False,
        on_text_delta: Callable[[str], None] | None = None,
    ) -> LLMResponse:
        """Execute all 7 deterministic security/routing gates and return a normalized response."""
        # Gate 1: Resolve profile
        profile = self.resolve_profile(
            role=role,
            override_profile=override_profile,
            agent_profile=agent_profile,
        )
        is_local = bool(profile.is_local)
        tool_name = f"llm__{profile.provider}__{profile.model}"

        # Gate 2: Policy enforcement BEFORE any network or secret lookup
        self._policy.enforce(
            handle,
            PolicyRequest(
                tool_name=tool_name,
                risk_tier=RiskTier.LOCAL_READ if is_local else RiskTier.EXTERNAL_OSINT,
                is_cloud_llm=not is_local,
                uploads_raw_artifact=uploads_raw_artifact,
                agent_run_id=agent_run_id,
                actor_id=actor_id,
            ),
        )

        # Gate 3: SSRF URL validation (skip only for in-memory mock)
        if profile.provider != "mock":
            validate_outbound_url(profile.base_url, allow_local=is_local)

        # Gate 4: Load API key strictly at call time from SecretStore
        api_key: str | None = None
        if profile.api_key_secret:
            api_key = self._get_secret(profile.api_key_secret)

        # Gate 5: Outbound reversible sanitization
        should_sanitize = sanitizer is not None and (
            force_sanitize or (handle.case.sanitization_enabled and not is_local)
        )
        outbound_messages: list[LLMMessage] = []
        if should_sanitize and sanitizer is not None:
            for msg in messages:
                san_tcs = [
                    LLMToolCall(
                        id=tc.id,
                        name=tc.name,
                        arguments=sanitizer.sanitize_object(tc.arguments),
                    )
                    for tc in msg.tool_calls
                ]
                outbound_messages.append(
                    msg.model_copy(
                        update={
                            "content": sanitizer.sanitize_text(msg.content),
                            "tool_calls": san_tcs,
                        }
                    )
                )
        else:
            outbound_messages = list(messages)

        adapter = self._adapters.get(profile.provider)
        if adapter is None:
            raise LLMError(f"No adapter registered for LLM provider {profile.provider!r}.")

        # Gate 6: Stream/receive response with sliding-window rehydration
        if should_sanitize and sanitizer is not None:
            rehydrator = sanitizer.new_stream_rehydrator()

            def _stream_cb(chunk: str) -> None:
                if on_text_delta is None:
                    return
                out = rehydrator.feed(chunk)
                if out:
                    on_text_delta(out)

            resp = adapter.complete(
                profile,
                outbound_messages,
                tools=tools,
                api_key=api_key,
                on_text_delta=_stream_cb if on_text_delta is not None else None,
                stream=stream,
            )
            if on_text_delta is not None:
                tail = rehydrator.flush()
                if tail:
                    on_text_delta(tail)
            resp = resp.model_copy(
                update={
                    "content": sanitizer.rehydrate_text(resp.content),
                    "tool_calls": [
                        tc.model_copy(
                            update={"arguments": sanitizer.rehydrate_object(tc.arguments)}
                        )
                        for tc in resp.tool_calls
                    ],
                }
            )
        else:
            resp = adapter.complete(
                profile,
                outbound_messages,
                tools=tools,
                api_key=api_key,
                on_text_delta=on_text_delta,
                stream=stream,
            )

        # Gate 7: Reproducibility audit entry (zero secrets or raw prompt/response bodies)
        handle.audit.append(
            handle.case.id,
            actor_id,
            "llm_turn_completed",
            tool_name=tool_name,
            risk_tier=RiskTier.LOCAL_READ if is_local else RiskTier.EXTERNAL_OSINT,
            payload={
                "agent_run_id": agent_run_id,
                "role": role,
                "provider": resp.provider,
                "model_id": resp.model_id,
                "is_local": is_local,
                "sanitized": should_sanitize,
                "temperature": resp.temperature,
                "seed": resp.seed,
                "prompt_tokens": resp.prompt_tokens,
                "completion_tokens": resp.completion_tokens,
                "total_tokens": resp.total_tokens,
                "finish_reason": resp.finish_reason,
            },
        )
        handle.manifest = load_case_manifest(handle.case_dir)
        return resp
