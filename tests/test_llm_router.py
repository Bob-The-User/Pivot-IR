"""Tests for SSRF-guarded `LLMRouter`, DNS-rebinding guard, adapters, and TLP gates."""

from __future__ import annotations

import json

import httpx
import pytest

from pivot_ir.core.canonicalize import entity_case_id, global_entity_key
from pivot_ir.core.case_manager import CaseManager
from pivot_ir.core.config import GlobalConfig, LLMConfig, LLMProviderConfig
from pivot_ir.core.errors import LLMError, PolicyDeniedError
from pivot_ir.core.models import Entity, EntityVerdict, TLPLevel
from pivot_ir.runtime.llm import (
    AnthropicAdapter,
    GeminiAdapter,
    LLMMessage,
    LLMResponse,
    LLMRouter,
    MockLLMAdapter,
    OllamaAdapter,
    OpenAICompatibleAdapter,
    SSRFGuardedNetworkBackend,
    validate_outbound_url,
)
from pivot_ir.runtime.sanitizer import ReversibleSanitizer


class _InMemorySecretStore:
    def __init__(self) -> None:
        self._data: dict[str, str] = {}

    @property
    def backend_name(self) -> str:
        return "memory"

    def set_secret(self, name: str, value: str) -> None:
        self._data[name] = value

    def get_secret(self, name: str) -> str | None:
        return self._data.get(name)

    def delete_secret(self, name: str) -> bool:
        return self._data.pop(name, None) is not None

    def list_secrets(self) -> list[str]:
        return sorted(self._data)


def test_ssrf_validate_outbound_url_blocks_metadata_cgnat_and_private() -> None:
    """Block cloud metadata even when allow_local=True; block loopback/CGNAT when False."""
    # Metadata IPv4 & IPv4-mapped IPv6 & link-local IPv6 always blocked
    for url, ip in (
        ("http://169.254.169.254/latest/meta-data", "169.254.169.254"),
        ("http://[::ffff:169.254.169.254]/", "::ffff:169.254.169.254"),
        ("http://[fe80::1]/", "fe80::1"),
    ):
        with pytest.raises(LLMError):
            validate_outbound_url(url, allow_local=True, resolver=lambda _h, _p, x=ip: [x])

    # CGNAT and loopback blocked when allow_local=False
    with pytest.raises(LLMError):
        validate_outbound_url(
            "https://cgnat.example/api",
            allow_local=False,
            resolver=lambda _h, _p: ["100.64.0.1"],
        )
    with pytest.raises(LLMError):
        validate_outbound_url(
            "http://127.0.0.1:11434/api/chat",
            allow_local=False,
            resolver=lambda _h, _p: ["127.0.0.1"],
        )
    # Loopback allowed when allow_local=True (local Ollama/vLLM)
    assert (
        validate_outbound_url(
            "http://127.0.0.1:11434/api/chat",
            allow_local=True,
            resolver=lambda _h, _p: ["127.0.0.1"],
        )
        == "http://127.0.0.1:11434/api/chat"
    )

    # Embedded creds and file:// scheme blocked
    with pytest.raises(LLMError):
        validate_outbound_url(
            "http://user:pass@example.com/v1",
            resolver=lambda _h, _p: ["93.184.216.34"],
        )
    with pytest.raises(LLMError):
        validate_outbound_url("file:///etc/passwd", resolver=lambda _h, _p: ["93.184.216.34"])


def test_connect_time_dns_rebinding_guard_blocks_second_resolution() -> None:
    """Second resolution flipping to 127.0.0.1 is rejected right at connect_tcp()."""
    calls = {"n": 0}

    def _flip_resolver(_host: str, _port: int) -> list[str]:
        calls["n"] += 1
        return ["93.184.216.34"] if calls["n"] == 1 else ["127.0.0.1"]

    validate_outbound_url("https://rebind.example/v1", allow_local=False, resolver=_flip_resolver)
    backend = SSRFGuardedNetworkBackend(allow_local=False, resolver=_flip_resolver)
    with pytest.raises(LLMError, match="private/loopback"):
        backend.connect_tcp("rebind.example", 443)


def test_redirect_302_rejected_across_adapters() -> None:
    """HTTP 302 redirects must raise `LLMError` (follow_redirects=False)."""
    def _redirect(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/"})

    transport = httpx.MockTransport(_redirect)
    profile = LLMProviderConfig(
        name="cloud",
        provider="openai_compatible",
        base_url="https://api.example.com/v1",
        model="gpt-test",
        is_local=False,
    )
    with pytest.raises(LLMError, match="redirect"):
        OpenAICompatibleAdapter(transport=transport).complete(
            profile, [LLMMessage(role="user", content="hi")]
        )


def test_gemini_sends_key_in_header_only_and_adapters_parse() -> None:
    """Gemini puts API key strictly in `x-goog-api-key` header (never query string)."""
    seen_urls: list[str] = []
    seen_headers: list[dict[str, str]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        seen_urls.append(str(req.url))
        seen_headers.append(dict(req.headers))
        if "generateContent" in str(req.url):
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {"parts": [{"text": "gemini ok"}]},
                            "finishReason": "STOP",
                        }
                    ],
                    "usageMetadata": {
                        "promptTokenCount": 5,
                        "candidatesTokenCount": 3,
                        "totalTokenCount": 8,
                    },
                },
            )
        if "/v1/messages" in str(req.url):
            return httpx.Response(
                200,
                json={
                    "model": "claude-test",
                    "content": [{"type": "text", "text": "anthropic ok"}],
                    "stop_reason": "end_turn",
                    "usage": {"input_tokens": 4, "output_tokens": 2},
                },
            )
        return httpx.Response(
            200,
            json={
                "model": "llama-test",
                "message": {"content": "ollama ok"},
                "prompt_eval_count": 3,
                "eval_count": 2,
                "done_reason": "stop",
            },
        )

    transport = httpx.MockTransport(_handler)
    g_prof = LLMProviderConfig(
        name="gem",
        provider="gemini",
        base_url="https://generativelanguage.googleapis.com",
        model="gemini-test",
        is_local=False,
    )
    g_resp = GeminiAdapter(transport=transport).complete(
        g_prof,
        [LLMMessage(role="user", content="hello")],
        api_key="SECRET_GEMINI_KEY",
    )
    assert g_resp.content == "gemini ok"
    assert "SECRET_GEMINI_KEY" not in seen_urls[0]
    assert seen_headers[0].get("x-goog-api-key") == "SECRET_GEMINI_KEY"

    a_prof = LLMProviderConfig(
        name="ant",
        provider="anthropic",
        base_url="https://api.anthropic.com",
        model="claude-test",
        is_local=False,
    )
    a_resp = AnthropicAdapter(transport=transport).complete(
        a_prof,
        [LLMMessage(role="system", content="sys"), LLMMessage(role="user", content="hi")],
        api_key="SECRET_ANT_KEY",
    )
    assert a_resp.content == "anthropic ok"

    o_prof = LLMProviderConfig(
        name="oll",
        provider="ollama",
        model="llama-test",
    )
    o_resp = OllamaAdapter(transport=transport).complete(
        o_prof,
        [LLMMessage(role="user", content="hi")],
    )
    assert o_resp.content == "ollama ok"


def test_llm_router_tlp_red_offline_and_sanitized_override(
    tmp_config: GlobalConfig,
    case_manager: CaseManager,
) -> None:
    """Enforce offline_only & TLP:RED gates before adapter call and sanitize when overridden."""
    mock = MockLLMAdapter(
        responses=[
            LLMResponse(
                content="Checked [[PIVOT_ALIAS:IP_0001]] and [[PIVOT_ALIAS:HOST_0001]].",
                model_id="mock-cloud",
                provider="mock",
                prompt_tokens=10,
                completion_tokens=5,
                total_tokens=15,
            )
        ]
    )
    cfg = tmp_config.model_copy(
        update={
            "llm": LLMConfig(
                default_profile="cloud",
                profiles={
                    "cloud": LLMProviderConfig(
                        name="cloud",
                        provider="mock",
                        model="mock-cloud",
                        is_local=False,
                        api_key_secret="CLOUD_KEY",
                    )
                },
            )
        }
    )
    secrets = _InMemorySecretStore()
    secrets.set_secret("CLOUD_KEY", "sk-secret-not-logged")
    router = LLMRouter(cfg, secret_store=secrets, adapters={"mock": mock})

    # 1. offline_only=True hard-denies cloud LLM before adapter call
    with case_manager.init_case("Offline", tlp_level=TLPLevel.CLEAR, offline_only=True) as h:
        with pytest.raises(PolicyDeniedError):
            router.complete(h, [LLMMessage(role="user", content="hi")], role="lead")
        assert len(mock.captured_requests) == 0

    # 2. TLP:RED without override+sanitization hard-denies
    with case_manager.init_case(
        "Red Blocked",
        tlp_level=TLPLevel.RED,
        offline_only=False,
        sanitization_enabled=False,
    ) as h:
        with pytest.raises(PolicyDeniedError):
            router.complete(h, [LLMMessage(role="user", content="hi")], role="lead")
        assert len(mock.captured_requests) == 0

    # 3. TLP:RED with allow_tlp_red_cloud_llm=True AND sanitization_enabled=True ALLOWS sanitized
    with case_manager.init_case(
        "Red Override",
        tlp_level=TLPLevel.RED,
        offline_only=False,
        sanitization_enabled=True,
    ) as h:
        case_manager.update_case_settings(h, {"allow_tlp_red_cloud_llm": True})
        h.repo.upsert_entity(
            Entity(
                id=entity_case_id(h.case.id, "ipv4", "10.0.0.10"),
                case_id=h.case.id,
                global_entity_key=global_entity_key("ipv4", "10.0.0.10"),
                kind="ipv4",
                canonical_value="10.0.0.10",
                display_value="10.0.0.10",
                verdict=EntityVerdict.INTERNAL,
            )
        )
        h.repo.upsert_entity(
            Entity(
                id=entity_case_id(h.case.id, "hostname", "web-prod-01"),
                case_id=h.case.id,
                global_entity_key=global_entity_key("hostname", "web-prod-01"),
                kind="hostname",
                canonical_value="web-prod-01",
                display_value="web-prod-01",
                verdict=EntityVerdict.INTERNAL,
            )
        )
        sanitizer = ReversibleSanitizer()
        sanitizer.load_case_entities(h)

        resp = router.complete(
            h,
            [
                LLMMessage(
                    role="user",
                    content="Inspect 10.0.0.10 on web-prod-01 with AKIAIOSFODNN7EXAMPLE",
                )
            ],
            role="lead",
            sanitizer=sanitizer,
        )
        assert len(mock.captured_requests) == 1
        sent_dump = json.dumps(mock.captured_requests[0])
        assert "10.0.0.10" not in sent_dump
        assert "web-prod-01" not in sent_dump
        assert "AKIAIOSFODNN7EXAMPLE" not in sent_dump
        assert "10.0.0.10" in resp.content
        assert "web-prod-01" in resp.content

        audit_entries = h.repo.list_audit_entries(h.case.id)
        assert any(e.action_type == "llm_turn_completed" for e in audit_entries)
        assert "sk-secret-not-logged" not in json.dumps(
            [e.model_dump(mode="json") for e in audit_entries]
        )
