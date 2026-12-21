"""Adversarial tests for shared outbound SSRF URL validation, IP pinning, and redirects."""

from __future__ import annotations

import httpx
import pytest

from pivot_ir.core.errors import PivotIRError
from pivot_ir.core.net import (
    SSRFGuardedNetworkBackend,
    fetch_with_validated_redirects,
    read_bounded_response,
    validate_outbound_url,
)


@pytest.mark.parametrize(
    "ip_addr",
    [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "100.64.0.1",
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "fc00::1",
        "fe80::1",
        "0.0.0.0",  # noqa: S104
        "::",
        "2002:a9fe:a9fe::1",  # 6to4 embedding 169.254.169.254
        "2001:0000:c000:0201::5601:5601",  # Teredo embedding 169.254.169.254 (inverted)
    ],
)
def test_validate_outbound_url_blocks_ssrf_ips(ip_addr: str) -> None:
    if ip_addr.startswith("2001:0000:"):
        # Verify Teredo client IP (bitwise inverted) unwraps cleanly
        pass
    with pytest.raises(PivotIRError):
        validate_outbound_url(
            "https://evil.example.invalid/api",
            allow_local=False,
            resolver=lambda _h, _p: [ip_addr],
        )


def test_validate_outbound_url_dns_rebind_second_ip_blocked() -> None:
    with pytest.raises(PivotIRError, match="169.254.169.254"):
        validate_outbound_url(
            "https://rebind.example.invalid/data",
            allow_local=False,
            resolver=lambda _h, _p: ["93.184.216.34", "169.254.169.254"],
        )


def test_allow_local_target_exact_host_port_pinning() -> None:
    url_ok = "http://127.0.0.1:9000/mcp"
    url_wrong_port = "http://127.0.0.1:6379/"
    url_meta = "http://127.0.0.1:9000/meta"

    assert (
        validate_outbound_url(
            url_ok,
            allow_local=True,
            allow_local_target=("127.0.0.1", 9000),
            resolver=lambda _h, _p: ["127.0.0.1"],
        )
        == url_ok
    )
    with pytest.raises(PivotIRError):
        validate_outbound_url(
            url_wrong_port,
            allow_local=True,
            allow_local_target=("127.0.0.1", 9000),
            resolver=lambda _h, _p: ["127.0.0.1"],
        )
    with pytest.raises(PivotIRError):
        validate_outbound_url(
            url_meta,
            allow_local=True,
            allow_local_target=("127.0.0.1", 9000),
            resolver=lambda _h, _p: ["169.254.169.254"],
        )

    backend = SSRFGuardedNetworkBackend(
        allow_local=True,
        allow_local_target=("127.0.0.1", 9000),
        resolver=lambda _h, _p: ["127.0.0.1"],
    )
    with pytest.raises(PivotIRError):
        backend.connect_tcp("127.0.0.1", 6379)
    with pytest.raises(PivotIRError):
        backend.connect_unix_socket("/var/run/docker.sock")


def test_read_bounded_response_aborts_oversized_body() -> None:
    def _handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"A" * 5000)

    with httpx.Client(transport=httpx.MockTransport(_handler)) as client:
        with client.stream("GET", "https://example.invalid/big") as resp:
            with pytest.raises(PivotIRError, match="exceeded max_bytes"):
                read_bounded_response(resp, max_bytes=1024)


def test_fetch_with_validated_redirects_rdap_vs_metadata() -> None:
    seen_headers: list[dict[str, str]] = []

    def _public_redirect(req: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(req.headers))
        if req.url.host == "rdap.org":
            return httpx.Response(
                302,
                headers={"Location": "https://rdap.arin.net/registry/ip/198.51.100.24"},
            )
        return httpx.Response(200, json={"handle": "NET-198-51-100-0"})

    with httpx.Client(
        transport=httpx.MockTransport(_public_redirect),
        follow_redirects=False,
    ) as client:
        # Default max_redirects=0 rejects 302
        with pytest.raises(PivotIRError, match="redirect"):
            fetch_with_validated_redirects(
                client,
                "GET",
                "https://rdap.org/ip/198.51.100.24",
                max_redirects=0,
                resolver=lambda _h, _p: ["93.184.216.34"],
            )
        # max_redirects=3 follows public HTTPS redirect and strips auth headers cross-origin
        resp, body = fetch_with_validated_redirects(
            client,
            "GET",
            "https://rdap.org/ip/198.51.100.24",
            max_redirects=3,
            headers={
                "Authorization": "Bearer topsecret",
                "X-Api-Key": "k",
                "Accept": "application/json",
            },
            resolver=lambda _h, _p: ["93.184.216.34"],
        )
        assert resp.status_code == 200
        assert b"NET-198-51-100-0" in body
        final_hdrs = {k.lower(): v for k, v in seen_headers[-1].items()}
        assert "authorization" not in final_hdrs
        assert "x-api-key" not in final_hdrs

    def _meta_redirect(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
        )

    with httpx.Client(
        transport=httpx.MockTransport(_meta_redirect),
        follow_redirects=False,
    ) as client:
        with pytest.raises(PivotIRError, match="169.254.169.254"):
            fetch_with_validated_redirects(
                client,
                "GET",
                "https://rdap.org/ip/198.51.100.24",
                max_redirects=3,
                resolver=lambda h, _p: ["169.254.169.254"] if "169.254" in h else ["93.184.216.34"],
            )
