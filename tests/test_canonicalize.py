"""Tests for collision-free tuple hashing, IOC canonicalization, and defanging."""

from __future__ import annotations

import pytest

from pivot_ir.core.canonicalize import (
    canonicalize,
    defang,
    entity_case_id,
    event_id,
    global_entity_key,
    refang,
    sha256_tuple,
)
from pivot_ir.core.errors import CanonicalizationError
from pivot_ir.core.models import EntityKind


def test_sha256_tuple_collision_free_boundaries() -> None:
    """Boundary-shifted tuples with embedded colons must yield distinct digests."""
    d1 = sha256_tuple("event", "c", "a:b", "s", "1")
    d2 = sha256_tuple("event", "c", "a", "b:s", "1")
    assert d1 != d2
    assert len(d1) == 64
    assert d1 == d1.lower()


def test_hash_builders_stability() -> None:
    """Verify entity and event ID helpers produce deterministic 64-char hex hashes."""
    e1 = entity_case_id("case_1", "ipv4", "198.51.100.10")
    e2 = entity_case_id("case_2", "ipv4", "198.51.100.10")
    g1 = global_entity_key("ipv4", "198.51.100.10")
    ev = event_id("case_1", "a" * 64, "evtx", 42)
    assert e1 != e2
    assert len(g1) == 64
    assert len(ev) == 64


def test_refang_common_notations() -> None:
    """Refang restores scheme, dots, colons, and at-signs."""
    assert refang("HXXPS://evil[.]example(.)com/login") == "https://evil.example.com/login"
    assert refang("alice[at]example{.}org") == "alice@example.org"
    assert refang("198.51.100.1[:]8080") == "198.51.100.1:8080"


def test_canonicalize_ips() -> None:
    """Reject octal IPv4, unwrap IPv4-mapped IPv6, and compress IPv6."""
    with pytest.raises(CanonicalizationError):
        canonicalize("ipv4", "010.0.0.1")

    with pytest.raises(CanonicalizationError):
        canonicalize("ipv4", "2001:db8::1")

    mapped = canonicalize("ipv6", "::ffff:198.51.100.7")
    assert mapped.kind == EntityKind.IPV4
    assert mapped.canonical_value == "198.51.100.7"
    assert mapped.display_value == "::ffff:198.51.100.7"

    v6 = canonicalize("ipv6", "2001:0DB8:0000:0000::1")
    assert v6.kind == EntityKind.IPV6
    assert v6.canonical_value == "2001:db8::1"


def test_canonicalize_domain_and_rejections() -> None:
    """Unify Cyrillic homographs via IDNA Punycode and reject IPs or single labels."""
    res = canonicalize("domain", "аррӏе.com.")
    assert res.kind == EntityKind.DOMAIN
    assert res.canonical_value == "xn--80ak6aa92e.com"
    assert res.display_value == "аррӏе.com."

    for bad in ("192.168.1.1", "intranet", "https://evil.com", "evil.com/path", "-bad.com"):
        with pytest.raises(CanonicalizationError):
            canonicalize("domain", bad)


def test_canonicalize_url_preserves_path_query_fragment_case() -> None:
    """Normalize scheme/host/default port while preserving exact path/query/fragment case."""
    u1 = canonicalize("url", "HXXPS://Evil.COM:443/Api/V1?k=AbC#Frag")
    assert u1.canonical_value == "https://evil.com/Api/V1?k=AbC#Frag"

    u2 = canonicalize("url", "hxxps://[2001:db8:0:0::1]:443/Test")
    assert u2.canonical_value == "https://[2001:db8::1]/Test"

    u3 = canonicalize("url", "http://User:Pass@Example.COM:80")
    assert u3.canonical_value == "http://User:Pass@example.com/"

    u4 = canonicalize("url", "https://example.com:8443/Path")
    assert u4.canonical_value == "https://example.com:8443/Path"


def test_canonicalize_email_hashes_paths_and_ids() -> None:
    """Verify email, hash lengths, paths (UNC & POSIX case), registry hives, CVE, and MITRE."""
    em = canonicalize("email", "Alice.Bob[at]Example[.]COM")
    assert em.canonical_value == "alice.bob@example.com"

    assert canonicalize("md5", "D41D8CD98F00B204E9800998ECF8427E").canonical_value == (
        "d41d8cd98f00b204e9800998ecf8427e"
    )
    with pytest.raises(CanonicalizationError):
        canonicalize("md5", "deadbeef")

    assert canonicalize("win_path", "\\\\SERVER\\Share//Dir\\").canonical_value == (
        "\\\\server\\share\\dir"
    )
    assert canonicalize("win_path", "C:\\").canonical_value == "c:\\"
    assert canonicalize("win_path", "C:\\Program Files\\App\\").canonical_value == (
        "c:\\program files\\app"
    )

    assert canonicalize("reg_key", "HKLM/Software\\Test\\").canonical_value == (
        "hkey_local_machine\\software\\test"
    )

    assert canonicalize("unix_path", "/opt//App/Bin/").canonical_value == "/opt/App/Bin"
    assert canonicalize("unix_path", "/").canonical_value == "/"

    assert canonicalize("cve", "cve-2026-12345").canonical_value == "CVE-2026-12345"
    with pytest.raises(CanonicalizationError):
        canonicalize("cve", "CVE-24-1")

    assert canonicalize("mitre_attack", "t1059.001").canonical_value == "T1059.001"
    with pytest.raises(CanonicalizationError):
        canonicalize("mitre_attack", "INVALID")


def test_defang_outputs() -> None:
    """Verify safe defanging across URL, domain, IPv4, IPv6, and email."""
    assert defang("url", "https://evil.com/Api?x=1") == "hxxps://evil[.]com/Api?x=1"
    assert defang("url", "http://[2001:db8::1]:8080/a") == "hxxp://[2001:db8:[:]1]:8080/a"
    assert defang("domain", "sub.evil.com") == "sub.evil[.]com"
    assert defang("ipv4", "198.51.100.42") == "198.51.100[.]42"
    assert defang("ipv6", "2001:db8::1") == "2001:db8:[:]1"
    assert defang("email", "bad@evil.com") == "bad[@]evil[.]com"
