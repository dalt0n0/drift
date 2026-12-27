"""Tests for target parsing."""

from __future__ import annotations

import pytest

from app.core.targets import TargetError, parse_target


@pytest.mark.parametrize(
    "raw,kind,value",
    [
        (" Example.COM. ", "domain", "example.com"),
        ("example.com:8443", "domain", "example.com:8443"),
        ("bücher.example", "domain", "xn--bcher-kva.example"),
        ("*.Example.com", "wildcard", "*.example.com"),
        ("8.8.8.8", "ip", "8.8.8.8"),
        ("8.8.8.8/32", "ip", "8.8.8.8"),
        ("203.0.113.7/24", "cidr", "203.0.113.0/24"),
        ("2606:4700::1111", "ip", "2606:4700::1111"),
        ("[2606:4700::1111]:443", "ip", "[2606:4700::1111]:443"),
        ("::ffff:8.8.8.8", "ip", "8.8.8.8"),
        ("１２７.0.0.1", "ip", "127.0.0.1"),
        ("HTTPS://Example.com:443/A?q=1#frag", "url", "https://example.com/A?q=1"),
        ("http://example.com:8080", "url", "http://example.com:8080"),
    ],
)
def test_parses_to_canonical_form(raw, kind, value):
    target = parse_target(raw)
    assert (target.kind, target.value) == (kind, value)


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        None,
        "-oN",
        "--script=probe",
        "example.com --script=x",
        "example.com\n10.0.0.1",
        "example.com\x00",
        "example.com,other.com",
        "example.com/path",
        "-example.com",
        "*.1.2.3.4",
        "a.*.example.com",
        # other spellings of 127.0.0.1, and nmap ranges
        "127.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "10.0.0-255.1",
        "fe80::1%eth0",
        "example.com:0",
        "example.com:99999",
        "ftp://example.com/",
        "file:///etc/passwd",
        "https://user:pw@example.com/",
        "https://example.com\\@evil.net/",
        "https://example.com/a/../b",
        "https://example.com/a/%2e%2e/b",
        "https://",
        "a" * 600,
    ],
)
def test_rejects_malformed_or_ambiguous_targets(raw):
    with pytest.raises(TargetError):
        parse_target(raw)
