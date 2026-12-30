"""Tests for ScopeGuard: what an engagement's scope allows, and what it never allows."""

from __future__ import annotations

import socket
from types import SimpleNamespace

import pytest

from app.models.scope import ScopeItem
from app.plugins import scope_guard as sg
from app.plugins.scope_guard import ScopePolicy, ScopeViolationError, scope_guard


def policy(
    *included: str, excluded: tuple[str, ...] = (), allow_private: bool = False
) -> ScopePolicy:
    items = [ScopeItem(type="x", value=v, is_excluded=False) for v in included]
    items += [ScopeItem(type="x", value=v, is_excluded=True) for v in excluded]
    return ScopePolicy.from_items(items, allow_private)


def allowed(p: ScopePolicy, target: str) -> bool:
    try:
        p.check(target)
        return True
    except ScopeViolationError:
        return False


@pytest.mark.parametrize(
    "scope,target,expected",
    [
        # addresses
        ("93.184.216.34", "93.184.216.34", True),
        ("93.184.216.34", "93.184.216.35", False),
        ("203.0.113.0/24", "203.0.113.50", True),
        ("203.0.113.0/24", "203.0.114.1", False),
        ("203.0.113.0/24", "203.0.113.0/25", True),
        ("203.0.113.0/24", "203.0.112.0/23", False),
        ("203.0.113.0/24", "http://203.0.113.9:8080/x", True),
        ("203.0.113.0/24", "example.com", False),
        # domains
        ("example.com", "example.com", True),
        ("example.com", "EXAMPLE.com.", True),
        ("example.com", "sub.example.com", True),
        ("example.com", "notexample.com", False),
        ("example.com", "example.com.evil.net", False),
        ("example.com", "https://sub.example.com/a?b=1", True),
        ("example.com", "example.com:8443", True),
        ("*.example.com", "sub.example.com", True),
        ("*.example.com", "a.b.example.com", True),
        ("*.example.com", "https://sub.example.com/a", True),
        ("*.example.com", "*.example.com", True),
        ("*.example.com", "*.sub.example.com", True),
        # a wildcard covers the subdomains only
        ("*.example.com", "example.com", False),
        ("*.example.com", "https://example.com/", False),
        ("*.example.com", "example.com:8443", False),
        ("*.example.com", "notexample.com", False),
        ("*.sub.example.com", "*.example.com", False),
        ("*.example.com", "other.com", False),
        # a URL covers only itself and what is below it
        ("https://app.example.com/v1", "https://app.example.com/v1/users", True),
        ("https://app.example.com/v1", "https://app.example.com/v10", False),
        ("https://app.example.com/v1", "https://app.example.com/", False),
        ("https://app.example.com/v1", "http://app.example.com/v1", False),
        ("https://app.example.com/v1", "https://app.example.com:8443/v1", False),
        ("https://app.example.com/v1", "app.example.com", False),
        ("https://app.example.com/v1/*", "https://app.example.com/v1/users", True),
        ("https://app.example.com/*", "https://app.example.com/anything", True),
    ],
)
def test_scope_matching(scope, target, expected):
    assert allowed(policy(scope), target) is expected


@pytest.mark.parametrize(
    "scope,exclusion,target,expected",
    [
        ("example.com", "internal.example.com", "internal.example.com", False),
        ("example.com", "internal.example.com", "https://a.internal.example.com/", False),
        ("example.com", "internal.example.com", "other.example.com", True),
        # an excluded wildcard covers the domain itself too
        ("example.com", "*.internal.example.com", "internal.example.com", False),
        ("example.com", "*.internal.example.com", "a.internal.example.com", False),
        ("*.example.com", "*.example.com", "a.example.com", False),
        ("203.0.113.0/24", "203.0.113.100", "203.0.113.100", False),
        ("203.0.113.0/24", "203.0.113.100", "203.0.113.50", True),
        # a range that contains an excluded address cannot be scanned as a whole
        ("203.0.113.0/24", "203.0.113.100", "203.0.113.0/24", False),
        ("203.0.113.0/24", "203.0.113.100", "203.0.113.0/26", True),
        ("example.com", "https://example.com/admin", "https://example.com/admin/x", False),
        ("example.com", "https://example.com/admin", "https://example.com/shop", True),
        ("example.com", "https://example.com/admin", "https://example.com/", False),
        ("example.com", "https://example.com/admin", "example.com", False),
    ],
)
def test_exclusions_win(scope, exclusion, target, expected):
    assert allowed(policy(scope, excluded=(exclusion,)), target) is expected


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1",
        "http://169.254.169.254/latest",
        "http://[::ffff:169.254.169.254]/",
        "10.0.0.0/8",
        "http://10.0.0.5/",
        "10.0.0.5:80",
        "0.0.0.0",
        "[::1]:8000",
        "whitehouse.gov",
        "https://whitehouse.gov/",
        "localhost",
        "http://localhost:8000/",
        "metadata.google.internal",
    ],
)
def test_hard_blocks_apply_in_every_form(target):
    """Hard blocks hold even if the scope lists everything."""
    everything = policy(
        "0.0.0.0/0", "::/0", "whitehouse.gov", "localhost", "metadata.google.internal"
    )
    assert not allowed(everything, target)


def test_private_ranges_need_the_engagement_to_opt_in():
    assert not allowed(policy("10.1.0.0/16"), "10.1.2.3")
    assert allowed(policy("10.1.0.0/16", allow_private=True), "10.1.2.3")
    assert not allowed(policy("0.0.0.0/0", allow_private=True), "127.0.0.1")


def test_nothing_runs_if_an_exclusion_cannot_be_read():
    assert not allowed(policy("example.com", excluded=("not a host",)), "example.com")


# ── Resolved addresses ────────────────────────────────────────────────────────


def _resolves_to(monkeypatch, *addresses: str) -> None:
    async def fake(host: str) -> list[str]:
        return list(addresses)

    monkeypatch.setattr(sg, "resolve_host", fake)


async def test_domain_resolving_to_blocked_address_is_rejected(monkeypatch):
    for address in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"):
        _resolves_to(monkeypatch, "93.184.216.34", address)
        with pytest.raises(ScopeViolationError, match="resolves to"):
            await policy("example.com").authorize("https://example.com/")


async def test_domain_resolving_to_excluded_address_is_rejected(monkeypatch):
    _resolves_to(monkeypatch, "203.0.113.100")
    with pytest.raises(ScopeViolationError, match="excluded address"):
        await policy("example.com", excluded=("203.0.113.100",)).authorize("example.com")


async def test_dns_failure_is_rejected_but_missing_record_is_not(monkeypatch):
    assert await policy("example.com").authorize("example.com") == "example.com"

    async def broken(host: str) -> list[str]:
        raise socket.gaierror(socket.EAI_AGAIN, "temporary failure")

    monkeypatch.setattr(sg, "resolve_host", broken)
    with pytest.raises(ScopeViolationError, match="could not be resolved"):
        await policy("example.com").authorize("example.com")


async def test_only_lookups_get_the_base_domain_of_a_wildcard():
    only_subdomains = policy("*.example.com")
    assert await only_subdomains.authorize("*.example.com", lookup_only=True) == "example.com"
    for contact in (only_subdomains.authorize, only_subdomains.authorize_addresses):
        with pytest.raises(ScopeViolationError, match="not in the engagement scope"):
            await contact("*.example.com")
    assert await policy("example.com").authorize("*.example.com") == "example.com"


# ── The decorator ─────────────────────────────────────────────────────────────


class FakePlugin:
    def __init__(self, name: str = "nmap", target_form: str = "host"):
        self.manifest = SimpleNamespace(name=name, target_form=target_form)
        self.ran_with: list[str] | None = None

    @scope_guard
    async def run(self, inputs, run_id, publish=None):
        self.ran_with = inputs["targets"]
        return {"status": "success"}


async def test_plugin_refuses_to_run_without_a_policy():
    plugin = FakePlugin()
    result = await plugin.run({"targets": ["example.com"]}, "run")
    assert result["status"] == "skipped"
    assert plugin.ran_with is None


async def test_plugin_refuses_to_run_without_a_target():
    plugin = FakePlugin()
    result = await plugin.run({"targets": []}, "run", scope=policy("example.com"))
    assert result["status"] == "skipped"
    assert plugin.ran_with is None


async def test_plugin_gets_only_allowed_targets_in_canonical_form():
    plugin = FakePlugin()
    await plugin.run(
        {"targets": ["EXAMPLE.com.", "other.com", "--script=x"]}, "run", scope=policy("example.com")
    )
    assert plugin.ran_with == ["example.com"]


async def test_tools_that_contact_the_target_refuse_the_base_domain_of_a_wildcard():
    scope = policy("*.example.com")
    scanner, lookup = FakePlugin(), FakePlugin("subfinder", "domain")
    result = await scanner.run({"targets": ["*.example.com"]}, "run", scope=scope)
    assert (result["status"], scanner.ran_with) == ("skipped", None)
    await lookup.run({"targets": ["*.example.com"]}, "run", scope=scope)
    assert lookup.ran_with == ["example.com"]


async def test_username_tools_accept_only_usernames():
    plugin = FakePlugin("sherlock")
    await plugin.run({"targets": ["--output", "jane.doe"]}, "run", scope=policy())
    assert plugin.ran_with == ["jane.doe"]
