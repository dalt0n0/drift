"""The check before a run says what the worker then does."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete

from app.models import EngagementRun, ScopeItem
from app.plugins.base import time_limit
from app.plugins.cloud.prowler import ProwlerPlugin
from app.plugins.manifest import registry
from app.plugins.params import PLUGIN_PARAMS, target_kind
from app.plugins.registry import _PLUGIN_CLASSES
from app.routers.findings import _retest_targets
from app.services.orchestrator import OrchestratorService
from app.services.run_executor import run_next
from tests.conftest import get_token

pytestmark = pytest.mark.usefixtures("registered_plugins")

# Every kind of tool result that gives later tools something to test
_FOUND = {
    "subfinder": {"host": "www.example.com"},
    "httpx": {"url": "https://www.example.com", "status_code": 200},
}


@pytest.fixture
def started(monkeypatch, commands):
    """The programs that ran, with their arguments and input."""
    from app.plugins.tool_runner import ToolResult

    calls: list[tuple[list[str], str]] = []

    async def fake_run(self, cmd, stdin=None, **kwargs):
        calls.append((cmd, stdin or ""))
        found = _FOUND.get(cmd[0].rsplit("/", 1)[-1])
        return ToolResult(exit_code=0, stdout=json.dumps(found) if found else "", stderr="")

    async def one_address(host):
        return ["203.0.113.9"]

    monkeypatch.setattr("app.plugins.base.ToolRunner.run", fake_run)
    monkeypatch.setattr("app.plugins.scope_guard.resolve_host", one_address)
    return calls


async def _scope(db, engagement, *values: tuple[str, str]) -> None:
    await db.execute(delete(ScopeItem))
    db.add_all(ScopeItem(engagement_id=engagement.id, type=t, value=v) for t, v in values)
    await db.commit()


async def _compare(db, engagement, tools, targets, **options) -> dict[str, dict]:
    """Check a run, then run it, and compare the two tool by tool."""
    orch = OrchestratorService(db)
    options = {"plugin_names": tools, "targets": targets, **options}
    plan = await orch.dry_run(engagement.id, **options)
    assert plan["problems"] == []
    said = {t["name"]: t for t in plan["plugins"]}
    run = EngagementRun(
        engagement_id=engagement.id,
        status="pending",
        pipeline_config={
            "plugins": list(said),
            "params": {},
            "targets": targets,
            "chain": options.get("chain", True),
            "requests_per_second": options.get("requests_per_second"),
        },
    )
    db.add(run)
    await db.commit()
    assert await run_next()
    await db.refresh(run)
    results = run.checkpoint["results"]
    assert {n: t["blocked"] and t["blocked"]["cause"] for n, t in said.items()} == {
        n: r["cause"] if r["status"] == "skipped" else None for n, r in results.items()
    }
    return said


def _all_tools() -> list[str]:
    return [m.name for m in registry.list_all() if target_kind(m.name) == "host"]


_CONDITIONS = {
    "nothing in the way": {},
    "no letter": {"authorization_confirmed": False},
    "letter expired": {"authorization_expires_at": datetime.now(UTC) - timedelta(days=3)},
    "speed limit": {"max_requests_per_second": 20},
}
_TARGETS = {
    "domain": ["example.com"],
    "website": ["https://example.com/shop"],
    "wildcard": ["*.example.org"],
    "address": ["203.0.113.7"],
    "range": ["203.0.113.0/28"],
    "several": ["example.com", "*.example.org", "203.0.113.0/28"],
}


@pytest.mark.parametrize(
    "condition, targets",
    [
        *(("nothing in the way", t) for t in _TARGETS),
        *((c, "several") for c in _CONDITIONS if c[0] != "n"),
        ("no letter", "several"),
    ],
)
async def test_every_tool_does_what_the_check_said(db, engagement, started, condition, targets):
    await _scope(
        db,
        engagement,
        ("domain", "example.com"),
        ("wildcard", "*.example.org"),
        ("cidr", "203.0.113.0/24"),
    )
    for name, value in _CONDITIONS[condition].items():
        setattr(engagement, name, value)
    await db.commit()
    # Without chaining, no tool can rely on what others discover
    await _compare(db, engagement, _all_tools(), _TARGETS[targets], chain=False)


async def test_the_check_names_each_reason(db, engagement, started):
    engagement.max_requests_per_second = 20
    await _scope(db, engagement, ("cidr", "203.0.113.0/24"))
    tools = ["subfinder", "nmap", "nikto", "sslyze"]
    said = await _compare(db, engagement, tools, ["203.0.113.0/28"], chain=False)
    assert "cannot keep to a limit" in said["nikto"]["blocked"]["text"]
    assert "only looks up domain names" in said["subfinder"]["blocked"]["text"]
    assert "single addresses" in said["sslyze"]["blocked"]["text"]
    assert said["nmap"]["blocked"] is None
    assert (said["nmap"]["requests_per_second"], said["nmap"]["own_speed"]) == (20, False)


async def test_tools_can_wait_for_what_others_find(db, engagement, started):
    await _scope(db, engagement, ("wildcard", "*.example.com"))
    said = await _compare(db, engagement, ["subfinder", "httpx", "nuclei"], ["*.example.com"])
    assert [t["after_discovery"] for t in said.values()] == [False, True, True]
    urls = [cmd[i + 1] for cmd, _ in started for i, a in enumerate(cmd) if a == "-u"]
    assert urls[-1] == "https://www.example.com"

    # Without the tool that finds websites, there is nothing for nuclei
    said = await _compare(db, engagement, ["subfinder", "nuclei"], ["*.example.com"])
    assert said["nuclei"]["blocked"]["cause"] == "not_allowed"


@pytest.mark.parametrize(
    "own, limit, expected",
    [(None, None, None), (5, None, 5), (5, 3, 3), (50, 20, 20), (None, 20, 20)],
)
async def test_the_check_knows_the_speed(db, engagement, started, own, limit, expected):
    engagement.max_requests_per_second = limit
    await db.commit()
    tools = [t for t in _all_tools() if {"rate", "rate_limit"} & PLUGIN_PARAMS.get(t, {}).keys()]
    said = await _compare(db, engagement, tools, ["example.com"], requests_per_second=own)
    assert {t["requests_per_second"] for t in said.values()} == {expected}
    assert len(started) == len(tools)
    for cmd, _ in started:
        assert expected is None or str(expected) in cmd, cmd


async def test_several_targets_each_reach_the_tool(db, engagement, started):
    await _scope(
        db, engagement, ("domain", "example.com"), ("ip", "203.0.113.7"), ("domain", "example.org")
    )
    await _compare(
        db, engagement, ["httpx", "nikto"], ["example.com", "203.0.113.7", "https://example.org/a"]
    )
    assert started[0][1].split() == ["example.com", "203.0.113.7", "https://example.org/a"]
    # httpx found a website of example.com, which replaces its bare name. The others stay
    assert [cmd[2] for cmd, _ in started[1:]] == [
        "https://203.0.113.7",
        "https://example.org/a",
        "https://www.example.com",
    ]


async def test_the_check_names_targets_that_a_tool_cannot_take(db, engagement, started):
    await _scope(db, engagement, ("domain", "example.com"), ("cidr", "203.0.113.0/24"))
    targets = ["example.com", "203.0.113.0/28"]
    said = await _compare(db, engagement, ["subfinder", "nmap", "nikto"], targets, chain=False)
    assert {n: t["unusable_targets"] for n, t in said.items()} == {
        "subfinder": targets[1:],
        "nmap": [],
        "nikto": targets[1:],
    }
    assert [cmd[2] for cmd, _ in started if cmd[0] == "nikto"] == ["https://example.com"]


async def test_a_cloud_audit_runs_once_however_many_targets(db, engagement, started, monkeypatch):
    monkeypatch.setitem(registry._plugins, "prowler", ProwlerPlugin.manifest)
    monkeypatch.setitem(_PLUGIN_CLASSES, "prowler", ProwlerPlugin)
    await _compare(db, engagement, ["prowler", "nikto"], ["example.com", "www.example.com"])
    assert sorted(cmd[0] for cmd, _ in started) == ["nikto", "nikto", "prowler"]


async def test_a_chosen_port_is_not_replaced_by_another_website(db, engagement, started):
    await _scope(db, engagement, ("domain", "example.com"))
    await _compare(db, engagement, ["httpx", "nikto"], ["example.com:8443"])
    assert "https://example.com:8443" in [cmd[2] for cmd, _ in started[1:]]


async def test_api_takes_several_targets_and_a_speed(client, db, engagement):
    client.headers["Authorization"] = f"Bearer {await get_token(client, 'tester_user')}"
    url = f"/api/engagements/{engagement.id}/runs"
    body = {
        "plugin_names": ["httpx"],
        "targets": ["example.com", " www.example.com ", "example.com"],
    }

    run = (await client.post(url, json={**body, "requests_per_second": 5})).json()
    config = run["pipeline_config"]
    assert config["targets"] == ["example.com", "www.example.com"]
    assert (config["requests_per_second"], config["params"]) == (5, {})
    again = (await client.post(f"/api/runs/{run['id']}/retry")).json()["pipeline_config"]
    assert (again["targets"], again["requests_per_second"]) == (config["targets"], 5)

    # One target stays where it was before there could be several
    one = (
        await client.post(
            url, json={"plugin_names": ["httpx"], "params": {"target": "example.com"}}
        )
    ).json()
    assert one["pipeline_config"]["targets"] == [one["pipeline_config"]["params"]["target"]]
    again = (await client.post(f"/api/runs/{one['id']}/retry")).json()["pipeline_config"]
    assert again["targets"] == ["example.com"]

    # Every target is checked, and each problem is named
    bad = {**body, "targets": ["example.com", "example.net", "example.org"]}
    resp = await client.post(url, json=bad)
    assert resp.status_code == 403
    assert "example.net" in resp.text and "example.org" in resp.text
    assert len((await client.post(f"{url}/dry-run", json=bad)).json()["problems"]) == 2

    both = {**body, "params": {"target": "example.com"}}
    assert (await client.post(url, json=both)).status_code == 422
    assert (
        await client.post(url, json={**body, "targets": ["example.com"] * 51})
    ).status_code == 422
    assert (await client.post(url, json={**body, "targets": []})).status_code == 422


def test_retest_picks_the_target_that_was_affected():
    originals = ["10.0.0.1", "10.0.0.0/24", "https://example.com"]
    assert _retest_targets("nikto", "https://example.com/admin", originals) == [originals[2]]
    assert _retest_targets("nmap", "10.0.0.10:22", originals) == ["10.0.0.10"]
    assert _retest_targets("nmap", "10.0.0.1:22", originals) == ["10.0.0.1"]
    assert _retest_targets("sherlock", "https://social.example/jane", ["jane", "joe"]) == [
        "jane",
        "joe",
    ]


@pytest.mark.parametrize(
    "tool, inputs, seconds",
    [
        ("naabu", {}, 300),
        ("naabu", {"rate": 1000}, 300),
        # Measured: 3,000 requests for the 1,000 ports of one host
        ("naabu", {"rate": 10}, 435),
        ("naabu", {"rate": 10, "ports": "80,443,8000-8097"}, 300),
        ("naabu", {"rate": 10, "targets": ["192.0.2.0/28"]}, 6060),
        ("naabu", {"rate": 1, "targets": ["192.0.2.0/24"]}, 4 * 3600),
        ("naabu", {"rate": 10, "targets": ["192.0.2.0/28"], "max_seconds": 600}, 600),
        ("nmap", {"rate": 10, "targets": ["192.0.2.0/28"]}, 2060),
        # Measured: 748 seconds for one site at 20 a second
        ("nuclei", {"rate": 20, "targets": ["https://example.com"]}, 997),
        ("nuclei", {"rate": 10, "targets": ["https://example.com"]}, 1935),
        ("nikto", {"rate": 10}, 600),
    ],
)
def test_a_slow_scan_gets_more_time(tool, inputs, seconds):
    assert time_limit(registry.get(tool), {"targets": ["192.0.2.1"], **inputs}) == seconds
