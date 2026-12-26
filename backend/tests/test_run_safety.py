"""End-to-end checks that a run request cannot reach a tool it should not."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio

from app.models.engagement import Engagement
from app.models.run import EngagementRun
from app.models.scope import ScopeItem
from app.plugins.manifest import registry
from app.plugins.params import PLUGIN_PARAMS, ParamError, clean_params
from app.plugins.registry import get_plugin_class, register_all_plugins
from app.plugins.scope_guard import ScopePolicy
from app.plugins.tool_runner import ToolResult
from app.services.run_executor import execute_run
from app.services.run_policy import engagement_block_reason
from tests.conftest import get_token


@pytest.fixture(autouse=True)
def registered_plugins():
    """Fill the global registry, which other test modules expect to be empty."""
    register_all_plugins()
    yield
    registry._plugins.clear()


@pytest.fixture
def commands(monkeypatch) -> list[list[str]]:
    """Record commands instead of running them."""
    recorded: list[list[str]] = []

    async def fake_run(self, cmd, **kwargs):
        recorded.append(cmd)
        return ToolResult(exit_code=0, stdout="", stderr="")

    async def no_store(self, path, lines):
        return None

    monkeypatch.setattr("app.plugins.base.ToolRunner.run", fake_run)
    monkeypatch.setattr("app.plugins.base.BasePlugin._store_artifact", no_store)
    return recorded


@pytest_asyncio.fixture
async def engagement(db, tester_user) -> Engagement:
    eng = Engagement(
        title="T",
        client_name="C",
        status="active",
        owner_id=tester_user.id,
        authorization_confirmed=True,
    )
    db.add(eng)
    await db.flush()
    db.add(ScopeItem(engagement_id=eng.id, type="domain", value="example.com"))
    await db.commit()
    return eng


async def _request_run(client, eng, plugins, **params):
    token = await get_token(client, "tester_user")
    return await client.post(
        f"/api/engagements/{eng.id}/runs",
        json={"plugin_names": plugins, "params": params},
        headers={"Authorization": f"Bearer {token}"},
    )


async def _execute(db, eng, plugins, **params) -> EngagementRun:
    """Execute a run directly, as if the checks at request time had been passed."""
    run = EngagementRun(
        engagement_id=eng.id,
        status="pending",
        pipeline_config={"plugins": plugins, "params": params},
    )
    db.add(run)
    await db.commit()
    await execute_run(run.id)
    await db.refresh(run)
    return run


async def test_in_scope_run_executes(client, engagement, commands):
    resp = await _request_run(client, engagement, ["nmap"], target="Example.com", ports="80,443")
    assert resp.status_code == 201
    assert len(commands) == 1
    assert commands[0][-1] == "example.com"
    assert "80,443" in commands[0]


@pytest.mark.parametrize(
    "target",
    [
        "not-in-scope.example",
        "http://169.254.169.254/latest",
        "10.0.0.0/8",
        "10.0.0.5",
        "--script=probe",
    ],
)
async def test_bad_target_is_refused_at_request_and_at_execution(
    client, db, engagement, commands, target
):
    resp = await _request_run(client, engagement, ["nmap"], target=target)
    assert resp.status_code == 403

    run = await _execute(db, engagement, ["nmap"], target=target)
    assert run.status == "failed"
    assert commands == []


async def test_scope_is_read_again_at_execution(db, engagement, commands):
    db.add(
        ScopeItem(engagement_id=engagement.id, type="domain", value="example.com", is_excluded=True)
    )
    run = await _execute(db, engagement, ["nmap"], target="example.com")
    assert run.status == "failed"
    assert commands == []


@pytest.mark.parametrize(
    "change",
    [
        {"status": "paused"},
        {"authorization_confirmed": False},
        {"end_date": datetime.now(UTC) - timedelta(days=3)},
        {"start_date": datetime.now(UTC) + timedelta(days=3)},
    ],
)
async def test_engagement_state_is_enforced(client, db, engagement, commands, change):
    for key, value in change.items():
        setattr(engagement, key, value)
    await db.commit()

    resp = await _request_run(client, engagement, ["nmap"], target="example.com")
    assert resp.status_code in (400, 403)

    run = await _execute(db, engagement, ["nmap"], target="example.com")
    assert run.status == "failed"
    assert commands == []


async def test_cancel_stops_the_next_tool_and_is_not_overwritten(
    db, engagement, commands, monkeypatch
):
    async def cancel_during_run(self, cmd, **kwargs):
        commands.append(cmd)
        run.status = "cancelled"
        await db.commit()
        return ToolResult(exit_code=0, stdout="", stderr="")

    monkeypatch.setattr("app.plugins.base.ToolRunner.run", cancel_during_run)
    run = EngagementRun(
        engagement_id=engagement.id,
        status="pending",
        pipeline_config={"plugins": ["subfinder", "nmap"], "params": {"target": "example.com"}},
    )
    db.add(run)
    await db.commit()
    await execute_run(run.id)
    await db.refresh(run)
    assert len(commands) == 1
    assert run.status == "cancelled"


def test_end_date_is_inclusive():
    eng = Engagement(status="active", end_date=datetime(2026, 6, 30, tzinfo=UTC))
    assert engagement_block_reason(eng, datetime(2026, 6, 30, 23, tzinfo=UTC)) is None
    assert engagement_block_reason(eng, datetime(2026, 7, 1, tzinfo=UTC))


# ── Parameters ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "plugin,params",
    [
        ("nmap", {"targets": ["10.0.0.1"]}),
        ("nmap", {"engagement_id": "x"}),
        ("nmap", {"flags": "--script=x"}),
        ("nmap", {"ports": "--script=x"}),
        ("nmap", {"ports": "80 --script=x"}),
        ("nmap", {"top_ports": True}),
        ("nmap", {"top_ports": 0}),
        ("masscan", {"rate": 1_000_000}),
        ("onesixtyone", {"_comm_file": "/tmp/x"}),
        ("subfinder", {"resolvers_file": "/etc/passwd"}),
        ("zap", {"report_path": "/tmp/x"}),
        ("katana", {"scope": ".*"}),
        ("ffuf", {"wordlist": "/etc/passwd"}),
        ("nuclei", {"templates": "https://evil.example/x.yaml"}),
        ("nuclei", {"templates": "../../x.yaml"}),
        ("nuclei", {"templates": "/etc/passwd"}),
        ("netexec", {"username": "/etc/passwd"}),
        ("netexec", {"password": "-M"}),
        ("cloudsploit", {"config_file": "/etc/passwd"}),
    ],
)
async def test_unsafe_parameters_are_rejected(plugin, params):
    with pytest.raises(ParamError):
        clean_params([plugin], params)


async def test_unknown_parameter_returns_422(client, engagement, commands):
    resp = await _request_run(client, engagement, ["nmap"], target="example.com", flags="-A")
    assert resp.status_code == 422
    assert "flags" in resp.json()["detail"]["detail"]
    assert commands == []


async def test_unknown_plugin_returns_422(client, engagement):
    resp = await _request_run(client, engagement, ["enum4linux_ng"], target="example.com")
    assert resp.status_code == 422


def test_every_parameter_list_belongs_to_a_real_plugin():
    cloud = {"prowler", "scoutsuite", "cloudsploit"}
    for name in PLUGIN_PARAMS.keys() - cloud:
        assert get_plugin_class(name) is not None, name


async def test_every_plugin_builds_a_command_with_its_parameters(commands):
    """The accepted values must be ones build_command can use."""
    samples = {
        "ports": "80,443",
        "top_ports": "100",
        "rate": "500",
        "batch_size": 100,
        "connect_timeout": 1000,
        "sources": "crtsh,otx",
        "severities": "high,critical",
        "templates": "cves/2024",
        "exclude_templates": "dos",
        "active_scan": True,
        "wordlist": "/opt/drift/wordlists/minimal.txt",
        "extensions": "php,html",
        "depth": 2,
        "rate_limit": 10,
        "mode": "dir",
        "threads": 5,
        "status_codes": "200,301",
        "username": "CORP\\jane",
        "password": "p@ss/word",
        "protocol": "smb",
        "null_session": False,
        "module": "spider_plus",
        "base_dn": "dc=corp,dc=local",
        "bind_dn": "cn=jane,dc=corp",
        "query": "(objectClass=user)",
        "port": 389,
        "communities": ["public", "private"],
    }
    policy = ScopePolicy.from_items([ScopeItem(type="domain", value="example.com")])
    for manifest in registry.list_all():
        params = {
            k: samples[k] for k in PLUGIN_PARAMS.get(manifest.name, {}) if k != "filter_codes"
        }
        params = clean_params([manifest.name], params)
        commands.clear()
        result = await get_plugin_class(manifest.name)().run(
            {**params, "targets": ["example.com"]}, "run", scope=policy
        )
        assert len(commands) == 1, (manifest.name, result)
        assert all(isinstance(arg, str) for arg in commands[0]), manifest.name
