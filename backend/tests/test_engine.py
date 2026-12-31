"""The run queue: claiming, chaining, cancelling, recovering and showing output."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select

from app.core.security import create_access_token
from app.core.websocket import _follow
from app.models import Asset, EngagementRun, Finding, RunEvent, ScopeItem
from app.plugins.tool_runner import ToolResult
from app.services import run_executor
from app.services.results import FindingData
from app.services.run_executor import claim_next, run_next

pytestmark = pytest.mark.usefixtures("registered_plugins")


async def _queue(db, engagement, plugins, target="example.com", **config) -> EngagementRun:
    run = EngagementRun(
        engagement_id=engagement.id,
        status="pending",
        pipeline_config={"plugins": plugins, "params": {"target": target}, **config},
    )
    db.add(run)
    await db.commit()
    return run


@pytest.fixture
def tools(monkeypatch, commands):
    """Give tools prepared output. Returns the outputs by program name, and what ran."""
    outputs: dict[str, ToolResult | str] = {}
    calls: list[tuple[list[str], str | None]] = []

    async def fake_run(self, cmd, stdin=None, **kwargs):
        calls.append((cmd, stdin))
        out = outputs.get(cmd[0].rsplit("/", 1)[-1], "")
        if isinstance(out, str):
            out = ToolResult(exit_code=0, stdout=out, stderr="")
        for line in out.stdout.splitlines():
            await self._emit({"type": "output", "line": line})
        return out

    monkeypatch.setattr("app.plugins.base.ToolRunner.run", fake_run)
    return outputs, calls


async def test_steps_build_on_each_other_within_scope(db, engagement, tools):
    outputs, calls = tools
    db.add(
        ScopeItem(
            engagement_id=engagement.id, type="domain", value="hr.example.com", is_excluded=True
        )
    )
    db.add(ScopeItem(engagement_id=engagement.id, type="wildcard", value="*.example.com"))
    outputs["subfinder"] = "\n".join(
        json.dumps({"host": h})
        for h in ("www.example.com", "hr.example.com", "example.net", "WWW.example.com")
    )
    outputs["httpx"] = json.dumps(
        {"url": "https://www.example.com:443", "status_code": 200, "title": "Home"}
    )
    outputs["nuclei"] = json.dumps(
        {
            "template-id": "exposed-git",
            "matched-at": "https://www.example.com/.git/config",
            "info": {
                "name": "Exposed Git",
                "severity": "medium",
                "remediation": "Block it.",
                "classification": {"cve-id": ["cve-2020-1234"], "cwe-id": ["cwe-538"]},
            },
        }
    )
    run = await _queue(db, engagement, ["subfinder", "httpx", "nuclei"])
    assert await run_next()
    await db.refresh(run)
    assert (run.status, run.error_message) == ("completed", None)

    # httpx checks every allowed host; nuclei only the web server that answered
    assert calls[1][1].split() == ["example.com", "www.example.com"]
    nuclei = calls[2][0]
    assert [nuclei[i + 1] for i, a in enumerate(nuclei) if a == "-u"] == ["https://www.example.com"]

    finding = await db.scalar(select(Finding))
    assert finding.status == "suggested"
    assert (finding.cwe, finding.cve_ids) == ("CWE-538", ["CVE-2020-1234"])
    assert finding.remediation == "Block it."
    text = " ".join(await db.scalars(select(RunEvent.text).order_by(RunEvent.id)))
    assert "Left out 2 discovered target(s)" in text


@pytest.mark.parametrize("domain_too", [False, True])
async def test_wildcard_scan_leaves_the_domain_itself_alone(db, engagement, tools, domain_too):
    outputs, calls = tools
    await db.execute(delete(ScopeItem))
    db.add(ScopeItem(engagement_id=engagement.id, type="wildcard", value="*.example.com"))
    if domain_too:
        db.add(ScopeItem(engagement_id=engagement.id, type="domain", value="example.com"))
    outputs["subfinder"] = "\n".join(
        json.dumps({"host": h}) for h in ("example.com", "www.example.com")
    )
    run = await _queue(db, engagement, ["subfinder", "httpx"], target="*.example.com")
    assert await run_next()
    await db.refresh(run)
    assert (run.status, run.error_message) == ("completed", None)
    assert calls[0][0][-1] == "example.com"  # only looked up in public sources
    assert calls[1][1].split() == [*(["example.com"] if domain_too else []), "www.example.com"]


async def test_same_scan_twice_adds_no_duplicates(db, engagement, tools):
    outputs, _ = tools
    outputs["nmap"] = (
        '<nmaprun><host><address addr="203.0.113.5" addrtype="ipv4"/>'
        '<hostnames><hostname name="example.com" type="user"/></hostnames><ports>'
        '<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>'
        "</ports></host></nmaprun>"
    )
    outputs["nikto"] = "+ /admin/: Admin login page found without a cookie flag.\n"
    for _ in range(2):
        await _queue(db, engagement, ["nmap", "nikto"])
        assert await run_next()
    assets = list(await db.scalars(select(Asset.value).order_by(Asset.value)))
    assert assets == ["example.com", "example.com:443/tcp"]
    finding = (await db.scalars(select(Finding))).one()
    assert finding.times_seen == 2

    # A fix that did not hold opens again; a rejected finding stays rejected
    for status, expected in (("remediated", "open"), ("false_positive", "false_positive")):
        finding.status = status
        await db.commit()
        await _queue(db, engagement, ["nikto"])
        await run_next()
        await db.refresh(finding)
        assert finding.status == expected


async def test_tools_that_take_one_target_run_once_per_target(db, engagement, tools):
    outputs, calls = tools
    db.add(ScopeItem(engagement_id=engagement.id, type="wildcard", value="*.example.com"))
    outputs["httpx"] = "\n".join(
        json.dumps({"url": u}) for u in ("https://a.example.com", "https://b.example.com")
    )
    outputs["nikto"] = "+ /x: Something interesting was found here.\n"
    await _queue(db, engagement, ["httpx", "nikto"])
    await run_next()
    assert [cmd[2] for cmd, _ in calls[1:]] == ["https://a.example.com", "https://b.example.com"]
    targets = set(await db.scalars(select(Finding.affected_target)))
    assert targets == {"https://a.example.com/x", "https://b.example.com/x"}


async def test_web_tools_get_a_full_address_without_httpx(db, engagement, tools):
    _, calls = tools
    await _queue(db, engagement, ["nikto"])
    await run_next()
    assert calls[0][0][2] == "https://example.com"
    text = " ".join(await db.scalars(select(RunEvent.text)))
    assert "No web server is known yet" in text


@pytest.mark.parametrize(
    "target, url",
    [
        ("2001:4860:4860::8888", "https://[2001:4860:4860::8888]"),
        ("[2001:4860:4860::8888]:8443", "https://[2001:4860:4860::8888]:8443"),
        ("8.8.8.8:8443", "https://8.8.8.8:8443"),
    ],
)
async def test_web_tools_get_a_full_address_for_an_ip(db, engagement, tools, target, url):
    _, calls = tools
    for value in ("2001:4860:4860::8888", "8.8.8.8"):
        db.add(ScopeItem(engagement_id=engagement.id, type="ip", value=value))
    await _queue(db, engagement, ["nikto"], target=target)
    await run_next()
    assert [cmd[2] for cmd, _ in calls] == [url]


async def test_a_broken_redirect_does_not_stop_the_next_tool(db, engagement, tools):
    outputs, calls = tools
    outputs["httpx"] = json.dumps({"url": "https://example.com", "location": "http://["})
    await _queue(db, engagement, ["httpx", "nikto"])
    await run_next()
    assert [cmd[2] for cmd, _ in calls[1:]] == ["https://example.com"]


async def test_server_that_only_redirects_to_another_is_left_out(db, engagement, tools):
    outputs, calls = tools
    db.add(ScopeItem(engagement_id=engagement.id, type="wildcard", value="*.example.com"))
    outputs["httpx"] = "\n".join(
        json.dumps(site)
        for site in (
            {"url": "https://example.com", "location": "https://www.example.com/"},
            {"url": "https://www.example.com", "location": "/en/"},
            {"url": "https://old.example.com", "location": "https://elsewhere.example/"},
        )
    )
    await _queue(db, engagement, ["httpx", "nikto"])
    await run_next()
    assert {cmd[2] for cmd, _ in calls[1:]} == {
        "https://www.example.com",
        "https://old.example.com",
    }


@pytest.mark.parametrize("change", ["exclude", "pause", "authorization"])
async def test_changes_apply_before_the_next_target(db, engagement, tools, monkeypatch, change):
    outputs, calls = tools
    db.add(ScopeItem(engagement_id=engagement.id, type="wildcard", value="*.example.com"))
    outputs["httpx"] = "\n".join(
        json.dumps({"url": f"https://{h}.example.com"}) for h in ("a", "b", "c")
    )
    prepared = run_executor.results.save_findings

    async def change_after_first_target(session, engagement_id, run_id, step, found):
        if step == "nikto" and len(calls) == 2:
            if change == "exclude":
                db.add(
                    ScopeItem(
                        engagement_id=engagement.id,
                        type="domain",
                        value="b.example.com",
                        is_excluded=True,
                    )
                )
            elif change == "pause":
                engagement.status = "paused"
            else:
                engagement.authorization_confirmed = False
            await db.commit()
        return await prepared(session, engagement_id, run_id, step, found)

    monkeypatch.setattr(run_executor.results, "save_findings", change_after_first_target)
    run = await _queue(db, engagement, ["httpx", "nikto"])
    await run_next()
    scanned = [cmd[2] for cmd, _ in calls[1:]]
    rest = ["https://c.example.com"] if change == "exclude" else []
    assert scanned == ["https://a.example.com", *rest]
    await db.refresh(run)
    assert run.status == "failed"
    if change != "exclude":
        assert "Stopped after 1 of 3 targets" in run.error_message


def test_only_the_same_place_is_the_same_finding():
    def same(a, b):
        return FindingData("T", a).fingerprint() == FindingData("T", b).fingerprint()

    assert same("https://Example.com:443/a/", "HTTPS://example.com/a")
    assert same("Example.com:443", "example.com:443")
    assert not same("https://example.com/Admin", "https://example.com/admin")
    assert not same("https://example.com/?user=Alice", "https://example.com/?user=alice")
    assert not same("example.com/Admin", "example.com/admin")


async def test_failed_step_is_reported_and_resume_repeats_only_that(client, db, engagement, tools):
    outputs, calls = tools
    outputs["httpx"] = ToolResult(exit_code=2, stdout="", stderr="could not start\n")
    run = await _queue(db, engagement, ["subfinder", "httpx"])
    await run_next()
    await db.refresh(run)
    assert (run.status, run.error_message) == ("failed", "httpx: could not start")

    outputs["httpx"] = ""
    calls.clear()
    token = create_access_token({"sub": str(engagement.owner_id)})[0]
    headers = {"Authorization": f"Bearer {token}"}
    assert (await client.post(f"/api/runs/{run.id}/resume", headers=headers)).status_code == 200
    await run_next()
    await db.refresh(run)
    assert run.status == "completed"
    assert [cmd[0] for cmd, _ in calls] == ["httpx"]


@pytest.fixture
def resume(client, engagement):
    """Continue a run as the engagement's owner."""
    token = create_access_token({"sub": str(engagement.owner_id)})[0]

    async def send(run, **body):
        return await client.post(
            f"/api/runs/{run.id}/resume", json=body, headers={"Authorization": f"Bearer {token}"}
        )

    return send


async def _fail(db, engagement, outputs, plugins, *failing, **config) -> EngagementRun:
    """A finished run in which some tools failed."""
    for name in failing:
        outputs[name] = ToolResult(exit_code=1, stdout="", stderr=f"{name} broke")
    run = await _queue(db, engagement, plugins, **config)
    await run_next()
    await db.refresh(run)
    assert run.status == "failed"
    for name in failing:
        del outputs[name]
    return run


async def test_a_failed_tool_can_be_left_out(db, engagement, tools, resume):
    outputs, calls = tools
    run = await _fail(db, engagement, outputs, ["httpx", "nikto", "nuclei"], "nikto", "nuclei")
    calls.clear()

    assert (await resume(run, tools=["nuclei"])).status_code == 200
    await run_next()
    await db.refresh(run)
    assert (run.status, run.error_message) == ("completed", None)
    assert [cmd[0] for cmd, _ in calls] == ["nuclei"]
    left_out = run.checkpoint["results"]["nikto"]
    assert left_out["status"] == "left_out"
    assert left_out["error"] == "nikto broke"  # why, and its files, are still known


async def test_a_tool_left_out_stays_out_until_it_is_asked_for(db, engagement, tools, resume):
    outputs, calls = tools
    run = await _fail(db, engagement, outputs, ["httpx", "nikto", "nuclei"], "nikto", "nuclei")
    outputs["nuclei"] = ToolResult(exit_code=1, stdout="", stderr="again")
    await resume(run, tools=["nuclei"])
    await run_next()
    del outputs["nuclei"]
    calls.clear()

    assert (await resume(run)).status_code == 200
    await run_next()
    assert [cmd[0] for cmd, _ in calls] == ["nuclei"]


async def test_the_rest_can_be_left_out_after_the_engagement_ended(db, engagement, tools, resume):
    outputs, calls = tools
    run = await _fail(db, engagement, outputs, ["httpx", "nikto"], "nikto")
    engagement.end_date = datetime.now(UTC) - timedelta(days=3)
    await db.commit()
    calls.clear()

    assert (await resume(run, tools=["nikto"])).status_code == 400
    assert (await resume(run, tools=[])).status_code == 200
    await run_next()
    await db.refresh(run)
    assert (run.status, calls) == ("completed", [])


@pytest.mark.parametrize("name", ["httpx", "nmap", "no-such-tool"])
async def test_only_unfinished_tools_of_the_scan_run_again(db, engagement, tools, resume, name):
    run = await _fail(db, engagement, tools[0], ["httpx", "nikto"], "nikto")
    assert (await resume(run, tools=[name])).status_code == 422
    await db.refresh(run)
    assert (run.status, run.checkpoint["results"]["nikto"]["status"]) == ("failed", "error")


async def test_the_letter_is_checked_again_for_the_chosen_tools(db, engagement, tools, resume):
    run = await _fail(db, engagement, tools[0], ["httpx", "nikto"], "httpx", "nikto")
    engagement.authorization_confirmed = False
    await db.commit()
    assert (await resume(run, tools=["httpx", "nikto"])).status_code == 403
    assert (await resume(run, tools=["httpx"])).status_code == 200


async def test_running_again_slower(db, engagement, tools, resume):
    outputs, calls = tools

    async def rate(**body):
        run = await _fail(db, engagement, outputs, ["ffuf"], "ffuf", **config)
        calls.clear()
        assert (await resume(run, **body)).status_code == 200
        await run_next()
        cmd = calls[0][0]
        return int(cmd[cmd.index("-rate") + 1]) if "-rate" in cmd else None

    config = {}
    assert await rate(requests_per_second=3) == 3
    config = {"requests_per_second": 4}
    assert await rate() == 4
    assert await rate(requests_per_second=0) is None
    engagement.max_requests_per_second = 2  # the engagement's limit always wins
    await db.commit()
    assert await rate(requests_per_second=3) == 2
    assert await rate(requests_per_second=0) == 2


async def test_a_copy_of_a_run_keeps_its_speed(client, db, engagement, tools):
    run = await _queue(db, engagement, ["httpx"], requests_per_second=3)
    token = create_access_token({"sub": str(engagement.owner_id)})[0]
    headers = {"Authorization": f"Bearer {token}"}
    copy = (await client.post(f"/api/runs/{run.id}/retry", headers=headers)).json()
    assert copy["pipeline_config"]["requests_per_second"] == 3


async def test_every_failure_has_a_cause(db, engagement, tools):
    outputs, _ = tools

    async def cause(tool="nikto", output=None, **config):
        outputs.clear()
        if output:
            outputs[tool] = output
        run = await _queue(db, engagement, [tool], **config)
        await run_next()
        await db.refresh(run)
        return run.checkpoint["results"][tool]["cause"]

    def broken(code=1, **fields):
        return ToolResult(exit_code=code, stdout="", stderr="", **fields)

    assert await cause(output="") is None
    assert await cause(output=broken()) == "other"
    assert await cause(output=broken(timed_out=True)) == "timed_out"
    assert await cause(output=broken(127)) == "not_installed"
    refused = "".join(f"/p{n} (Status: 429) [Size: 1]\n" for n in range(9))
    assert await cause("gobuster", refused) == "refused"
    assert await cause(target="other.example") == "not_allowed"
    engagement.max_requests_per_second = 5
    await db.commit()
    assert await cause() == "speed_limit"
    engagement.authorization_confirmed = False
    await db.commit()
    assert await cause() == "needs_letter"


async def test_progress_and_marks_for_the_timeline(db, engagement, tools, monkeypatch):
    outputs, _ = tools
    outputs["httpx"] = "\n".join(
        json.dumps({"url": f"https://example.com:{port}", "status_code": 200})
        for port in (443, 8443)
    )
    outputs["nikto"] = "+ /admin/: Admin login page found without a cookie flag.\n"
    seen = []
    update_run = run_executor._update

    async def watch(claim, **values):
        progress = (values.get("checkpoint") or {}).get("progress")
        if progress:
            seen.append((progress["target"], progress["targets"], len(progress["marks"])))
        await update_run(claim, **values)

    monkeypatch.setattr(run_executor, "_update", watch)
    run = await _queue(db, engagement, ["httpx", "nikto"])
    await run_next()
    await db.refresh(run)
    assert seen == [(1, 1, 0), (1, 2, 0), (2, 2, 1)]
    nikto = run.checkpoint["results"]["nikto"]
    assert [m["count"] for m in nikto["marks"]] == [1, 1]
    assert nikto["started_at"] <= nikto["marks"][0]["at"] <= nikto["finished_at"]
    assert run.checkpoint["progress"] is None

    # A finding that is known already is not new
    run = await _queue(db, engagement, ["nikto"])
    await run_next()
    await db.refresh(run)
    assert run.checkpoint["results"]["nikto"]["marks"] == []


async def test_every_step_records_when_it_ran(db, engagement, tools, monkeypatch):
    outputs, _ = tools
    outputs["httpx"] = ToolResult(exit_code=1, stdout="", stderr="no route")
    seen = []
    run_step = run_executor._run_step

    async def watch(run, step, *args):
        await db.refresh(run_row)
        seen.append((step, run_row.checkpoint["current_started_at"]))
        return await run_step(run, step, *args)

    monkeypatch.setattr(run_executor, "_run_step", watch)
    run_row = await _queue(db, engagement, ["subfinder", "httpx"])
    before = datetime.now(UTC)
    assert await run_next()
    await db.refresh(run_row)

    times = []
    for step, started_while_running in seen:
        result = run_row.checkpoint["results"][step]  # failed steps too
        assert result["started_at"] == started_while_running
        times += [result["started_at"], result["finished_at"]]
    assert [step for step, _ in seen] == ["subfinder", "httpx"]
    parsed = [datetime.fromisoformat(t) for t in times]
    assert parsed == sorted(parsed)
    assert before <= parsed[0] and parsed[-1] <= datetime.now(UTC)
    assert run_row.checkpoint["current_started_at"] is None


async def test_cancel_stops_a_working_tool(db, engagement, monkeypatch, commands):
    started, stopped = asyncio.Event(), asyncio.Event()

    async def slow(self, cmd, **kwargs):
        started.set()
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            stopped.set()
            raise

    monkeypatch.setattr("app.plugins.base.ToolRunner.run", slow)
    monkeypatch.setattr(run_executor, "HEARTBEAT_SECONDS", 0.05)
    run = await _queue(db, engagement, ["subfinder", "httpx"])
    work = asyncio.create_task(run_next())
    await asyncio.wait_for(started.wait(), 5)
    await db.refresh(run)
    run.status = "cancelled"
    await db.commit()
    await asyncio.wait_for(work, 5)
    await db.refresh(run)
    assert stopped.is_set()
    assert run.status == "cancelled"


async def test_stopping_the_worker_puts_the_run_back(db, engagement, monkeypatch, commands):
    started = asyncio.Event()

    async def slow(self, cmd, **kwargs):
        started.set()
        await asyncio.sleep(30)

    monkeypatch.setattr("app.plugins.base.ToolRunner.run", slow)
    run = await _queue(db, engagement, ["subfinder"])
    work = asyncio.create_task(run_next())
    await asyncio.wait_for(started.wait(), 5)
    work.cancel()
    await asyncio.gather(work, return_exceptions=True)
    await db.refresh(run)
    assert (run.status, run.attempts) == ("pending", 0)


async def test_run_of_a_dead_worker_continues_after_its_last_step(db, engagement, tools):
    _, calls = tools
    run = await _queue(db, engagement, ["subfinder", "httpx"])
    assert await claim_next()
    assert await claim_next() is None  # it has an owner

    await db.refresh(run)
    run.heartbeat_at = datetime.now(UTC) - timedelta(minutes=5)
    run.checkpoint = {
        "completed_plugins": ["subfinder"],
        "results": {"subfinder": {"status": "success"}},
    }
    await db.commit()
    assert await run_next()
    await db.refresh(run)
    assert run.status == "completed"
    assert [cmd[0] for cmd, _ in calls] == ["httpx"]

    run.status, run.attempts = "running", 3
    run.heartbeat_at = datetime.now(UTC) - timedelta(minutes=5)
    await db.commit()
    assert not await run_next()
    await db.refresh(run)
    assert run.status == "failed"


async def test_parallel_workers_respect_the_engagement_limit(db, engagement):
    engagement.max_concurrent_runs = 2
    for _ in range(4):
        await _queue(db, engagement, ["subfinder"])
    claims = await asyncio.gather(*(claim_next() for _ in range(4)))
    assert len({c.run_id for c in claims if c}) == 2


async def test_engagement_limits_reach_the_tools(db, engagement, tools):
    _, calls = tools
    engagement.max_requests_per_second = 5
    run = await _queue(db, engagement, ["nmap", "nikto"])
    await run_next()
    await db.refresh(run)
    assert len(calls) == 1
    assert calls[0][0][calls[0][0].index("--max-rate") + 1] == "5"
    assert "cannot keep to a limit" in run.error_message


async def test_password_is_encrypted_and_never_shown(client, db, engagement, tools):
    outputs, calls = tools
    secret = "Hunter2-Hunter2"  # pragma: allowlist secret
    outputs["nxc"] = f"SMB 203.0.113.5 445 DC01 [+] corp\\jane:{secret}\n"
    token = create_access_token({"sub": str(engagement.owner_id)})[0]
    client.headers["Authorization"] = f"Bearer {token}"
    params = {"target": "example.com", "username": "jane", "password": secret}
    resp = await client.post(
        f"/api/engagements/{engagement.id}/runs",
        json={"plugin_names": ["netexec"], "params": params},
    )
    run_id = resp.json()["id"]
    assert secret not in resp.text and "secrets" not in resp.text
    run = await db.get(EngagementRun, run_id)
    assert secret not in json.dumps(run.pipeline_config)

    await run_next()
    assert secret in calls[0][0]
    events = await client.get(f"/api/runs/{run_id}/events")
    assert "********" in events.text and secret not in events.text
    finding = (await db.scalars(select(Finding))).one()
    assert secret not in json.dumps(finding.evidence) + finding.description

    retried = await client.post(f"/api/runs/{run_id}/retry")
    assert retried.status_code == 201
    calls.clear()
    await run_next()
    assert secret in calls[0][0]


async def test_output_can_be_followed_and_replayed(
    client, db, engagement, tools, fake_storage, monkeypatch
):
    from app.plugins.base import BasePlugin

    outputs, _ = tools
    outputs["subfinder"] = "a.example.com\nb.example.com\x00\n"

    async def store(self, path, lines):
        fake_storage["artifacts", path] = "\n".join(lines).encode()
        return True

    monkeypatch.setattr(BasePlugin, "_store_artifact", store)
    run = await _queue(db, engagement, ["subfinder"])
    await run_next()

    class Socket:
        sent: list = []

        async def send_json(self, message):
            self.sent.append(message)

    socket = Socket()
    await _follow(socket, str(run.id), 0)
    events = [e for m in socket.sent if m["type"] == "events" for e in m["events"]]
    assert [e["text"] for e in events if e["kind"] == "output"] == [
        "a.example.com",
        "b.example.com",
    ]
    assert socket.sent[-1]["run"]["status"] == "completed"

    socket.sent.clear()
    await _follow(socket, str(run.id), events[-2]["id"])
    assert len(socket.sent[0]["events"]) == 1

    headers = {
        "Authorization": f"Bearer {create_access_token({'sub': str(engagement.owner_id)})[0]}"
    }
    url = f"/api/runs/{run.id}/artifacts"
    resp = await client.get(f"{url}/subfinder.stdout.txt", headers=headers)
    assert resp.text.startswith("a.example.com")
    assert (await client.get(f"{url}/..%2Fother", headers=headers)).status_code == 404


async def test_claiming_is_quick_when_nothing_waits(db):
    start = time.monotonic()
    assert not await run_next()
    assert time.monotonic() - start < 2
