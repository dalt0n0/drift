"""Reading what the real tools print.

The files in ``recorded/`` come from the programs in the tools container, run against a
test website (nginx with a self-signed certificate) as "lab.test" and "www.lab.test".
In "refused" files the website allowed 5 requests a second and answered the others with 429.
theharvester.txt is shortened, with addresses and the e-mail address made up.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.targets import parse_scope_item
from app.plugins import scope_guard as sg
from app.plugins.manifest import PluginRegistry
from app.plugins.registry import get_plugin_class, register_all_plugins
from app.plugins.scope_guard import ScopePolicy, ScopeViolationError
from app.plugins.tool_runner import ToolResult, container_command, container_kill_command
from app.services.results import assets_from, findings_from

SITE = "https://www.lab.test"
_real_resolve_host = sg.resolve_host  # the tests replace it


def recorded(name: str) -> str:
    return (Path(__file__).parent / "recorded" / f"{name}.txt").read_text(encoding="utf-8")


def parse(plugin: str, stdout: str = "", stderr: str = "", target: str = SITE) -> dict:
    result = ToolResult(exit_code=0, stdout=stdout, stderr=stderr)
    return get_plugin_class(plugin)().parse_output(result, {"targets": [target]})


def test_katana():
    urls = [u["url"] for u in parse("katana", recorded("katana"))["urls"]]
    assert {f"{SITE}/admin/", f"{SITE}/about.html", f"{SITE}/app.js"} <= set(urls)


def test_gobuster():
    found = parse("gobuster", recorded("gobuster"))["findings"]
    assert [(f["url"], f["status"], f["size"]) for f in found] == [
        (f"{SITE}/.git", 301, 170),
        (f"{SITE}/admin", 301, 170),
    ]


def test_masscan():
    ports = parse("masscan", recorded("masscan"))["ports"]
    assert [(p["ip"], p["port"]) for p in ports] == [("172.20.0.3", 80), ("172.20.0.3", 443)]


def test_testssl_reports_problems_of_the_server_only():
    parsed = parse("testssl", recorded("testssl"), target="www.lab.test")
    found = {f["id"]: f["severity"] for f in parsed["findings"]}
    assert found["cert_chain_of_trust"] == "critical"
    assert found["cipherlist_OBSOLETED"] == "low"
    assert not {"engine_problem", "scanTime", "overall_grade", "SSLv2"} & set(found)
    assert not [name for name in found if name.startswith("cipher-")]
    assert {f.target for f in findings_from("testssl", parsed, "www.lab.test")} == {
        "www.lab.test:443"
    }


def test_nikto_reports_no_lines_about_the_scan():
    parsed = parse("nikto", recorded("nikto") + "+ Multiple IPs found: 192.0.2.1, 192.0.2.2\n")
    assert len(parsed["findings"]) == 5
    assert all("security header missing" in f["msg"] for f in parsed["findings"])
    assert {f.target for f in findings_from("nikto", parsed, SITE)} == {f"{SITE}/"}


def test_nikto_header_with_changing_contents_is_one_finding():
    prints = set()
    for value in ("abc=", "xyz="):
        line = f"+ [999100] /: Uncommon header(s) 'x-seen-by' found, with contents: {value}.\n"
        prints |= {f.fingerprint() for f in findings_from("nikto", parse("nikto", line), SITE)}
    assert len(prints) == 1


def test_theharvester():
    parsed = parse("theharvester", recorded("theharvester"), target="example.com")
    assert parsed["emails"] == [{"email": "info@example.com", "source": "theharvester"}]
    hosts = {a.value: a.data for a in assets_from("theharvester", parsed)}
    assert hosts == {
        "example.com": {"addresses": ["192.0.2.14"]},
        "vpn.example.com": {"addresses": ["192.0.2.10"]},
        "www.example.com": {},
    }


def test_ffuf_that_reached_nothing_is_a_failure():
    assert "All 48 requests failed" in parse("ffuf", "", recorded("ffuf-unreachable"))["error"]
    reached = ":: Progress: [48/48] :: Job [1/1] :: 9 req/sec :: Errors: 2 ::"
    assert "error" not in parse("ffuf", "", reached)


@pytest.mark.parametrize("tool", ["ffuf", "gobuster", "feroxbuster"])
def test_pages_that_the_site_refused_are_no_results(tool):
    output = recorded(f"{tool}-refused")
    parsed = parse(tool, output)
    assert parsed["cause"] == "refused"
    assert "because there were too many (429)" in parsed["error"]
    # What was reached before the site refused is kept
    assert [f["status"] for f in parsed["findings"]] == [200] * output.count("200")


def test_gobuster_that_was_refused_at_once():
    parsed = parse("gobuster", "", recorded("gobuster-refused-at-once"))
    assert parsed["cause"] == "refused"
    other = recorded("gobuster-refused-at-once").replace("=> 429", "=> 403")
    assert "cause" not in parse("gobuster", "", other)


def test_one_refused_page_is_not_a_site_that_refuses():
    crawl = recorded("katana-refused")
    assert "cause" not in parse("katana", crawl)
    assert parse("katana", crawl * 5)["cause"] == "refused"


@pytest.mark.parametrize(
    ("result", "vulnerable"),
    [
        ("NOT_VULNERABLE_NO_ORACLE", False),
        ("NOT_VULNERABLE_RSA_NOT_SUPPORTED", False),
        ("UNKNOWN_INCONSISTENT_RESULTS", False),
        ("VULNERABLE_WEAK_ORACLE", True),
        ("VULNERABLE_STRONG_ORACLE", True),
    ],
)
def test_sslyze_robot(result, vulnerable):
    scan = {
        "server_location": {"hostname": "example.com", "port": 443},
        "scan_result": {"robot": {"result": {"robot_result": result}}},
    }
    parsed = parse("sslyze", json.dumps({"server_scan_results": [scan]}))
    assert bool(parsed["findings"]) is vulnerable


# ── Starting the tools ───────────────────────────────────────────────────────


def test_tools_that_find_targets_always_run_first():
    registry = PluginRegistry()
    register_all_plugins(registry)
    chosen = ["masscan", "ffuf", "nuclei", "nikto", "httpx", "nmap", "dnsx", "subfinder", "katana"]
    order = registry.topological_sort(chosen)
    assert order == [
        *("subfinder", "httpx", "dnsx", "masscan", "nmap", "katana"),
        *("ffuf", "nuclei", "nikto"),
    ]


def test_masscan_gets_raw_sockets_and_can_be_stopped():
    assert get_plugin_class("masscan").manifest.needs_root
    assert not get_plugin_class("nmap").manifest.needs_root
    start = container_command("tools", ["masscan"], "/tmp/x.pid", 10, "root")
    stop = container_kill_command("tools", "/tmp/x.pid", "root")
    assert start[start.index("-u") + 1] == stop[stop.index("-u") + 1] == "root"
    assert "drift" in container_command("tools", ["nmap"], "/tmp/x.pid", 10)


async def test_masscan_is_given_checked_addresses(monkeypatch):
    answers = {
        "www.example.com": ["203.0.113.7", "2001:db8::7"],
        "gone.example.com": [],
        "inside.example.com": ["203.0.113.8", "10.0.0.5"],
    }

    async def resolve(host):
        return answers[host]

    monkeypatch.setattr(sg, "resolve_host", resolve)
    items = [parse_scope_item(v) for v in ("*.example.com", "203.0.113.0/24")]
    policy = ScopePolicy(included=items)
    assert await policy.authorize_addresses("www.example.com") == ["203.0.113.7"]
    assert await policy.authorize_addresses("203.0.113.9") == ["203.0.113.9"]
    for host in ("gone.example.com", "inside.example.com"):
        with pytest.raises(ScopeViolationError):
            await policy.authorize_addresses(host)


async def test_names_are_looked_up_without_the_servers_own_domain(monkeypatch):
    asked = []

    def lookup(host, *args, **kwargs):
        asked.append(host)
        return []

    # Only for these two calls, because the database connection looks up names too
    with monkeypatch.context() as patch:
        patch.setattr("socket.getaddrinfo", lookup)
        await _real_resolve_host("mail.example.com")
        await _real_resolve_host("intranet")
    assert asked == ["mail.example.com.", "intranet"]
