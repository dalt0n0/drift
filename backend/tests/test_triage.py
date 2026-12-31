"""Working with findings, discovered assets, imported results and what a client gets to see."""

from __future__ import annotations

import base64

import pytest
from sqlalchemy import select

from app.core.security import create_access_token
from app.models import EngagementRun, Finding
from app.models.audit import AuditEntry
from app.models.finding import host_of
from app.plugins.tool_runner import ToolResult
from app.routers.findings import _retest_targets
from app.services import importers, reporting
from app.services.results import FindingData, findings_from
from app.services.run_executor import run_next

from .conftest import _create_user


@pytest.fixture
def api(client, engagement):
    token, _ = create_access_token({"sub": str(engagement.owner_id)})
    client.headers["Authorization"] = f"Bearer {token}"
    return client


async def _finding(db, engagement, **values) -> Finding:
    finding = Finding(
        **{"engagement_id": engagement.id, "title": "SQL injection", "severity": "high"} | values
    )
    db.add(finding)
    await db.commit()
    return finding


async def test_edit_and_clear_fields(api, db, engagement):
    finding = await _finding(db, engagement)
    outsider = await _create_user(db, "outsider", "tester")
    url = f"/api/findings/{finding.id}"

    resp = await api.patch(
        url,
        json={
            "cwe": "CWE-89",
            "remediation": "Use bound parameters.",
            "tags": ["login"],
            "assignee_id": str(engagement.owner_id),
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        },
    )
    assert resp.status_code == 200, resp.text
    # The score always follows the vector
    assert resp.json()["cvss_score"] == 9.8
    resp = await api.patch(url, json={"assignee_id": None, "remediation": None, "title": None})
    body = resp.json()
    assert (body["assignee_id"], body["remediation"], body["title"]) == (
        None,
        None,
        "SQL injection",
    )

    for bad in ({"assignee_id": str(outsider.id)}, {"cvss_vector": "nonsense"}, {"cwe": "89"}):
        assert (await api.patch(url, json=bad)).status_code == 422


async def test_filter_and_bulk_triage(api, db, engagement):
    a = await _finding(db, engagement, title="A", status="suggested")
    b = await _finding(db, engagement, title="B 100%", status="suggested", severity="low")
    await _finding(db, engagement, title="C", status="open")
    url = f"/api/engagements/{engagement.id}/findings"

    async def titles(query):
        body = (await api.get(f"{url}?{query}")).json()
        assert body["total"] == len(body["findings"])
        return [f["title"] for f in body["findings"]]

    assert await titles("status=suggested") == ["A", "B 100%"]
    assert await titles("severity=low&severity=medium") == ["B 100%"]
    assert await titles("q=100%25") == ["B 100%"]
    counts = (await api.get(f"{url}?status=suggested")).json()
    assert counts["by_status"] == {"suggested": 2, "open": 1}
    assert counts["by_severity"] == {"high": 1, "low": 1}

    ids = [str(a.id), str(b.id)]
    resp = await api.post(f"{url}/bulk", json={"ids": ids, "status": "open"})
    assert {f["status"] for f in resp.json()} == {"open"}
    assert (await api.post(f"{url}/bulk", json={"ids": ids})).status_code == 422
    entry = await db.scalar(select(AuditEntry).where(AuditEntry.action == "finding.bulk_update"))
    assert [f["status"] for f in entry.before_state["findings"]] == ["suggested"] * 2


@pytest.mark.parametrize(
    ("target", "host"),
    [
        ("https://Shop.example.com:8443/a?b=http://other.example", "shop.example.com"),
        ("http://user:pw@example.com/", "example.com"),  # pragma: allowlist secret
        ("http://[2001:DB8::1]:8080/x", "2001:db8::1"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("2001:0db8:0::1", "2001:db8::1"),
        ("vpn.example.com:443", "vpn.example.com"),
        ("203.0.113.5:445/tcp", "203.0.113.5"),
        ("example.com./login", "example.com"),
        ("server_01", "server_01"),
        ("203.0.113.0/24", ""),
        ("http://[broken", ""),
        ("arn:aws:s3:::backups", ""),
        ("The login form", ""),
        ("a.example.com, b.example.com", ""),
        ("", ""),
    ],
)
def test_host_of_an_affected_target(target, host):
    assert host_of(target) == host


@pytest.mark.parametrize(
    ("tool", "item"),
    [
        ("testssl", {"id": "BEAST", "ip": "2001:db8::1/2001:db8::1", "port": "443"}),
        ("sslyze", {"type": "vulnerability", "name": "robot", "host": "2001:db8::1:443"}),
        ("netexec", {"type": "netexec_result", "ip": "2001:db8::1", "port": 443}),
    ],
)
def test_ipv6_service_belongs_to_its_address(tool, item):
    [finding] = findings_from(tool, {"findings": [item | {"severity": "high"}]}, "")
    assert (finding.target, host_of(finding.target)) == ("[2001:db8::1]:443", "2001:db8::1")
    # Findings stored before the brackets are still the same issue
    before = FindingData(title=finding.title, key=finding.key, target="2001:db8::1:443")
    assert finding.fingerprint() == before.fingerprint()
    assert _retest_targets("testssl", finding.target, ["other"]) == ["2001:db8::1"]


def test_ipv6_service_from_nessus():
    report = (
        '<NessusClientData_v2><Report><ReportHost name="2001:db8::1">'
        '<ReportItem port="443" severity="2" pluginID="1" pluginName="Old TLS"/>'
        '<ReportItem port="0" severity="2" pluginID="2" pluginName="Old kernel"/>'
        "</ReportHost></Report></NessusClientData_v2>"
    )
    _, _, findings = importers.read(report.encode())
    assert [f.target for f in findings] == ["[2001:db8::1]:443", "2001:db8::1"]


async def test_findings_are_counted_and_filtered_by_host(api, db, engagement):
    shop = "https://shop.example.com"
    await _finding(db, engagement, affected_target=f"{shop}/a", severity="low")
    moved = await _finding(db, engagement, affected_target="shop.example.com:443")
    await _finding(db, engagement, affected_target="[2001:db8::1]:22", severity="critical")
    await _finding(db, engagement, affected_target="s3", category="cloud", status="suggested")
    url = f"/api/engagements/{engagement.id}/findings"

    body = (await api.get(url)).json()
    assert [(h["host"], h["count"], h["worst"]) for h in body["by_host"]] == [
        ("2001:db8::1", 1, "critical"),
        ("shop.example.com", 2, "high"),
        ("", 1, "high"),
    ]
    assert body["hosts"] == 3
    # The host list keeps its other entries, and follows the other filters
    body = (await api.get(url, params={"host": "shop.example.com", "severity": "low"})).json()
    assert (body["total"], len(body["by_host"])) == (1, 1)
    assert body["by_severity"] == {"high": 1, "low": 1}
    body = (await api.get(url, params={"host": ""})).json()
    assert (body["total"], body["hosts"]) == (1, 3)

    resp = await api.patch(f"/api/findings/{moved.id}", json={"affected_target": "10.0.0.1:80"})
    assert resp.json()["host"] == "10.0.0.1"
    assert (await api.get(url, params={"run_id": str(engagement.id)})).json()["total"] == 0


async def test_merge_keeps_duplicates_out_of_lists_and_reports(api, db, engagement):
    keep = await _finding(db, engagement, title="Keep", cve_ids=["CVE-2020-1111"])
    twin = await _finding(db, engagement, title="Twin", cve_ids=["CVE-2020-2222"], cisa_kev=True)
    url = f"/api/findings/{keep.id}/merge"
    body = (await api.post(url, json={"duplicate_ids": [str(twin.id)]})).json()
    assert body["cve_ids"] == ["CVE-2020-1111", "CVE-2020-2222"]
    assert body["cisa_kev"] and body["deduplicated_from"] == [str(twin.id)]
    listed = (await api.get(f"/api/engagements/{engagement.id}/findings")).json()
    assert [f["title"] for f in listed["findings"]] == ["Keep"]
    report = await api.post(
        f"/api/reports/engagements/{engagement.id}/reports",
        json={"format": "json", "report_type": "technical"},
    )
    assert [f["title"] for f in report.json()["findings"]] == ["Keep"]
    assert (await api.post(url, json={"duplicate_ids": [str(keep.id)]})).status_code == 422


@pytest.mark.usefixtures("registered_plugins", "commands")
async def test_retest_records_whether_the_issue_is_gone(api, db, engagement, monkeypatch):
    output = "+ /admin/: Admin login page was found here.\n"

    async def run(self, cmd, **kwargs):
        return ToolResult(exit_code=0, stdout=output, stderr="")

    monkeypatch.setattr("app.plugins.base.ToolRunner.run", run)
    first = EngagementRun(
        engagement_id=engagement.id,
        status="pending",
        pipeline_config={"plugins": ["nikto"], "params": {"target": "https://example.com"}},
    )
    db.add(first)
    await db.commit()
    await run_next()
    finding = await db.scalar(select(Finding))

    for gone, expected in ((False, "still_present"), (True, "not_found")):
        if gone:
            output = ""
        resp = await api.post(f"/api/findings/{finding.id}/retest")
        assert resp.status_code == 201, resp.text
        assert resp.json()["pipeline_config"]["params"]["target"] == "https://example.com"
        await run_next()
        await db.refresh(finding)
        assert finding.retests[-1]["outcome"] == expected
        # A person decides whether that means it is fixed
        assert finding.status != "remediated"

    manual = await _finding(db, engagement, title="By hand")
    assert (await api.post(f"/api/findings/{manual.id}/retest")).status_code == 409


NMAP = b"""<nmaprun><host><address addr="203.0.113.5" addrtype="ipv4"/>
<hostnames><hostname name="example.com" type="user"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
</ports></host></nmaprun>"""

NESSUS = b"""<NessusClientData_v2><Report name="r">
<ReportHost name="example.com"><HostProperties><tag name="host-ip">203.0.113.5</tag></HostProperties>
<ReportItem port="443" svc_name="www" protocol="tcp" severity="3" pluginID="1" pluginName="Old TLS">
<description>Old protocol.</description><solution>Turn it off.</solution>
<cve>CVE-2014-3566</cve><cvss3_base_score>7.5</cvss3_base_score></ReportItem>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="2" pluginName="Info"/>
</ReportHost>
<ReportHost name="out.example.org"><ReportItem port="80" svc_name="www" protocol="tcp" severity="4"
pluginID="3" pluginName="Not ours"/></ReportHost></Report></NessusClientData_v2>"""

BURP = b"""<issues><issue><type>1049088</type><name>SQL injection</name>
<host ip="203.0.113.5">https://example.com</host><path>/login</path><location>/login [user]</location>
<severity>High</severity><confidence>Certain</confidence>
<issueBackground>&lt;p&gt;Bad &amp;amp; old.&lt;/p&gt;</issueBackground>
<requestresponse><request base64="true">%s</request></requestresponse></issue></issues>""" % (
    base64.b64encode(b"GET /login HTTP/1.1")
)


async def _import(api, engagement, content):
    return await api.post(
        f"/api/engagements/{engagement.id}/imports", files={"file": ("scan.xml", content)}
    )


async def test_import_results(api, db, engagement):
    body = (await _import(api, engagement, NMAP)).json()
    assert (body["source"], body["new_assets"]) == ("nmap", 2)

    body = (await _import(api, engagement, NESSUS)).json()
    assert (body["source"], body["new_findings"]) == ("nessus", 1)
    assert body["out_of_scope"] >= 2
    body = (await _import(api, engagement, BURP)).json()
    assert (body["source"], body["new_findings"]) == ("burp", 1)
    again = (await _import(api, engagement, BURP)).json()
    assert (again["new_assets"], again["new_findings"]) == (0, 0)

    findings = {f.title: f for f in await db.scalars(select(Finding))}
    assert set(findings) == {"Old TLS", "SQL injection"}
    assert findings["Old TLS"].remediation == "Turn it off."
    assert findings["Old TLS"].status == "suggested"
    assert findings["SQL injection"].description == "Bad & old."
    assert findings["SQL injection"].evidence["request"] == "GET /login HTTP/1.1"

    url = f"/api/engagements/{engagement.id}/assets"
    listed = (await api.get(url)).json()
    assert listed["total"] == sum(listed["by_kind"].values())
    services = (await api.get(f"{url}?kind=service")).json()["items"]
    assert [s["value"] for s in services] == ["example.com:22/tcp", "example.com:443/tcp"]
    assert services[0]["in_scope"]


@pytest.mark.parametrize(
    "content",
    [
        b"not xml",
        b"",
        b"<other/>",
        b'<!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><nmaprun>&b;</nmaprun>',
        b'<!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><issues>&a;</issues>',
    ],
)
def test_import_refuses_unknown_and_unsafe_files(content):
    with pytest.raises(importers.ImportFormatError):
        importers.read(content)


@pytest.mark.parametrize("fmt", ["html", "json", "csv", "sarif"])
async def test_client_report_has_no_internal_details_in_any_format(api, db, engagement, fmt):
    await _finding(
        db,
        engagement,
        status="open",
        affected_target="http://10.1.2.3/login",
        description="Seen on 192.168.7.7.",
        evidence={"request": "SECRET-EVIDENCE"},
        notes="SECRET-NOTE",
        discovered_by="secret-tool",
        remediation="Use bound parameters.",
    )
    resp = await api.post(
        f"/api/reports/engagements/{engagement.id}/reports",
        json={"format": fmt, "report_type": "client"},
    )
    assert resp.status_code == 200, resp.text
    assert "SQL injection" in resp.text
    for hidden in ("SECRET-EVIDENCE", "SECRET-NOTE", "secret-tool", "10.1.2.3", "192.168.7.7"):
        assert hidden not in resp.text


def test_csv_cells_cannot_be_formulas():
    row = {"title": '=HYPERLINK("http://evil")', "severity": "low"}
    content, _ = reporting.generate_csv_report({}, [row])
    assert b"'=HYPERLINK" in content
