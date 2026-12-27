"""Signed reports, stored credentials, sessions and the counts on the start page."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.models import AuditEntry, Credential, EngagementRun, Finding
from app.services.run_executor import run_next

from .conftest import _create_user, get_token


@pytest.fixture
async def lead(client, db):
    await _create_user(db, "the_lead", "lead")
    client.headers["Authorization"] = f"Bearer {await get_token(client, 'the_lead')}"
    return client


async def test_signed_report_never_changes(lead, db, engagement):
    finding = Finding(engagement_id=engagement.id, title="Old title", severity="high")
    db.add(finding)
    db.add(Finding(engagement_id=engagement.id, title="Maybe", status="suggested"))
    await db.commit()
    url = f"/api/reports/engagements/{engagement.id}"

    draft = (await lead.get(url)).json()
    assert (draft["findings"], draft["to_review"], draft["versions"]) == (1, 1, [])
    assert "Discovery" in draft["content"]["methodology"].title()
    assert (await lead.post(f"{url}/sign")).status_code == 409

    saved = await lead.put(url, json={"summary": "First <b>text</b>.\n\nMore."})
    stamp = saved.json()["updated_at"]
    # Someone who started from an older state must not overwrite it
    assert (await lead.put(url, json={"summary": "Other"})).status_code == 409
    signed = (await lead.post(f"{url}/sign")).json()
    assert (signed["version"], signed["signed_by"]) == (1, "The_Lead")

    finding.title = "New title"
    await db.commit()
    draft = (await lead.get(url)).json()
    assert draft["updated_at"] is None and draft["content"]["summary"].startswith("First")
    shown = await lead.post(f"{url}/reports", json={"format": "html", "preview": True})
    assert "First &lt;b&gt;text" in shown.text and "DRAFT" in shown.text
    await lead.put(url, json={"summary": "Second text."})
    assert (await lead.post(f"{url}/sign")).json()["version"] == 2

    async def text(**options):
        resp = await lead.post(f"{url}/reports", json={"format": "html", **options})
        assert resp.status_code == 200, resp.text
        return resp.text

    for kind in ("technical", "client", "executive"):
        first = await text(version=1, report_type=kind)
        assert "Old title" in first and "New title" not in first
        assert "First &lt;b&gt;text&lt;/b&gt;." in first and "The_Lead" in first
        assert "DRAFT" not in first
    assert "Second text." in await text(version=2)
    assert "DRAFT" in await text(preview=True)
    assert (await lead.post(f"{url}/reports", json={"version": 9})).status_code == 404
    assert stamp


@pytest.mark.usefixtures("registered_plugins", "commands")
async def test_vault(lead, db, engagement, commands):
    secret = "S3cret-Value-9"  # pragma: allowlist secret
    url = f"/api/engagements/{engagement.id}/credentials"
    resp = await lead.post(url, json={"name": "AD user", "username": "jane", "secret": secret})
    assert resp.status_code == 201 and secret not in resp.text
    credential_id = resp.json()["id"]
    assert (await lead.post(url, json={"name": "AD user", "secret": "x"})).status_code == 409
    assert secret not in (await lead.get(url)).text
    assert secret not in (await db.scalar(select(Credential))).secret

    assert (await lead.post(f"{url}/{credential_id}/reveal")).json() == {"secret": secret}
    entry = await db.scalar(select(AuditEntry).where(AuditEntry.action == "credential.reveal"))
    assert entry.after_state["name"] == "AD user" and secret not in str(entry.after_state)

    # A scan can use it without anyone handling the password
    resp = await lead.post(
        f"/api/engagements/{engagement.id}/runs",
        json={
            "plugin_names": ["netexec"],
            "params": {"target": "example.com"},
            "credential_id": credential_id,
        },
    )
    assert resp.status_code == 201 and secret not in resp.text
    await run_next()
    assert secret in commands[-1]

    await lead.patch(f"/api/engagements/{engagement.id}", json={"status": "completed"})
    assert (await lead.get(url)).json() == []
    config = await db.scalar(select(EngagementRun.pipeline_config))
    assert "secrets" not in config and config["plugins"] == ["netexec"]
    assert (await lead.post(url, json={"name": "n", "secret": "x"})).status_code == 409


async def test_sessions(client, db):
    await _create_user(db, "jane", "tester")
    first = await get_token(client, "jane")
    token = await get_token(client, "jane")
    headers = {"Authorization": f"Bearer {token}"}
    sessions = (await client.get("/api/auth/sessions", headers=headers)).json()
    assert [s["current"] for s in sessions] == [True, False]
    other = sessions[1]["id"]
    assert (await client.delete(f"/api/auth/sessions/{other}", headers=headers)).status_code == 204
    assert (await client.delete(f"/api/auth/sessions/{other}", headers=headers)).status_code == 404
    assert len((await client.get("/api/auth/sessions", headers=headers)).json()) == 1
    assert first


async def test_mfa_cannot_be_replaced_while_on(client, db):
    user = await _create_user(db, "jane", "tester")
    headers = {"Authorization": f"Bearer {await get_token(client, 'jane')}"}
    assert (await client.post("/api/auth/mfa/setup", headers=headers)).status_code == 200
    user.mfa_enabled = True
    await db.commit()
    assert (await client.post("/api/auth/mfa/setup", headers=headers)).status_code == 409


async def test_engagement_list_shows_what_needs_attention(lead, db, engagement):
    for title, status, severity in (
        ("a", "open", "high"),
        ("b", "confirmed", "high"),
        ("c", "suggested", "low"),
        ("d", "remediated", "critical"),
    ):
        db.add(Finding(engagement_id=engagement.id, title=title, status=status, severity=severity))
    db.add(EngagementRun(engagement_id=engagement.id, status="running", pipeline_config={}))
    await db.commit()
    item = (await lead.get("/api/engagements")).json()["items"][0]
    assert item["open_findings"] == {"high": 2}
    assert (item["to_review"], item["active_runs"]) == (1, 1)


async def test_audit_names_and_export(client, db):
    await _create_user(db, "boss", "admin")
    client.headers["Authorization"] = f"Bearer {await get_token(client, 'boss')}"
    entry = (await client.get("/api/audit?action=login")).json()["items"][0]
    assert (entry["actor_name"], entry["action"]) == ("boss", "auth.login.success")
    export = await client.get("/api/audit?export_format=csv&page_size=1")
    assert "boss" in export.text
