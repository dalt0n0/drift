"""Every route, against every role, for members and outsiders.

A new route fails ``test_every_route_is_listed`` until someone decides who may use it.
"""

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import secretbox
from app.core.permissions import LABEL_TO_ROLE, Role
from app.core.security import create_access_token
from app.main import app
from app.models import Credential, Engagement, EngagementMember, EngagementRun, Finding, ScopeItem

from .conftest import _create_user

PUBLIC, SIGNED_IN = "public", "signed in"
C, V, T, L, A = Role.client_readonly, Role.viewer, Role.tester, Role.lead, Role.admin
E = "/api/engagements/{engagement_id}"
F = "/api/findings/{finding_id}"
R = "/api/runs/{run_id}"

ACCESS = {
    ("GET", "/api/health"): PUBLIC,
    ("POST", "/api/auth/register"): PUBLIC,
    ("POST", "/api/auth/login"): PUBLIC,
    ("POST", "/api/auth/refresh"): PUBLIC,
    ("POST", "/api/auth/logout"): PUBLIC,
    ("POST", "/api/auth/logout-all"): SIGNED_IN,
    ("POST", "/api/auth/mfa/setup"): SIGNED_IN,
    ("POST", "/api/auth/mfa/confirm"): SIGNED_IN,
    ("POST", "/api/auth/mfa/disable"): SIGNED_IN,
    ("POST", "/api/auth/change-password"): SIGNED_IN,
    ("POST", "/api/auth/api-keys"): SIGNED_IN,
    ("GET", "/api/auth/api-keys"): SIGNED_IN,
    ("DELETE", "/api/auth/api-keys/{key_id}"): SIGNED_IN,
    ("GET", "/api/auth/me"): SIGNED_IN,
    ("GET", "/api/auth/sessions"): SIGNED_IN,
    ("DELETE", "/api/auth/sessions/{session_id}"): SIGNED_IN,
    ("GET", "/api/users/me"): SIGNED_IN,
    # Own profile is allowed for every role; see test_rbac.py
    ("GET", "/api/users/{user_id}"): L,
    ("PATCH", "/api/users/{user_id}"): A,
    ("GET", "/api/users/"): T,
    ("POST", "/api/users/"): A,
    ("DELETE", "/api/users/{user_id}"): A,
    ("GET", "/api/audit"): A,
    ("GET", "/api/audit/integrity"): A,
    ("GET", "/api/audit/{entry_id}"): A,
    ("GET", "/api/admin/users"): A,
    ("GET", "/api/admin/users/{user_id}"): A,
    ("PATCH", "/api/admin/users/{user_id}"): A,
    ("DELETE", "/api/admin/users/{user_id}"): A,
    ("POST", "/api/admin/audit/verify-chain"): A,
    ("GET", "/api/admin/health"): A,
    ("POST", "/api/engagements"): T,
    ("GET", "/api/engagements"): V,
    ("GET", E): V,
    ("PATCH", E): T,
    ("DELETE", E): T,
    ("GET", f"{E}/members"): V,
    ("POST", f"{E}/members"): T,
    ("DELETE", f"{E}/members/{{user_id}}"): T,
    ("POST", f"{E}/authorization"): T,
    ("GET", f"{E}/authorization/letter"): T,
    ("POST", f"{E}/authorization/confirm"): L,
    ("GET", f"{E}/scope"): V,
    ("POST", f"{E}/scope"): T,
    ("POST", f"{E}/scope/batch"): T,
    ("DELETE", f"{E}/scope/{{scope_item_id}}"): T,
    ("POST", f"{E}/runs"): T,
    ("GET", f"{E}/runs"): V,
    ("POST", f"{E}/runs/dry-run"): T,
    ("GET", R): V,
    ("POST", f"{R}/retry"): T,
    ("POST", f"{R}/resume"): T,
    ("POST", f"{R}/cancel"): T,
    ("DELETE", R): T,
    ("GET", f"{R}/events"): V,
    ("GET", f"{R}/artifacts/{{name}}"): V,
    ("GET", f"{E}/findings"): V,
    ("POST", f"{E}/findings"): T,
    ("GET", F): V,
    ("PATCH", F): T,
    ("DELETE", F): T,
    ("POST", f"{E}/findings/bulk"): T,
    ("POST", f"{F}/merge"): T,
    ("POST", f"{F}/retest"): T,
    ("GET", f"{E}/assets"): V,
    ("POST", f"{E}/imports"): T,
    ("POST", "/api/findings/enrich-cves"): T,
    ("POST", "/api/findings/calculate-cvss"): V,
    # The body below asks for a technical report. Clients may fetch the client one.
    ("POST", "/api/reports/engagements/{engagement_id}/reports"): T,
    ("GET", "/api/reports/released"): C,
    ("GET", "/api/reports/engagements/{engagement_id}"): V,
    ("PUT", "/api/reports/engagements/{engagement_id}"): T,
    ("POST", "/api/reports/engagements/{engagement_id}/sign"): L,
    ("GET", f"{E}/credentials"): T,
    ("POST", f"{E}/credentials"): T,
    ("POST", f"{E}/credentials/{{credential_id}}/reveal"): T,
    ("DELETE", f"{E}/credentials/{{credential_id}}"): T,
    ("GET", "/api/modules"): T,
    ("POST", "/api/organizations"): T,
    ("GET", "/api/organizations"): V,
    ("GET", "/api/organizations/{org_id}"): V,
    ("PATCH", "/api/organizations/{org_id}"): T,
    ("DELETE", "/api/organizations/{org_id}"): L,
    ("GET", "/api/sbom"): V,
    ("GET", "/api/sbom/engagements/{engagement_id}"): V,
    ("GET", "/api/sbom/summary"): V,
}

# Valid bodies, so that a request gets as far as the permission check
BODIES = {
    ("POST", "/api/users/"): {
        "username": "x1",
        "email": "x1@example.com",
        "password": "Fine-Password-1",  # pragma: allowlist secret
    },
    ("POST", "/api/engagements"): {"title": "t"},
    ("POST", f"{E}/members"): {"user_id": str(uuid.uuid4())},
    ("POST", f"{E}/scope"): {"type": "domain", "value": "example.com"},
    ("POST", f"{E}/scope/batch"): {"items": []},
    ("POST", f"{E}/findings"): {"title": "t"},
    ("POST", f"{E}/runs"): {"plugin_names": ["subfinder"], "params": {"target": "example.com"}},
    ("POST", f"{E}/credentials"): {"name": "n", "secret": "s"},
    ("POST", f"{F}/merge"): {"duplicate_ids": [str(uuid.uuid4())]},
    ("POST", "/api/findings/enrich-cves"): {"cve_ids": ["CVE-2021-44228"]},
    ("POST", "/api/findings/calculate-cvss"): {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
    ("POST", "/api/organizations"): {"name": "o"},
}
GATED = [(route, minimum) for route, minimum in ACCESS.items() if isinstance(minimum, Role)]
SCOPED = [
    (route, minimum)
    for route, minimum in GATED
    if any(p in route[1] for p in ("{engagement_id}", "{run_id}", "{finding_id}"))
]


def _ids(cases):
    return [f"{method} {path}" for (method, path), _ in cases]


def _auth(user) -> dict:
    token, _ = create_access_token({"sub": str(user.id)})
    return {"Authorization": f"Bearer {token}"}


async def _send(client: AsyncClient, route, user=None, ids=None):
    method, path = route
    for name in (
        "engagement_id",
        "run_id",
        "finding_id",
        "scope_item_id",
        "user_id",
        "org_id",
        "entry_id",
        "key_id",
        "session_id",
        "credential_id",
    ):
        path = path.replace(f"{{{name}}}", str((ids or {}).get(name, uuid.uuid4())))
    path = path.replace("{name}", "nmap.stdout.txt")
    kwargs = {}
    if path.endswith("/authorization"):
        kwargs = {
            "files": {"file": ("letter.pdf", b"%PDF-1.7 letter", "application/pdf")},
            "data": {"signatory": "Jo Client"},
        }
    elif path.endswith("/imports"):
        kwargs = {"files": {"file": ("scan.xml", b"<nmaprun/>", "text/xml")}}
    elif path.endswith("/findings/bulk"):
        finding_id = str((ids or {}).get("finding_id", uuid.uuid4()))
        kwargs = {"json": {"ids": [finding_id], "status": "open"}}
    elif method in ("POST", "PATCH", "PUT"):
        kwargs = {"json": BODIES.get(route, {})}
    if user:
        kwargs["headers"] = _auth(user)
    return await client.request(method, path, **kwargs)


@pytest.fixture
def no_side_effects(monkeypatch):
    """Keep requests that are allowed through away from scanners, storage and the internet."""

    async def nothing(*args, **kwargs):
        return {}

    monkeypatch.setattr("app.services.storage.put", nothing)
    for name in ("enrich_cves_batch", "fetch_epss", "fetch_cisa_kev"):
        monkeypatch.setattr(f"app.services.correlation.{name}", nothing)


async def _world(db: AsyncSession, member=None) -> dict:
    """An engagement owned by someone else, with one of everything in it."""
    owner = await _create_user(db, "the_owner", "tester")
    engagement = Engagement(title="Secret", client_name="Acme", owner_id=owner.id)
    db.add(engagement)
    await db.flush()
    run = EngagementRun(engagement_id=engagement.id, status="failed", pipeline_config={})
    finding = Finding(engagement_id=engagement.id, title="Hidden", severity="high")
    scope = ScopeItem(engagement_id=engagement.id, type="domain", value="example.com")
    credential = Credential(
        engagement_id=engagement.id, name="vpn", username="u", secret=secretbox.encrypt("s")
    )
    db.add_all([run, finding, scope, credential])
    if member:
        db.add(EngagementMember(engagement_id=engagement.id, user_id=member.id))
    await db.commit()
    return {
        "engagement_id": engagement.id,
        "run_id": run.id,
        "finding_id": finding.id,
        "scope_item_id": scope.id,
        "credential_id": credential.id,
    }


def test_every_route_is_listed():
    routes = {
        (method.upper(), path)
        for path, methods in app.openapi()["paths"].items()
        for method in methods
    }
    assert routes == set(ACCESS)


@pytest.mark.parametrize(
    "route", [r for r, m in ACCESS.items() if m != PUBLIC], ids=lambda r: " ".join(r)
)
async def test_signed_out_is_refused(client, route):
    assert (await _send(client, route)).status_code == 401


@pytest.mark.parametrize("route,minimum", GATED, ids=_ids(GATED))
async def test_roles_below_the_minimum_are_refused(client, db, route, minimum):
    for name, role in LABEL_TO_ROLE.items():
        if role < minimum:
            user = await _create_user(db, name, name)
            resp = await _send(client, route, user)
            assert resp.status_code == 403, f"{name}: {resp.status_code} {resp.text}"


@pytest.mark.parametrize("route,minimum", SCOPED, ids=_ids(SCOPED))
async def test_outsiders_cannot_reach_an_engagement(client, db, no_side_effects, route, minimum):
    if minimum >= Role.lead:
        pytest.skip("leads reach every engagement")
    outsider = await _create_user(db, "outsider", "tester")
    ids = await _world(db)
    assert (await _send(client, route, outsider, ids)).status_code == 404


@pytest.mark.parametrize("route,minimum", SCOPED, ids=_ids(SCOPED))
async def test_members_can_reach_an_engagement(client, db, no_side_effects, route, minimum):
    member = await _create_user(db, "member", minimum.name)
    ids = await _world(db, member)
    resp = await _send(client, route, member, {**ids, "user_id": member.id})
    owner_only = {
        ("PATCH", E),
        ("DELETE", E),
        ("POST", f"{E}/members"),
        ("DELETE", f"{E}/members/{{user_id}}"),
        ("POST", f"{E}/authorization"),
    }
    if route in owner_only:
        assert resp.status_code == 403
    elif route == ("GET", f"{E}/authorization/letter"):
        assert "letter" in resp.json()["detail"]["detail"]
    elif route in (("GET", f"{R}/artifacts/{{name}}"), ("POST", f"{F}/merge")):
        # Allowed, but the file or the other finding does not exist
        assert "engagement" not in resp.text.lower()
        assert resp.status_code == 404
    else:
        assert resp.status_code not in (401, 403, 404), resp.text


async def test_lists_only_show_what_the_user_may_see(client, db):
    member = await _create_user(db, "member", "viewer")
    outsider = await _create_user(db, "outsider", "tester")
    lead = await _create_user(db, "some_lead", "lead")
    await _world(db, member)
    for user, expected in ((member, 1), (outsider, 0), (lead, 1)):
        resp = await _send(client, ("GET", "/api/engagements"), user)
        assert (resp.json()["total"], len(resp.json()["items"])) == (expected, expected)


async def test_client_can_only_fetch_the_client_report_of_their_engagement(
    client, db, no_side_effects
):
    member = await _create_user(db, "a_client", "client_readonly")
    other = await _create_user(db, "b_client", "client_readonly")
    ids = await _world(db, member)
    url = f"/api/reports/engagements/{ids['engagement_id']}/reports"

    async def fetch(user, kind, version=None):
        return (
            await client.post(
                url,
                json={"report_type": kind, "format": "html", "version": version},
                headers=_auth(user),
            )
        ).status_code

    # Clients get what a lead signed, not work in progress
    assert await fetch(member, "client") == 403
    lead = await _create_user(db, "the_lead", "lead")
    base = f"/api/reports/engagements/{ids['engagement_id']}"
    await client.put(base, json={"summary": "All good."}, headers=_auth(lead))
    assert (await client.post(f"{base}/sign", headers=_auth(lead))).status_code == 201
    released = (await client.get("/api/reports/released", headers=_auth(member))).json()
    assert [(r["title"], r["version"]) for r in released] == [("Secret", 1)]
    assert (await client.get("/api/reports/released", headers=_auth(other))).json() == []
    assert await fetch(member, "client", 1) == 200
    assert await fetch(member, "technical", 1) == 403
    assert await fetch(other, "client", 1) == 404
    assert await fetch(member, "technical") == 403


async def test_owner_manages_members(client, db):
    owner = await _create_user(db, "own", "tester")
    friend = await _create_user(db, "friend", "viewer")
    engagement = Engagement(title="Mine", client_name="", owner_id=owner.id)
    db.add(engagement)
    await db.commit()
    ids = {"engagement_id": engagement.id, "user_id": friend.id}
    headers = _auth(owner)

    assert (await _send(client, ("GET", E), friend, ids)).status_code == 404
    url = f"/api/engagements/{engagement.id}/members"
    for _ in range(2):  # adding twice is harmless
        resp = await client.post(url, json={"user_id": str(friend.id)}, headers=headers)
        assert resp.status_code == 201
    assert [m["username"] for m in (await client.get(url, headers=headers)).json()] == ["friend"]
    assert (await _send(client, ("GET", E), friend, ids)).status_code == 200
    assert (await client.delete(f"{url}/{friend.id}", headers=headers)).status_code == 204
    assert (await _send(client, ("GET", E), friend, ids)).status_code == 404
