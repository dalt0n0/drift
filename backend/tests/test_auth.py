from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import Request

from app.config import get_settings
from app.core.client_ip import get_client_ip
from app.core.limits import limiter
from app.main import app
from app.models import APIKey, AuditEntry
from tests.conftest import get_token

pytestmark = pytest.mark.asyncio


NEW_USER = {
    "username": "newuser",
    "email": "newuser@example.com",
    "full_name": "New User",
    "password": "NewSecurePass1!",
}


async def test_registration_is_closed_by_default(client: AsyncClient):
    resp = await client.post("/api/auth/register", json=NEW_USER)
    assert resp.status_code == 403


async def test_open_registration_gives_the_lowest_role(client: AsyncClient, monkeypatch):
    monkeypatch.setattr("app.routers.auth.settings.OPEN_REGISTRATION", True)

    resp = await client.post("/api/auth/register", json={**NEW_USER, "role": "admin"})
    assert resp.status_code == 422

    resp = await client.post("/api/auth/register", json=NEW_USER)
    assert resp.status_code == 201
    assert resp.json()["role"] == "client_readonly"
    assert "hashed_password" not in resp.json()
    assert await get_token(client, "newuser", NEW_USER["password"])


async def test_login_wrong_password_same_error_as_unknown_user(client: AsyncClient, tester_user):
    resp_wrong_pw = await client.post(
        "/api/auth/login", json={"username": "tester_user", "password": "WrongPassword!"}
    )
    resp_unknown = await client.post(
        "/api/auth/login", json={"username": "nobody_exists", "password": "anything"}
    )
    assert resp_wrong_pw.status_code == 401
    assert resp_unknown.status_code == 401
    assert resp_wrong_pw.json()["detail"]["detail"] == resp_unknown.json()["detail"]["detail"]


async def test_brute_force_lockout(client: AsyncClient, tester_user, db: AsyncSession):
    for _ in range(5):
        r = await client.post(
            "/api/auth/login", json={"username": "tester_user", "password": "wrong"}
        )
        assert r.status_code == 401

    r = await client.post(
        "/api/auth/login", json={"username": "tester_user", "password": "TestPass123!"}
    )
    assert r.status_code == 429

    rows = await db.execute(select(AuditEntry).where(AuditEntry.action == "auth.login.failed"))
    assert len(rows.scalars().all()) == 5


async def test_refresh_token_rotation(client: AsyncClient, tester_user):
    resp = await client.post(
        "/api/auth/login", json={"username": "tester_user", "password": "TestPass123!"}
    )
    assert resp.status_code == 200
    assert "drift_refresh" in resp.cookies

    resp2 = await client.post("/api/auth/refresh")
    assert resp2.status_code == 200
    new_token = resp2.json()["access_token"]
    assert new_token

    # Old refresh cookie replaced
    assert "drift_refresh" in resp2.cookies


async def test_logout_clears_cookie(client: AsyncClient, tester_user):
    await client.post(
        "/api/auth/login", json={"username": "tester_user", "password": "TestPass123!"}
    )
    token = (await client.post("/api/auth/refresh")).json()["access_token"]

    resp = await client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 204


async def test_api_key_create_and_use(client: AsyncClient, tester_user):
    token = await get_token(client, "tester_user")
    headers = {"Authorization": f"Bearer {token}"}

    # Create key
    resp = await client.post(
        "/api/auth/api-keys",
        json={"name": "CI key"},
        headers=headers,
    )
    assert resp.status_code == 201
    data = resp.json()
    raw_key = data["raw_key"]
    key_id = data["id"]
    assert raw_key.startswith("drk_")

    # Use key to authenticate
    resp = await client.get("/api/auth/me", headers={"Authorization": f"Bearer {raw_key}"})
    assert resp.status_code == 200
    assert resp.json()["username"] == "tester_user"

    # Revoke key
    resp = await client.delete(f"/api/auth/api-keys/{key_id}", headers=headers)
    assert resp.status_code == 204

    # Revoked key no longer works
    resp = await client.get("/api/auth/me", headers={"Authorization": f"Bearer {raw_key}"})
    assert resp.status_code == 401


async def test_expired_api_key_is_rejected(client: AsyncClient, tester_user, db: AsyncSession):
    token = await get_token(client, "tester_user")
    resp = await client.post(
        "/api/auth/api-keys",
        json={"name": "short", "expires_days": 1},
        headers={"Authorization": f"Bearer {token}"},
    )
    raw_key = resp.json()["raw_key"]
    await db.execute(update(APIKey).values(expires_at=datetime.now(UTC) - timedelta(minutes=1)))
    await db.commit()

    resp = await client.get("/api/auth/me", headers={"Authorization": f"Bearer {raw_key}"})
    assert resp.status_code == 401


async def test_required_password_change_is_enforced(
    client: AsyncClient, tester_user, db: AsyncSession
):
    tester_user.must_change_password = True
    await db.commit()
    headers = {"Authorization": f"Bearer {await get_token(client, 'tester_user')}"}

    assert (await client.get("/api/engagements", headers=headers)).status_code == 403
    assert (await client.get("/api/auth/me", headers=headers)).status_code == 200

    body = {"current_password": "TestPass123!", "new_password": "TestPass123!"}
    resp = await client.post("/api/auth/change-password", json=body, headers=headers)
    assert resp.status_code == 400

    body["new_password"] = "Different-Pass-42"
    resp = await client.post("/api/auth/change-password", json=body, headers=headers)
    assert resp.status_code == 204
    assert (await client.get("/api/engagements", headers=headers)).status_code == 200


async def test_admin_cannot_set_weak_passwords_or_unknown_roles(client: AsyncClient, admin_user):
    headers = {"Authorization": f"Bearer {await get_token(client, 'admin_user')}"}
    good = {"username": "u1", "email": "u1@example.com", "password": "Fine-Password-1"}

    for bad in ({"password": "x"}, {"password": "a" * 20}, {"role": "operator"}):
        resp = await client.post("/api/users/", json={**good, **bad}, headers=headers)
        assert resp.status_code == 422, bad

    resp = await client.post("/api/users/", json=good, headers=headers)
    assert resp.status_code == 201
    resp = await client.patch(
        f"/api/users/{resp.json()['id']}", json={"password": "short"}, headers=headers
    )
    assert resp.status_code == 422


async def test_login_is_rate_limited(client: AsyncClient, monkeypatch):
    # Count in memory, so the test does not need Redis.
    monkeypatch.setattr(limiter, "_limiter", limiter._fallback_limiter)
    monkeypatch.setattr(limiter, "enabled", True)
    limiter._fallback_storage.reset()

    codes = [
        (
            await client.post(
                "/api/auth/login",
                json={"username": f"nobody{i}", "password": "wrong"},
                # From an untrusted peer this header must not give a fresh allowance.
                headers={"X-Forwarded-For": f"203.0.113.{i}"},
            )
        ).status_code
        for i in range(12)
    ]
    assert codes == [401] * 10 + [429] * 2


@pytest.mark.parametrize(
    "peer,forwarded,expected",
    [
        ("203.0.113.9", "1.2.3.4", "203.0.113.9"),
        ("172.18.0.5", "198.51.100.7", "198.51.100.7"),
        ("172.18.0.5", "1.2.3.4, 198.51.100.7", "198.51.100.7"),
        ("172.18.0.5", "198.51.100.7, 172.18.0.2", "198.51.100.7"),
        ("172.18.0.5", "garbage", "172.18.0.5"),
        ("172.18.0.5", None, "172.18.0.5"),
    ],
)
async def test_forwarded_header_is_trusted_only_from_proxies(
    monkeypatch, peer, forwarded, expected
):
    monkeypatch.setattr(get_settings(), "TRUSTED_PROXIES", "172.16.0.0/12")
    headers = [(b"x-forwarded-for", forwarded.encode())] if forwarded else []
    request = Request({"type": "http", "client": (peer, 1), "headers": headers})
    assert get_client_ip(request) == expected


async def test_app_refuses_to_start_with_example_secrets(monkeypatch):
    monkeypatch.setattr("app.main.settings.JWT_SECRET", "CHANGE_ME_64_BYTE_HEX")
    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        async with app.router.lifespan_context(app):
            pass


async def test_change_password_revokes_sessions(client: AsyncClient, tester_user):
    await client.post(
        "/api/auth/login", json={"username": "tester_user", "password": "TestPass123!"}
    )
    token = await get_token(client, "tester_user")

    resp = await client.post(
        "/api/auth/change-password",
        json={"current_password": "TestPass123!", "new_password": "NewSuperPass99!"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 204

    # Old refresh cookie should no longer work
    resp = await client.post("/api/auth/refresh")
    assert resp.status_code == 401


async def test_me_endpoint(client: AsyncClient, tester_user):
    token = await get_token(client, "tester_user")
    resp = await client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    assert resp.json()["username"] == "tester_user"
    assert resp.json()["role"] == "tester"
