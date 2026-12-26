from __future__ import annotations

import asyncio
import os
import tempfile
from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

# The models use Postgres-only types, so the tests need a real Postgres database.
# Every table in it is dropped after each test.
TEST_DB_URL = os.environ.get("TEST_DATABASE_URL", "")
if not TEST_DB_URL or "test" not in (make_url(TEST_DB_URL).database or ""):
    raise pytest.UsageError(
        "Set TEST_DATABASE_URL to an empty Postgres database with 'test' in its name, e.g. "
        "postgresql+asyncpg://user:password@localhost:5432/drift_test"
    )

# Must be set before the app is imported.
os.environ["DATABASE_URL"] = TEST_DB_URL
os.environ["AUDIT_LOG_PATH"] = str(Path(tempfile.mkdtemp(prefix="drift-test-")) / "audit.jsonl")
os.environ.pop("ALLOW_RFC1918", None)

from app.core.limits import limiter
from app.database import Base, get_db
from app.main import app
from app.models.user import User
from app.models import (  # noqa: F401
    AuditEntry, Engagement, EngagementRun, ScopeItem, RefreshToken, APIKey, LoginAttempt,
)
from app.core.security import hash_password

_test_engine = create_async_engine(TEST_DB_URL, poolclass=NullPool)
_TestSession = async_sessionmaker(_test_engine, expire_on_commit=False)


@pytest.fixture(scope="session")
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest_asyncio.fixture(scope="function", autouse=True)
async def setup_db():
    async with _test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with _test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest_asyncio.fixture
async def db() -> AsyncGenerator[AsyncSession, None]:
    async with _TestSession() as session:
        yield session


async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
    async with _TestSession() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


app.dependency_overrides[get_db] = override_get_db


@pytest.fixture(autouse=True)
def isolate_from_services(monkeypatch):
    """Tests share one client address, and must not reach Redis or real DNS."""
    monkeypatch.setattr(limiter, "enabled", False)
    monkeypatch.setattr("app.services.run_executor.AsyncSessionLocal", _TestSession)

    async def no_records(host: str) -> list[str]:
        return []

    monkeypatch.setattr("app.plugins.scope_guard.resolve_host", no_records)


@pytest_asyncio.fixture
async def client() -> AsyncGenerator[AsyncClient, None]:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _create_user(db: AsyncSession, username: str, role: str, password: str = "TestPass123!") -> User:
    user = User(
        username=username,
        email=f"{username}@test.local",
        full_name=username.title(),
        role=role,
        hashed_password=hash_password(password),
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user


@pytest_asyncio.fixture
async def admin_user(db: AsyncSession) -> User:
    return await _create_user(db, "admin_user", "admin")


@pytest_asyncio.fixture
async def lead_user(db: AsyncSession) -> User:
    return await _create_user(db, "lead_user", "lead")


@pytest_asyncio.fixture
async def tester_user(db: AsyncSession) -> User:
    return await _create_user(db, "tester_user", "tester")


@pytest_asyncio.fixture
async def viewer_user(db: AsyncSession) -> User:
    return await _create_user(db, "viewer_user", "viewer")


async def get_token(client: AsyncClient, username: str, password: str = "TestPass123!") -> str:
    resp = await client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200
    return resp.json()["access_token"]
