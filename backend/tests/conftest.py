from __future__ import annotations

import asyncio
import base64
import os
import tempfile
from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
import pytest_asyncio
from argon2 import PasswordHasher
from httpx import ASGITransport, AsyncClient
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

# The models use Postgres-only types, so the tests need a real Postgres database.
# Everything in it is deleted.
TEST_DB_URL = os.environ.get("TEST_DATABASE_URL", "")
if not TEST_DB_URL or "test" not in (make_url(TEST_DB_URL).database or ""):
    raise pytest.UsageError(
        "Set TEST_DATABASE_URL to an empty Postgres database with 'test' in its name, e.g. "
        "postgresql+asyncpg://user:password@localhost:5432/drift_test"
    )

# Must be set before the app is imported.
os.environ["DATABASE_URL"] = TEST_DB_URL
os.environ["AUDIT_LOG_PATH"] = str(Path(tempfile.mkdtemp(prefix="drift-test-")) / "audit.jsonl")
os.environ["VAULT_MASTER_KEY"] = base64.urlsafe_b64encode(os.urandom(32)).decode()
os.environ.pop("ALLOW_RFC1918", None)

from app.config import get_settings
from app.core import security
from app.core.limits import limiter
from app.core.security import hash_password
from app.database import Base, get_db
from app.main import app
from app.models import (  # noqa: F401
    APIKey,
    AuditEntry,
    Engagement,
    EngagementRun,
    LoginAttempt,
    RefreshToken,
    ScopeItem,
)
from app.models.user import User
from app.plugins.manifest import registry
from app.plugins.registry import register_all_plugins
from app.plugins.tool_runner import ToolResult

_test_engine = create_async_engine(TEST_DB_URL, poolclass=NullPool)
_TestSession = async_sessionmaker(_test_engine, expire_on_commit=False)


# Real hashing settings would take most of the test run
security._ph = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
_tables_ready = False


@pytest.fixture(scope="session")
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest_asyncio.fixture(scope="function", autouse=True)
async def setup_db():
    global _tables_ready
    async with _test_engine.begin() as conn:
        if not _tables_ready:
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)
            _tables_ready = True
    yield
    async with _test_engine.begin() as conn:
        # Deleting is much faster than TRUNCATE on nearly empty tables
        for table in reversed(Base.metadata.sorted_tables):
            await conn.execute(table.delete())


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
    monkeypatch.setattr("app.database.AsyncSessionLocal", _TestSession)
    monkeypatch.setattr(get_settings(), "ENRICH_CVES", False)

    async def no_records(host: str) -> list[str]:
        return []

    monkeypatch.setattr("app.plugins.scope_guard.resolve_host", no_records)


@pytest.fixture
def fake_storage(monkeypatch) -> dict:
    """Object storage kept in a dict."""
    objects: dict = {}

    async def put(bucket, key, data, content_type):
        objects[bucket, key] = data

    async def get(bucket, key):
        return objects[bucket, key]

    monkeypatch.setattr("app.services.storage.put", put)
    monkeypatch.setattr("app.services.storage.get", get)
    return objects


@pytest_asyncio.fixture
async def client() -> AsyncGenerator[AsyncClient, None]:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _create_user(
    db: AsyncSession, username: str, role: str, password: str = "TestPass123!"
) -> User:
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


@pytest.fixture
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
        return True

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
