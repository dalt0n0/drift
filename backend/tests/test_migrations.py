"""The migrations must build exactly the schema that the models describe."""

import asyncio

from sqlalchemy import text

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from app.database import Base

from .conftest import _test_engine

# What the version before migration 011 writes: it does not know the column "host"
_OLD_FINDING = text(
    "INSERT INTO findings (id, engagement_id, title, description, severity, cve_ids, cisa_kev,"
    " attack_technique_ids, affected_target, evidence, status, discovered_by, deduplicated_from,"
    " created_at, updated_at) SELECT gen_random_uuid(), id, 'Old', '', 'low', '{}', false, '{}',"
    " :target, CAST(:evidence AS jsonb), 'open', '', '{}', now(), now() FROM engagements"
)

_OLD_USER = text(
    "INSERT INTO users (id, username, email, full_name, hashed_password, role, is_active,"
    " created_at, updated_at) VALUES (gen_random_uuid(), 'old', 'old@test.example', 'Old', '',"
    " 'lead', true, now(), now())"
)
_OLD_ENGAGEMENT = text(
    "INSERT INTO engagements (id, title, client_name, status, owner_id, authorization_confirmed,"
    " created_at, updated_at) SELECT gen_random_uuid(), 'Old', 'Old', 'active', id, false, now(),"
    " now() FROM users"
)


async def test_findings_get_a_host_and_the_previous_version_keeps_working():
    config = Config("alembic.ini")
    config.attributes["configure_logger"] = False
    async with _test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    try:
        await asyncio.to_thread(command.upgrade, config, "010")
        async with _test_engine.begin() as conn:
            await conn.execute(_OLD_USER)
            await conn.execute(_OLD_ENGAGEMENT)
            await conn.execute(
                _OLD_FINDING, {"target": "https://a.example:8443/a", "evidence": "{}"}
            )
            await conn.execute(
                _OLD_FINDING, {"target": "2001:db8::1:443", "evidence": '{"plugin": "testssl"}'}
            )
        await asyncio.to_thread(command.upgrade, config, "011")
        async with _test_engine.begin() as conn:
            await conn.execute(_OLD_FINDING, {"target": "b.example", "evidence": "{}"})
            rows = await conn.execute(
                text("SELECT affected_target, host FROM findings ORDER BY affected_target")
            )
            assert sorted(rows.tuples()) == [
                ("[2001:db8::1]:443", "2001:db8::1"),
                ("b.example", ""),
                ("https://a.example:8443/a", "a.example"),
            ]
    finally:
        async with _test_engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.run_sync(Base.metadata.create_all)


async def test_migrations_match_models_and_can_be_undone():
    config = Config("alembic.ini")
    config.attributes["configure_logger"] = False
    async with _test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)

    try:
        # Alembic starts its own event loop, so it needs its own thread
        await asyncio.to_thread(command.upgrade, config, "head")
        async with _test_engine.connect() as conn:
            diff = await conn.run_sync(
                lambda c: compare_metadata(
                    MigrationContext.configure(c, opts={"compare_type": True}), Base.metadata
                )
            )
        assert diff == []
        await asyncio.to_thread(command.downgrade, config, "base")
    finally:
        async with _test_engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.run_sync(Base.metadata.create_all)
