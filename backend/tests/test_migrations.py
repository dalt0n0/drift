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
    " created_at, updated_at) VALUES (gen_random_uuid(), gen_random_uuid(), 'Old', '', 'low', '{}', false, '{}',"
    " 'https://shop.example.com:8443/a', '{}', 'open', '', '{}', now(), now())"
)

# For this transaction. The findings need no engagement then
_NO_FOREIGN_KEYS = text("SET LOCAL session_replication_role = replica")


async def test_findings_get_a_host_and_the_previous_version_keeps_working():
    config = Config("alembic.ini")
    config.attributes["configure_logger"] = False
    async with _test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    try:
        await asyncio.to_thread(command.upgrade, config, "010")
        async with _test_engine.begin() as conn:
            await conn.execute(_NO_FOREIGN_KEYS)
            await conn.execute(_OLD_FINDING)
        await asyncio.to_thread(command.upgrade, config, "011")
        async with _test_engine.begin() as conn:
            await conn.execute(_NO_FOREIGN_KEYS)
            await conn.execute(_OLD_FINDING)
            hosts = await conn.scalars(text("SELECT host FROM findings ORDER BY host"))
            assert hosts.all() == ["", "shop.example.com"]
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
