"""The migrations must build exactly the schema that the models describe."""

import asyncio

from sqlalchemy import text

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from app.database import Base

from .conftest import _test_engine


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
