"""Credentials for the systems under test."""

from __future__ import annotations

import uuid

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import secretbox
from app.core.access import not_found, problem
from app.models.credential import Credential
from app.models.run import EngagementRun


async def load(db: AsyncSession, engagement_id: uuid.UUID, credential_id: uuid.UUID) -> Credential:
    credential = await db.scalar(
        select(Credential).where(
            Credential.id == credential_id, Credential.engagement_id == engagement_id
        )
    )
    if credential is None:
        raise not_found("Credential")
    return credential


def reveal(credential: Credential) -> str:
    try:
        return secretbox.decrypt(credential.secret)
    except secretbox.SecretError as e:
        raise problem(409, "Secret Not Readable", str(e))


async def count(db: AsyncSession, engagement_id: uuid.UUID) -> int:
    return await db.scalar(
        select(func.count(Credential.id)).where(Credential.engagement_id == engagement_id)
    )


async def purge(db: AsyncSession, engagement_id: uuid.UUID) -> int:
    """Delete every stored secret of a closed engagement, including those kept with its runs."""
    deleted = await db.execute(delete(Credential).where(Credential.engagement_id == engagement_id))
    await db.execute(
        update(EngagementRun)
        .where(
            EngagementRun.engagement_id == engagement_id,
            EngagementRun.pipeline_config.has_key("secrets"),
        )
        .values(pipeline_config=EngagementRun.pipeline_config.op("-")("secrets"))
        .execution_options(synchronize_session=False)
    )
    return deleted.rowcount
