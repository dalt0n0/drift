"""Who may see and change an engagement. Every router and the WebSocket use this module.

Leads and admins reach every engagement. Everyone else reaches only the ones they
own or have been added to. An engagement a user cannot reach is reported as not
found, so its existence is not revealed.
"""

from __future__ import annotations

import uuid

from fastapi import HTTPException, status
from sqlalchemy import ColumnElement, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.permissions import Role, role_from_str
from app.models.engagement import Engagement
from app.models.finding import Finding
from app.models.member import EngagementMember
from app.models.run import EngagementRun
from app.models.user import User


def problem(status_code: int, title: str, detail: str, **extra) -> HTTPException:
    """An error in the shape the API uses everywhere."""
    return HTTPException(
        status_code=status_code,
        detail={
            "type": "about:blank",
            "title": title,
            "status": status_code,
            "detail": detail,
            **extra,
        },
    )


def not_found(what: str) -> HTTPException:
    return problem(status.HTTP_404_NOT_FOUND, "Not Found", f"{what} not found.")


def sees_everything(user: User) -> bool:
    try:
        return role_from_str(user.role) >= Role.lead
    except ValueError:
        return False


def visible_engagements(user: User) -> ColumnElement[bool]:
    """SQL condition on Engagement that is true for the engagements ``user`` may see."""
    if sees_everything(user):
        return true()
    return or_(
        Engagement.owner_id == user.id,
        Engagement.id.in_(
            select(EngagementMember.engagement_id).where(EngagementMember.user_id == user.id)
        ),
    )


async def get_engagement(db: AsyncSession, user: User, engagement_id: uuid.UUID) -> Engagement:
    result = await db.execute(
        select(Engagement).where(Engagement.id == engagement_id, visible_engagements(user))
    )
    engagement = result.scalar_one_or_none()
    if engagement is None:
        raise not_found("Engagement")
    return engagement


def require_manager(user: User, engagement: Engagement) -> None:
    """Only the owner, a lead or an admin may change the engagement itself."""
    if not sees_everything(user) and engagement.owner_id != user.id:
        raise problem(
            status.HTTP_403_FORBIDDEN,
            "Forbidden",
            "Only the engagement owner, a lead or an admin can do this.",
        )


async def get_run(db: AsyncSession, user: User, run_id: uuid.UUID) -> EngagementRun:
    result = await db.execute(
        select(EngagementRun)
        .join(Engagement, Engagement.id == EngagementRun.engagement_id)
        .where(EngagementRun.id == run_id, visible_engagements(user))
    )
    run = result.scalar_one_or_none()
    if run is None:
        raise not_found("Run")
    return run


async def get_finding(db: AsyncSession, user: User, finding_id: uuid.UUID) -> Finding:
    result = await db.execute(
        select(Finding)
        .join(Engagement, Engagement.id == Finding.engagement_id)
        .where(Finding.id == finding_id, visible_engagements(user))
    )
    finding = result.scalar_one_or_none()
    if finding is None:
        raise not_found("Finding")
    return finding


async def may_see_engagement(db: AsyncSession, user: User, engagement_id: uuid.UUID) -> bool:
    found = await db.scalar(
        select(Engagement.id).where(Engagement.id == engagement_id, visible_engagements(user))
    )
    return found is not None
