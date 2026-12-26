from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Annotated

import structlog
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import contains_eager

from app.core.permissions import Role, require_role
from app.core.security import decode_access_token
from app.database import get_db
from app.models.user import APIKey, User

logger = structlog.get_logger(__name__)

_bearer = HTTPBearer(auto_error=False)

# "function" commits before the response is sent. The default would answer first,
# so a client could read stale data and a background scan could miss its own run.
DB = Annotated[AsyncSession, Depends(get_db, scope="function")]


async def get_current_user(
    request: Request,
    db: DB,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> User:
    """
    Accepts either:
      - Bearer <JWT access token>
      - Bearer drk_<API key>
    """
    exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if credentials is None:
        raise exc

    token = credentials.credentials

    # ── API key path ───────────────────────────────────────────────────────────
    if token.startswith("drk_"):
        key_hash = hashlib.sha256(token.encode()).hexdigest()
        result = await db.execute(
            select(APIKey)
            .where(APIKey.key_hash == key_hash, APIKey.is_active.is_(True))
            .join(APIKey.user)
            .options(contains_eager(APIKey.user))
        )
        api_key = result.scalar_one_or_none()
        if api_key is None:
            raise exc
        now = datetime.now(UTC)
        if api_key.expires_at is not None and api_key.expires_at <= now:
            raise exc
        user = api_key.user
        if not user.is_active:
            raise exc
        # Update last_used_at lazily (fire-and-forget style via flush)
        api_key.last_used_at = now
        return user

    # ── JWT path ───────────────────────────────────────────────────────────────
    payload = decode_access_token(token)
    if payload is None:
        raise exc

    user_id: str | None = payload.get("sub")
    if user_id is None:
        raise exc

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise exc

    return user


async def get_current_active_user(
    user: User = Depends(get_current_user),
) -> User:
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Inactive account")
    return user


async def get_ready_user(user: User = Depends(get_current_active_user)) -> User:
    """Block everything else until a required password change is done."""
    if user.must_change_password:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "type": "about:blank",
                "title": "Password Change Required",
                "status": 403,
                "detail": "Change your password before continuing.",
            },
        )
    return user


# For the few endpoints that must work before a required password change.
SignedInUser = Annotated[User, Depends(get_current_active_user)]
# For everything else.
CurrentUser = Annotated[User, Depends(get_ready_user)]


def require_min_role(minimum: Role):
    """Returns a FastAPI dependency that enforces a minimum role."""

    async def _check(user: CurrentUser) -> User:
        require_role(user.role, minimum)
        return user

    return Depends(_check)
