"""Vault: logins that the client provided or that testing uncovered."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Request, status
from sqlalchemy import select

from app.core import audit as audit_svc
from app.core import secretbox
from app.core.access import get_engagement, problem
from app.core.deps import DB, CurrentUser
from app.core.permissions import Role, require_role
from app.models.credential import Credential
from app.models.user import User
from app.schemas.credential import (
    CredentialCreateRequest,
    CredentialResponse,
    CredentialSecretResponse,
)
from app.services import vault
from app.services.run_policy import is_closed

router = APIRouter(prefix="/engagements/{engagement_id}/credentials", tags=["credentials"])


async def _audit(db: DB, request: Request, user: User, action: str, credential: Credential) -> None:
    await audit_svc.log(
        db,
        action=f"credential.{action}",
        actor_id=user.id,
        actor_ip=audit_svc.get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        resource_type="credential",
        resource_id=str(credential.id),
        after_state={
            "engagement_id": str(credential.engagement_id),
            "name": credential.name,
            "username": credential.username,
        },
        request_id=request.headers.get("x-request-id"),
    )


@router.get("", response_model=list[CredentialResponse])
async def list_credentials(engagement_id: uuid.UUID, current_user: CurrentUser, db: DB):
    require_role(current_user.role, Role.tester)
    await get_engagement(db, current_user, engagement_id)
    rows = await db.scalars(
        select(Credential)
        .where(Credential.engagement_id == engagement_id)
        .order_by(Credential.name)
    )
    return list(rows)


@router.post("", response_model=CredentialResponse, status_code=status.HTTP_201_CREATED)
async def add_credential(
    engagement_id: uuid.UUID,
    body: CredentialCreateRequest,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    require_role(current_user.role, Role.tester)
    engagement = await get_engagement(db, current_user, engagement_id)
    if is_closed(engagement):
        raise problem(409, "Engagement Closed", "Credentials are deleted when it is closed.")
    taken = await db.scalar(
        select(Credential.id).where(
            Credential.engagement_id == engagement_id, Credential.name == body.name
        )
    )
    if taken:
        raise problem(409, "Name Taken", "This engagement already has a credential of that name.")
    credential = Credential(
        engagement_id=engagement_id,
        name=body.name,
        username=body.username,
        secret=secretbox.encrypt(body.secret),
        notes=body.notes,
        created_by=current_user.id,
    )
    db.add(credential)
    await db.flush()
    await _audit(db, request, current_user, "create", credential)
    return credential


@router.post("/{credential_id}/reveal", response_model=CredentialSecretResponse)
async def reveal_credential(
    engagement_id: uuid.UUID,
    credential_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Show the secret. Every use is recorded in the audit log."""
    require_role(current_user.role, Role.tester)
    await get_engagement(db, current_user, engagement_id)
    credential = await vault.load(db, engagement_id, credential_id)
    secret = vault.reveal(credential)
    await _audit(db, request, current_user, "reveal", credential)
    return CredentialSecretResponse(secret=secret)


@router.delete("/{credential_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_credential(
    engagement_id: uuid.UUID,
    credential_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    require_role(current_user.role, Role.tester)
    await get_engagement(db, current_user, engagement_id)
    credential = await vault.load(db, engagement_id, credential_id)
    await _audit(db, request, current_user, "delete", credential)
    await db.delete(credential)
