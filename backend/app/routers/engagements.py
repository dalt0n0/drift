"""Engagements: details, members and the authorization letter."""

from __future__ import annotations

import hashlib
import math
import uuid
from datetime import UTC, datetime
from pathlib import PurePath
from urllib.parse import quote

import structlog
from fastapi import APIRouter, File, Form, Query, Request, UploadFile, status
from fastapi.responses import Response
from sqlalchemy import func, select

from app.config import get_settings
from app.core import audit as audit_svc
from app.core.access import (
    get_engagement as load_engagement,
)
from app.core.access import (
    not_found,
    problem,
    require_manager,
    visible_engagements,
)
from app.core.deps import DB, CurrentUser
from app.core.permissions import Role, require_role
from app.models.engagement import Engagement, EngagementStatus
from app.models.finding import Finding
from app.models.member import EngagementMember
from app.models.run import EngagementRun, RunStatus
from app.models.scope import ScopeValidator
from app.models.user import User
from app.schemas.engagement import (
    EngagementCreateRequest,
    EngagementListResponse,
    EngagementResponse,
    EngagementSummaryResponse,
    EngagementUpdateRequest,
    MemberAddRequest,
    MemberResponse,
)
from app.services import storage, vault
from app.services.run_policy import is_closed, passed

logger = structlog.get_logger(__name__)
router = APIRouter(prefix="/engagements", tags=["engagements"])

_MAX_LETTER_BYTES = 20 * 1024 * 1024
# First bytes of each accepted file type
_LETTER_TYPES = {
    b"%PDF-": ("pdf", "application/pdf"),
    b"\x89PNG\r\n\x1a\n": ("png", "image/png"),
    b"\xff\xd8\xff": ("jpg", "image/jpeg"),
}


async def _audit(db, request: Request, user: User, action: str, engagement_id, **fields) -> None:
    await audit_svc.log(
        db,
        action=action,
        actor_id=user.id,
        actor_ip=audit_svc.get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        resource_type="engagement",
        resource_id=str(engagement_id),
        request_id=request.headers.get("x-request-id"),
        **fields,
    )


# ── Details ──────────────────────────────────────────────────────────────────


@router.post("", response_model=EngagementResponse, status_code=status.HTTP_201_CREATED)
async def create_engagement(
    body: EngagementCreateRequest, request: Request, current_user: CurrentUser, db: DB
):
    """Create a new engagement, owned by the caller."""
    require_role(current_user.role, Role.tester)

    engagement = Engagement(
        title=body.title,
        client_name=body.client_name,
        description=body.description,
        start_date=body.start_date,
        end_date=body.end_date,
        owner_id=current_user.id,
        organization_id=body.organization_id,
        status=EngagementStatus.draft.value,
    )
    db.add(engagement)
    await db.flush()
    await _audit(
        db,
        request,
        current_user,
        "engagement.create",
        engagement.id,
        after_state={"title": engagement.title, "client_name": engagement.client_name},
    )
    return engagement


@router.get("", response_model=EngagementListResponse)
async def list_engagements(
    current_user: CurrentUser,
    db: DB,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    status_filter: EngagementStatus | None = Query(None, alias="status"),
    organization_id: uuid.UUID | None = Query(None),
):
    """List the engagements the caller may see."""
    require_role(current_user.role, Role.viewer)

    filters = [visible_engagements(current_user)]
    if status_filter:
        filters.append(Engagement.status == status_filter.value)
    if organization_id:
        filters.append(Engagement.organization_id == organization_id)

    total = await db.scalar(select(func.count(Engagement.id)).where(*filters))
    result = await db.execute(
        select(Engagement)
        .where(*filters)
        .order_by(Engagement.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    items = {e.id: EngagementSummaryResponse.model_validate(e) for e in result.scalars()}
    await _add_counts(db, items)
    return EngagementListResponse(
        items=list(items.values()),
        total=total,
        page=page,
        page_size=page_size,
        pages=math.ceil(total / page_size) or 1,
    )


async def _add_counts(db, items: dict[uuid.UUID, EngagementSummaryResponse]) -> None:
    findings = await db.execute(
        select(Finding.engagement_id, Finding.status, Finding.severity, func.count())
        .where(
            Finding.engagement_id.in_(items),
            Finding.status.in_(("suggested", "open", "confirmed")),
        )
        .group_by(Finding.engagement_id, Finding.status, Finding.severity)
    )
    for engagement_id, state, severity, count in findings:
        item = items[engagement_id]
        if state == "suggested":
            item.to_review += count
        else:
            item.open_findings[severity] = item.open_findings.get(severity, 0) + count
    runs = await db.execute(
        select(EngagementRun.engagement_id, func.count())
        .where(
            EngagementRun.engagement_id.in_(items),
            EngagementRun.status.in_((RunStatus.pending.value, RunStatus.running.value)),
        )
        .group_by(EngagementRun.engagement_id)
    )
    for engagement_id, count in runs:
        items[engagement_id].active_runs = count


@router.get("/{engagement_id}", response_model=EngagementResponse)
async def get_engagement(engagement_id: uuid.UUID, current_user: CurrentUser, db: DB):
    """Get a single engagement by ID."""
    require_role(current_user.role, Role.viewer)
    return await load_engagement(db, current_user, engagement_id)


@router.patch("/{engagement_id}", response_model=EngagementResponse)
async def update_engagement(
    engagement_id: uuid.UUID,
    body: EngagementUpdateRequest,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Update an engagement. Dates can be cleared by sending null."""
    require_role(current_user.role, Role.tester)
    engagement = await load_engagement(db, current_user, engagement_id)
    require_manager(current_user, engagement)

    changes = body.model_dump(exclude_unset=True)
    # Only these may be cleared
    changes = {
        k: v
        for k, v in changes.items()
        if v is not None
        or k
        in (
            "description",
            "start_date",
            "end_date",
            "max_requests_per_second",
            "max_tool_minutes",
        )
    }

    wants_private = changes.get("allow_private_targets", engagement.allow_private_targets)
    if wants_private != engagement.allow_private_targets:
        require_role(current_user.role, Role.lead)
        if wants_private and not ScopeValidator.private_ranges_enabled():
            raise problem(
                status.HTTP_400_BAD_REQUEST,
                "Private Targets Disabled",
                "Set ALLOW_RFC1918=true on the server before allowing "
                "private targets on an engagement.",
            )

    start = changes.get("start_date", engagement.start_date)
    end = changes.get("end_date", engagement.end_date)
    if start and end and end < start:
        raise problem(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Invalid Dates",
            "The end date cannot be before the start date.",
        )

    def snapshot() -> dict:
        return {
            k: v.isoformat() if isinstance(v, datetime) else v
            for k, v in ((k, getattr(engagement, k)) for k in changes)
        }

    before_state = snapshot()
    for field, value in changes.items():
        setattr(engagement, field, value)
    engagement.updated_at = datetime.now(UTC)
    after_state = snapshot()
    if is_closed(engagement):
        # Nothing may keep a client's passwords after the work is done
        after_state["credentials_deleted"] = await vault.purge(db, engagement_id)

    await _audit(
        db,
        request,
        current_user,
        "engagement.update",
        engagement.id,
        before_state=before_state,
        after_state=after_state,
    )
    return engagement


@router.delete("/{engagement_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_engagement(
    engagement_id: uuid.UUID, request: Request, current_user: CurrentUser, db: DB
):
    """Permanently delete an engagement and everything in it."""
    require_role(current_user.role, Role.tester)
    engagement = await load_engagement(db, current_user, engagement_id)
    require_manager(current_user, engagement)

    await _audit(
        db,
        request,
        current_user,
        "engagement.delete",
        engagement.id,
        before_state={"title": engagement.title, "client_name": engagement.client_name},
    )
    await db.delete(engagement)


# ── Members ──────────────────────────────────────────────────────────────────


@router.get("/{engagement_id}/members", response_model=list[MemberResponse])
async def list_members(engagement_id: uuid.UUID, current_user: CurrentUser, db: DB):
    """People added to the engagement. The owner, leads and admins always have access."""
    require_role(current_user.role, Role.viewer)
    await load_engagement(db, current_user, engagement_id)
    result = await db.execute(
        select(EngagementMember)
        .where(EngagementMember.engagement_id == engagement_id)
        .order_by(EngagementMember.added_at)
    )
    return [MemberResponse.from_member(m) for m in result.scalars()]


@router.post(
    "/{engagement_id}/members", response_model=MemberResponse, status_code=status.HTTP_201_CREATED
)
async def add_member(
    engagement_id: uuid.UUID,
    body: MemberAddRequest,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Give a user access to the engagement."""
    require_role(current_user.role, Role.tester)
    engagement = await load_engagement(db, current_user, engagement_id)
    require_manager(current_user, engagement)

    user = await db.get(User, body.user_id)
    if user is None or not user.is_active:
        raise not_found("User")

    member = await db.get(EngagementMember, (engagement_id, user.id))
    if member is None:
        member = EngagementMember(
            engagement_id=engagement_id, user_id=user.id, added_by=current_user.id
        )
        member.user = user
        db.add(member)
        await _audit(
            db,
            request,
            current_user,
            "engagement.member_add",
            engagement_id,
            after_state={"user_id": str(user.id), "username": user.username},
        )
    return MemberResponse.from_member(member)


@router.delete("/{engagement_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_member(
    engagement_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Take away a user's access to the engagement."""
    require_role(current_user.role, Role.tester)
    engagement = await load_engagement(db, current_user, engagement_id)
    require_manager(current_user, engagement)

    member = await db.get(EngagementMember, (engagement_id, user_id))
    if member is None:
        raise not_found("Member")
    await db.delete(member)
    await _audit(
        db,
        request,
        current_user,
        "engagement.member_remove",
        engagement_id,
        before_state={"user_id": str(user_id), "username": member.user.username},
    )


# ── Authorization letter ─────────────────────────────────────────────────────


@router.post("/{engagement_id}/authorization", response_model=EngagementResponse)
async def upload_authorization(
    engagement_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DB,
    file: UploadFile = File(...),
    signatory: str = Form(..., min_length=2, max_length=256),
    expires_at: datetime | None = Form(None),
):
    """Store the client's signed letter. A lead must confirm it again after every upload."""
    require_role(current_user.role, Role.tester)
    engagement = await load_engagement(db, current_user, engagement_id)
    require_manager(current_user, engagement)

    content = await file.read(_MAX_LETTER_BYTES + 1)
    if len(content) > _MAX_LETTER_BYTES:
        raise problem(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "File Too Large", "The limit is 20 MB."
        )
    kind = next((t for magic, t in _LETTER_TYPES.items() if content.startswith(magic)), None)
    if kind is None:
        raise problem(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            "Unsupported File",
            "Upload the letter as a PDF, PNG or JPEG.",
        )
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)

    file_hash = hashlib.sha256(content).hexdigest()
    # Never built from the uploaded name, which the client controls
    key = f"authorization/{engagement_id}/{file_hash}.{kind[0]}"
    try:
        await storage.put(get_settings().MINIO_BUCKET_ARTIFACTS, key, content, kind[1])
    except storage.StorageError as exc:
        logger.error("authorization.store_failed", error=str(exc))
        raise problem(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Storage Unavailable",
            "The letter could not be stored, so nothing was changed. Try again.",
        )

    engagement.authorization_letter_path = key
    engagement.authorization_filename = PurePath(file.filename or f"letter.{kind[0]}").name[:255]
    engagement.authorization_hash = file_hash
    engagement.authorization_signatory = signatory.strip()
    engagement.authorization_expires_at = expires_at
    engagement.authorization_confirmed = False
    engagement.authorization_confirmed_at = None
    engagement.authorization_confirmed_by = None
    engagement.updated_at = datetime.now(UTC)

    await _audit(
        db,
        request,
        current_user,
        "engagement.authorization_uploaded",
        engagement.id,
        after_state={
            "authorization_hash": file_hash,
            "filename": engagement.authorization_filename,
            "signatory": engagement.authorization_signatory,
            "expires_at": expires_at.isoformat() if expires_at else None,
        },
    )
    return engagement


@router.get("/{engagement_id}/authorization/letter")
async def download_authorization(
    engagement_id: uuid.UUID, request: Request, current_user: CurrentUser, db: DB
):
    """Download the stored letter."""
    require_role(current_user.role, Role.tester)
    engagement = await load_engagement(db, current_user, engagement_id)
    if not engagement.authorization_letter_path:
        raise not_found("Authorization letter")
    try:
        content = await storage.get(
            get_settings().MINIO_BUCKET_ARTIFACTS, engagement.authorization_letter_path
        )
    except storage.StorageError as exc:
        logger.error("authorization.read_failed", error=str(exc))
        raise problem(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Storage Unavailable",
            "The letter could not be read. Try again.",
        )
    if hashlib.sha256(content).hexdigest() != engagement.authorization_hash:
        raise problem(
            status.HTTP_409_CONFLICT,
            "Letter Changed",
            "The stored letter does not match the one that was uploaded.",
        )

    await _audit(db, request, current_user, "engagement.authorization_viewed", engagement.id)
    mime = next(
        m for ext, m in _LETTER_TYPES.values() if engagement.authorization_letter_path.endswith(ext)
    )
    name = quote(engagement.authorization_filename or "letter")
    return Response(
        content,
        media_type=mime,
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{name}"},
    )


@router.post("/{engagement_id}/authorization/confirm", response_model=EngagementResponse)
async def confirm_authorization(
    engagement_id: uuid.UUID, request: Request, current_user: CurrentUser, db: DB
):
    """Record that a lead has read the letter and accepts it."""
    require_role(current_user.role, Role.lead)
    engagement = await load_engagement(db, current_user, engagement_id)

    if not engagement.authorization_letter_path:
        raise problem(
            status.HTTP_400_BAD_REQUEST,
            "No Authorization Letter",
            "Upload the signed authorization letter before confirming it.",
        )
    now = datetime.now(UTC)
    if passed(engagement.authorization_expires_at, now):
        raise problem(
            status.HTTP_400_BAD_REQUEST,
            "Authorization Expired",
            "This letter has expired. Upload a current one.",
        )

    engagement.authorization_confirmed = True
    engagement.authorization_confirmed_at = now
    engagement.authorization_confirmed_by = current_user.id
    engagement.updated_at = now

    await _audit(
        db,
        request,
        current_user,
        "engagement.authorization_confirmed",
        engagement.id,
        after_state={
            "authorization_confirmed": True,
            "authorization_hash": engagement.authorization_hash,
            "signatory": engagement.authorization_signatory,
        },
    )
    return engagement
