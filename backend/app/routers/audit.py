"""Audit log router: searchable, filterable, paginated, exportable (admin only)."""

from __future__ import annotations

import csv
import io
import math
from datetime import UTC, datetime
from uuid import UUID

import structlog
from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from sqlalchemy import and_, func, select

from app.core.audit import verify_chain
from app.core.deps import DB, CurrentUser
from app.core.permissions import Role, require_role
from app.models.audit import AuditEntry
from app.models.user import User
from app.schemas.audit import AuditEntryResponse, AuditListResponse, IntegrityCheckResponse
from app.services.reporting import plain_cell

log = structlog.get_logger(__name__)
_MAX_EXPORT = 100_000
router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=AuditListResponse)
async def list_audit_entries(
    request: Request,
    current_user: CurrentUser,
    db: DB,
    actor_id: UUID | None = Query(None),
    action: str | None = Query(None),
    resource_type: str | None = Query(None),
    resource_id: str | None = Query(None),
    outcome: str | None = Query(None),
    from_time: datetime | None = Query(None),
    to_time: datetime | None = Query(None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
    export_format: str | None = Query(None, pattern="^(json|csv)$"),
):
    """List audit log entries with filtering, pagination, and export."""
    require_role(current_user.role, Role.admin)

    filters = []

    if actor_id:
        filters.append(AuditEntry.actor_id == actor_id)
    if action:
        filters.append(AuditEntry.action.ilike(f"%{action}%"))
    if resource_type:
        filters.append(AuditEntry.resource_type == resource_type)
    if resource_id:
        filters.append(AuditEntry.resource_id == resource_id)
    if outcome:
        filters.append(AuditEntry.outcome == outcome)
    if from_time:
        filters.append(AuditEntry.timestamp >= from_time)
    if to_time:
        filters.append(AuditEntry.timestamp <= to_time)

    base_query = select(AuditEntry)
    count_query = select(func.count(AuditEntry.id))

    if filters:
        base_query = base_query.where(and_(*filters))
        count_query = count_query.where(and_(*filters))

    total_result = await db.execute(count_query)
    total = total_result.scalar_one()

    # Ordered by seq: entries written in the same instant keep their order
    query = (
        base_query.add_columns(User.username)
        .outerjoin(User, User.id == AuditEntry.actor_id)
        .order_by(AuditEntry.seq.desc())
    )
    if export_format:
        query = query.limit(_MAX_EXPORT)  # all pages
    else:
        query = query.offset((page - 1) * page_size).limit(page_size)
    entries = []
    for entry, username in await db.execute(query):
        item = AuditEntryResponse.model_validate(entry)
        item.actor_name = username
        entries.append(item)

    # CSV export
    if export_format == "csv":
        output = io.StringIO()
        fieldnames = [
            "id",
            "timestamp",
            "actor_id",
            "actor_name",
            "actor_ip",
            "user_agent",
            "action",
            "resource_type",
            "resource_id",
            "outcome",
            "request_id",
            "session_id",
            "chain_hash",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        for entry in entries:
            writer.writerow(
                {
                    "id": str(entry.id),
                    "timestamp": entry.timestamp.isoformat(),
                    "actor_id": str(entry.actor_id) if entry.actor_id else "",
                    "actor_name": plain_cell(entry.actor_name or ""),
                    "actor_ip": entry.actor_ip or "",
                    "user_agent": plain_cell(entry.user_agent or ""),
                    "action": entry.action,
                    "resource_type": entry.resource_type or "",
                    "resource_id": plain_cell(entry.resource_id or ""),
                    "outcome": entry.outcome,
                    "request_id": plain_cell(entry.request_id or ""),
                    "session_id": entry.session_id or "",
                    "chain_hash": entry.chain_hash,
                }
            )
        csv_content = output.getvalue()
        return Response(
            content=csv_content,
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=audit_export.csv"},
        )

    return AuditListResponse(
        items=entries,
        total=total,
        page=page,
        page_size=page_size,
        pages=math.ceil(total / page_size) if total > 0 else 1,
    )


@router.get("/integrity", response_model=IntegrityCheckResponse)
async def check_chain_integrity(
    current_user: CurrentUser,
    db: DB,
):
    """Verify the audit log hash chain integrity."""
    require_role(current_user.role, Role.admin)

    is_valid, message = await verify_chain(db)
    count_result = await db.execute(select(func.count(AuditEntry.id)))
    entries_checked = count_result.scalar_one()

    return IntegrityCheckResponse(
        timestamp=datetime.now(UTC),
        valid=is_valid,
        message=message if message else "Audit chain integrity verified successfully.",
        entries_checked=entries_checked,
    )


@router.get("/{entry_id}", response_model=AuditEntryResponse)
async def get_audit_entry(
    entry_id: UUID,
    current_user: CurrentUser,
    db: DB,
):
    """Get a specific audit log entry by ID."""
    require_role(current_user.role, Role.admin)

    result = await db.execute(select(AuditEntry).where(AuditEntry.id == entry_id))
    entry = result.scalar_one_or_none()
    if not entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "type": "about:blank",
                "title": "Not Found",
                "status": 404,
                "detail": "Audit entry not found.",
            },
        )
    return AuditEntryResponse.model_validate(entry)
