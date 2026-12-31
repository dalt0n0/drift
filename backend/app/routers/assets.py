"""Assets that tools discovered, and import of results from other tools."""

from __future__ import annotations

import asyncio
import math
import uuid

from fastapi import APIRouter, File, Query, Request, UploadFile, status
from sqlalchemy import func, select

from app.core import audit as audit_svc
from app.core.access import get_engagement, problem
from app.core.deps import DB, CurrentUser
from app.core.permissions import Role, require_role
from app.models.asset import Asset, AssetKind
from app.plugins.scope_guard import ScopePolicy, ScopeViolationError
from app.schemas.asset import AssetListResponse, AssetResponse, ImportResponse
from app.services import importers, results

router = APIRouter(prefix="/engagements/{engagement_id}", tags=["assets"])

_MAX_IMPORT_BYTES = 50 * 1024 * 1024


def _in_scope(scope: ScopePolicy, value: str) -> bool:
    try:
        scope.check(value)
    except ScopeViolationError:
        return False
    return True


@router.get("/assets", response_model=AssetListResponse)
async def list_assets(
    engagement_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    kind: AssetKind | None = Query(None),
    q: str | None = Query(None, max_length=200),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    """Hosts, services and pages found so far."""
    require_role(current_user.role, Role.viewer)
    engagement = await get_engagement(db, current_user, engagement_id)

    match = [Asset.engagement_id == engagement_id]
    if q:
        match.append(Asset.value.icontains(q, autoescape=True))
    counts = await db.execute(select(Asset.kind, func.count()).where(*match).group_by(Asset.kind))
    by_kind = dict(counts.tuples().all())
    if kind:
        match.append(Asset.kind == kind.value)
    total = by_kind.get(kind.value, 0) if kind else sum(by_kind.values())
    rows = await db.scalars(
        select(Asset)
        .where(*match)
        .order_by(Asset.host, Asset.kind, Asset.value)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    scope = await ScopePolicy.load(db, engagement)
    items = []
    for row in rows:
        item = AssetResponse.model_validate(row)
        item.in_scope = _in_scope(scope, row.value if "://" in row.value else row.host)
        items.append(item)
    return AssetListResponse(
        items=items,
        total=total,
        page=page,
        pages=max(1, math.ceil(total / page_size)),
        by_kind=by_kind,
    )


@router.post("/imports", response_model=ImportResponse, status_code=status.HTTP_201_CREATED)
async def import_results(
    engagement_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DB,
    file: UploadFile = File(...),
):
    """Add results from Nmap XML, a Burp XML report or a .nessus file.

    Anything outside the engagement scope is left out.
    """
    require_role(current_user.role, Role.tester)
    engagement = await get_engagement(db, current_user, engagement_id)

    content = await file.read(_MAX_IMPORT_BYTES + 1)
    if len(content) > _MAX_IMPORT_BYTES:
        raise problem(413, "File Too Large", "The limit is 50 MB.")
    try:
        # A large file takes seconds to read, so keep it off the event loop
        source, assets, findings = await asyncio.to_thread(importers.read, content)
    except importers.ImportFormatError as e:
        raise problem(422, "Unsupported File", str(e))

    scope = await ScopePolicy.load(db, engagement)
    unique = {(a.kind, a.value): a for a in assets}.values()
    kept_assets = [a for a in unique if _in_scope(scope, a.value if "://" in a.value else a.host)]
    merged = {f.fingerprint(): f for f in findings if f.title}.values()
    kept_findings = [f for f in merged if _in_scope(scope, f.target)]

    place = (engagement_id, None, f"import:{source}")
    new_assets = await results.save_assets(db, *place, kept_assets)
    new_findings = len(await results.save_findings(db, *place, kept_findings))
    summary = ImportResponse(
        source=source,
        new_assets=new_assets,
        new_findings=new_findings,
        known=len(kept_assets) + len(kept_findings) - new_assets - new_findings,
        out_of_scope=len(unique) + len(merged) - len(kept_assets) - len(kept_findings),
    )
    await audit_svc.log(
        db,
        action="engagement.import",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        resource_type="engagement",
        resource_id=str(engagement_id),
        after_state=summary.model_dump(),
        request_id=request.headers.get("x-request-id"),
    )
    return summary
