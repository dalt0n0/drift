"""Engagement run management router."""
# No "from __future__ import annotations" here: FastAPI cannot resolve postponed
# annotations on endpoints wrapped by @limiter.limit.

import math
import uuid

import structlog
from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import Response
from sqlalchemy import func, select

from app.config import get_settings
from app.core import audit as audit_svc
from app.core.access import get_engagement, not_found, problem
from app.core.access import get_run as load_run
from app.core.deps import DB, CurrentUser
from app.core.limits import RUN_LIMIT, limiter
from app.core.permissions import Role, require_role
from app.models.run import EngagementRun, RunEvent, RunStatus
from app.plugins.base import artifact_prefix
from app.plugins.manifest import PluginNotFoundError
from app.schemas.engagement import (
    DryRunResponse,
    RunCreateRequest,
    RunEventResponse,
    RunListResponse,
    RunResponse,
    RunResumeRequest,
)
from app.services import storage, vault
from app.services.orchestrator import AuthorizationNotConfirmedError, OrchestratorService
from app.services.run_plan import run_targets

logger = structlog.get_logger(__name__)
router = APIRouter(tags=["runs"])


async def _params(db, engagement_id: uuid.UUID, body: RunCreateRequest) -> dict | None:
    """The requested parameters, with the stored credential filled in."""
    if body.credential_id is None:
        return body.params
    credential = await vault.load(db, engagement_id, body.credential_id)
    return {
        **(body.params or {}),
        "username": credential.username,
        "password": vault.reveal(credential),
    }


@router.post(
    "/engagements/{engagement_id}/runs",
    response_model=RunResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit(RUN_LIMIT)
async def create_run(
    engagement_id: uuid.UUID,
    body: RunCreateRequest,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Create a new run for an engagement."""
    require_role(current_user.role, Role.tester)
    await get_engagement(db, current_user, engagement_id)

    orch = OrchestratorService(db)
    try:
        run = await orch.create_run(
            engagement_id=engagement_id,
            triggered_by=current_user.id,
            plugin_names=body.plugin_names,
            safe_mode=body.safe_mode,
            params=await _params(db, engagement_id, body),
            chain=body.chain,
            requests_per_second=body.requests_per_second,
            targets=body.targets,
        )
    except PluginNotFoundError as e:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "type": "about:blank",
                "title": "Unknown Tool",
                "status": 422,
                "detail": str(e),
            },
        )
    except AuthorizationNotConfirmedError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "type": "about:blank",
                "title": "Authorization Required",
                "status": 403,
                "detail": str(e),
            },
        )

    await audit_svc.log(
        db,
        action="run.create",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        resource_type="engagement_run",
        resource_id=str(run.id),
        after_state={
            "engagement_id": str(engagement_id),
            "safe_mode": body.safe_mode,
            "plugins": body.plugin_names,
            "targets": run_targets(run.pipeline_config),
            "requests_per_second": body.requests_per_second,
            "credential_id": str(body.credential_id) if body.credential_id else None,
        },
        request_id=request.headers.get("x-request-id"),
    )

    return run


@router.get("/engagements/{engagement_id}/runs", response_model=RunListResponse)
async def list_engagement_runs(
    engagement_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    active: bool = Query(default=False, description="Only runs that are waiting or running"),
):
    """List the runs of an engagement, newest first."""
    require_role(current_user.role, Role.viewer)
    await get_engagement(db, current_user, engagement_id)

    query = select(EngagementRun).where(EngagementRun.engagement_id == engagement_id)
    count_query = select(func.count(EngagementRun.id)).where(
        EngagementRun.engagement_id == engagement_id
    )
    if active:
        is_active = EngagementRun.status.in_([RunStatus.pending.value, RunStatus.running.value])
        query, count_query = query.where(is_active), count_query.where(is_active)

    total_result = await db.execute(count_query)
    total = total_result.scalar_one()

    offset = (page - 1) * page_size
    result = await db.execute(
        query.order_by(EngagementRun.created_at.desc()).offset(offset).limit(page_size)
    )
    runs = result.scalars().all()

    return RunListResponse(
        items=[RunResponse.model_validate(r) for r in runs],
        total=total,
        page=page,
        page_size=page_size,
        pages=math.ceil(total / page_size) if total > 0 else 1,
    )


@router.post(
    "/engagements/{engagement_id}/runs/dry-run",
    response_model=DryRunResponse,
)
async def dry_run(
    engagement_id: uuid.UUID,
    body: RunCreateRequest,
    current_user: CurrentUser,
    db: DB,
):
    """Preview an execution plan without creating a run."""
    require_role(current_user.role, Role.tester)
    await get_engagement(db, current_user, engagement_id)

    orch = OrchestratorService(db)
    try:
        result = await orch.dry_run(
            engagement_id=engagement_id,
            plugin_names=body.plugin_names,
            safe_mode=body.safe_mode,
            params=await _params(db, engagement_id, body),
            chain=body.chain,
            requests_per_second=body.requests_per_second,
            targets=body.targets,
        )
    except PluginNotFoundError as e:
        raise problem(422, "Unknown Tool", str(e))

    return DryRunResponse(**result)


@router.get("/runs/{run_id}", response_model=RunResponse)
async def get_run(
    run_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
):
    """Get a specific run by ID."""
    require_role(current_user.role, Role.viewer)
    return await load_run(db, current_user, run_id)


@router.post(
    "/runs/{run_id}/retry",
    response_model=RunResponse,
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit(RUN_LIMIT)
async def retry_run(
    run_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Create a fresh run with the same plugin/params configuration."""
    require_role(current_user.role, Role.tester)
    await load_run(db, current_user, run_id)

    orch = OrchestratorService(db)
    try:
        run = await orch.retry_run(run_id, triggered_by=current_user.id)
    except AuthorizationNotConfirmedError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "type": "about:blank",
                "title": "Authorization Required",
                "status": 403,
                "detail": str(e),
            },
        )

    await audit_svc.log(
        db,
        action="run.retry",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        resource_type="engagement_run",
        resource_id=str(run.id),
        after_state={"retried_from": str(run_id)},
        request_id=request.headers.get("x-request-id"),
    )

    return run


@router.post("/runs/{run_id}/resume", response_model=RunResponse)
async def resume_run(
    run_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DB,
    body: RunResumeRequest | None = None,
):
    """Continue a stopped or failed run, with all or some of the tools that did not succeed."""
    body = body or RunResumeRequest()
    require_role(current_user.role, Role.tester)
    await load_run(db, current_user, run_id)

    orch = OrchestratorService(db)
    try:
        run = await orch.resume_run(run_id, body.tools, body.requests_per_second)
    except AuthorizationNotConfirmedError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "type": "about:blank",
                "title": "Authorization Required",
                "status": 403,
                "detail": str(e),
            },
        )

    await audit_svc.log(
        db,
        action="run.resume",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        resource_type="engagement_run",
        resource_id=str(run.id),
        after_state=body.model_dump(exclude_none=True),
        request_id=request.headers.get("x-request-id"),
    )

    return run


@router.post("/runs/{run_id}/cancel", response_model=RunResponse)
async def cancel_run(
    run_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Cancel a pending or running run."""
    require_role(current_user.role, Role.tester)
    await load_run(db, current_user, run_id)

    orch = OrchestratorService(db)
    run = await orch.cancel_run(run_id)

    await audit_svc.log(
        db,
        action="run.cancel",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        resource_type="engagement_run",
        resource_id=str(run.id),
        request_id=request.headers.get("x-request-id"),
    )

    return run


@router.delete("/runs/{run_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_run(
    run_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Permanently delete a run record. Only allowed for completed/failed/cancelled runs."""
    require_role(current_user.role, Role.tester)
    run = await load_run(db, current_user, run_id)

    if run.status in ("pending", "running"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "type": "about:blank",
                "title": "Conflict",
                "status": 409,
                "detail": "Cannot delete an active run. Cancel it first.",
            },
        )

    await audit_svc.log(
        db,
        action="run.delete",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        resource_type="engagement_run",
        resource_id=str(run_id),
        before_state={"status": run.status},
        request_id=request.headers.get("x-request-id"),
    )
    await db.delete(run)
    # Its artifacts stay in storage, as evidence of what was done


@router.get("/runs/{run_id}/events", response_model=list[RunEventResponse])
async def list_run_events(
    run_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    after: int = Query(default=0, ge=0),
    limit: int = Query(default=1000, ge=1, le=5000),
):
    """A run's output after a given line. The WebSocket sends the same lines live."""
    require_role(current_user.role, Role.viewer)
    await load_run(db, current_user, run_id)
    result = await db.scalars(
        select(RunEvent)
        .where(RunEvent.run_id == run_id, RunEvent.id > after)
        .order_by(RunEvent.id)
        .limit(limit)
    )
    return result.all()


@router.get("/runs/{run_id}/artifacts/{name}", response_class=Response)
async def download_artifact(run_id: uuid.UUID, name: str, current_user: CurrentUser, db: DB):
    """Download the full output of one step."""
    require_role(current_user.role, Role.viewer)
    run = await load_run(db, current_user, run_id)
    steps = ((run.checkpoint or {}).get("results") or {}).values()
    # Only names the run itself recorded, so no other object can be requested
    if name not in {a for step in steps for a in step.get("artifacts", [])}:
        raise not_found("Artifact")
    try:
        content = await storage.get(
            get_settings().MINIO_BUCKET_ARTIFACTS,
            artifact_prefix(run.engagement_id, run.id) + name,
        )
    except storage.StorageError as e:
        logger.error("artifact.read_failed", error=str(e))
        raise problem(503, "Storage Unavailable", "The file could not be read. Try again.")
    return Response(
        content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )
