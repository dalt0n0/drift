"""Findings CRUD router with CVE enrichment and CVSS calculation."""

from __future__ import annotations

import math
import re
import uuid
from datetime import UTC, datetime
from urllib.parse import urlsplit

import structlog
from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import case, func, or_, select, true

from app.core import attack as attack_svc
from app.core import audit as audit_svc
from app.core import cvss as cvss_svc
from app.core.access import get_engagement, get_run, may_see_engagement, not_found, problem
from app.core.access import get_finding as load_finding
from app.core.deps import DB, CurrentUser
from app.core.permissions import Role, require_role
from app.models.finding import Finding, FindingSeverity, FindingStatus
from app.models.run import EngagementRun
from app.models.user import User
from app.plugins.manifest import PluginNotFoundError
from app.plugins.params import params_for, target_kind
from app.schemas.engagement import RunResponse
from app.schemas.finding import (
    CVEEnrichRequest,
    CVEEnrichResponse,
    CVSSCalculateRequest,
    CVSSCalculateResponse,
    FindingBulkRequest,
    FindingCreateRequest,
    FindingListResponse,
    FindingMergeRequest,
    FindingResponse,
    FindingUpdateRequest,
    HostCount,
)
from app.services.orchestrator import AuthorizationNotConfirmedError, OrchestratorService
from app.services.run_plan import run_targets

logger = structlog.get_logger(__name__)
router = APIRouter(tags=["findings"])

_CLEARABLE = {
    *("cvss_score", "cvss_vector", "notes", "category", "cwe", "remediation", "assignee_id"),
}

# Most severe first. The enum lists them in that order.
SEVERITY_ORDER = case({s.value: i for i, s in enumerate(FindingSeverity)}, value=Finding.severity)


# How many hosts the list names. The rest can be found by searching.
MAX_HOSTS = 200


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------


@router.get(
    "/engagements/{engagement_id}/findings",
    response_model=FindingListResponse,
    tags=["findings"],
)
async def list_findings(
    engagement_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    severity: list[FindingSeverity] = Query([]),
    status: list[FindingStatus] = Query([]),
    tool: str | None = Query(None),
    cisa_kev: bool | None = Query(None),
    assignee_id: uuid.UUID | None = Query(None),
    host: str | None = Query(None, max_length=255),
    run_id: uuid.UUID | None = Query(None, description="The scan that found it first"),
    q: str | None = Query(None, max_length=200),
):
    """List findings, most severe first. Duplicates only appear when asked for."""
    require_role(current_user.role, Role.viewer)
    await get_engagement(db, current_user, engagement_id)

    match = [Finding.engagement_id == engagement_id]
    if tool:
        match.append(Finding.discovered_by == tool)
    if cisa_kev is not None:
        match.append(Finding.cisa_kev == cisa_kev)
    if assignee_id:
        match.append(Finding.assignee_id == assignee_id)
    if run_id:
        match.append(Finding.run_id == run_id)
    if q:
        columns = (Finding.title, Finding.affected_target, Finding.description)
        match.append(or_(*(column.icontains(q, autoescape=True) for column in columns)))
    by_severity_filter = Finding.severity.in_([s.value for s in severity]) if severity else true()
    by_status_filter = (
        Finding.status.in_([s.value for s in status])
        if status
        else Finding.status != FindingStatus.duplicate.value
    )
    # An empty host asks for the findings that belong to none
    by_host_filter = Finding.host == host if host is not None else true()

    # Each group's counts ignore its own filter, so the UI can show them next to the choices
    async def count(column, other_filter) -> dict[str, int]:
        rows = await db.execute(
            select(column, func.count())
            .where(*match, by_host_filter, other_filter)
            .group_by(column)
        )
        return dict(rows.tuples().all())

    worst = func.min(SEVERITY_ORDER)
    hosts = (
        await db.execute(
            select(Finding.host, func.count(), worst, func.count().over())
            .where(*match, by_severity_filter, by_status_filter)
            .group_by(Finding.host)
            .order_by(worst, func.count().desc(), Finding.host)
            .limit(MAX_HOSTS)
        )
    ).all()

    match_all = [*match, by_host_filter, by_severity_filter, by_status_filter]
    total = await db.scalar(select(func.count(Finding.id)).where(*match_all))
    rows = await db.scalars(
        select(Finding)
        .where(*match_all)
        .order_by(SEVERITY_ORDER, Finding.created_at.desc(), Finding.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return FindingListResponse(
        findings=[FindingResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        pages=max(1, math.ceil(total / page_size)),
        by_severity=await count(Finding.severity, by_status_filter),
        by_status=await count(Finding.status, by_severity_filter),
        by_host=[
            HostCount(host=name, count=number, worst=list(FindingSeverity)[rank])
            for name, number, rank, _ in hosts
        ],
        hosts=hosts[0][3] if hosts else 0,
    )


@router.post(
    "/engagements/{engagement_id}/findings",
    response_model=FindingResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["findings"],
)
async def create_finding(
    engagement_id: uuid.UUID,
    body: FindingCreateRequest,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Create a finding manually. Tools also write findings via this path."""
    require_role(current_user.role, Role.tester)
    await get_engagement(db, current_user, engagement_id)

    if body.run_id:
        run = await get_run(db, current_user, body.run_id)
        if run.engagement_id != engagement_id:
            raise not_found("Run")

    await _check_assignee(db, engagement_id, body.assignee_id)

    # Auto-tag ATT&CK techniques if not provided
    attack_ids = body.attack_technique_ids
    if not attack_ids:
        attack_ids = attack_svc.tag_finding(body.title, body.description, body.discovered_by)

    finding = Finding(
        engagement_id=engagement_id,
        run_id=body.run_id,
        title=body.title,
        description=body.description,
        severity=body.severity,
        cvss_score=body.cvss_score,
        cvss_vector=body.cvss_vector,
        epss_score=body.epss_score,
        epss_percentile=body.epss_percentile,
        cve_ids=body.cve_ids or [],
        cisa_kev=body.cisa_kev,
        attack_technique_ids=attack_ids,
        affected_target=body.affected_target,
        evidence=body.evidence or {},
        status="open",
        discovered_by=body.discovered_by,
        notes=body.notes,
        category=body.category,
        cwe=body.cwe,
        remediation=body.remediation,
        assignee_id=body.assignee_id,
        tags=body.tags,
        deduplicated_from=[],
    )
    db.add(finding)
    await db.flush()

    await audit_svc.log(
        db,
        action="finding.create",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        resource_type="finding",
        resource_id=str(finding.id),
        after_state={
            "title": finding.title,
            "severity": finding.severity,
            "engagement_id": str(engagement_id),
        },
        request_id=request.headers.get("x-request-id"),
    )
    await db.commit()
    await db.refresh(finding)
    return FindingResponse.model_validate(finding)


@router.get(
    "/findings/{finding_id}",
    response_model=FindingResponse,
    tags=["findings"],
)
async def get_finding(
    finding_id: uuid.UUID,
    current_user: CurrentUser,
    db: DB,
):
    require_role(current_user.role, Role.viewer)
    finding = await load_finding(db, current_user, finding_id)
    return FindingResponse.model_validate(finding)


@router.patch(
    "/findings/{finding_id}",
    response_model=FindingResponse,
    tags=["findings"],
)
async def update_finding(
    finding_id: uuid.UUID,
    body: FindingUpdateRequest,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    require_role(current_user.role, Role.tester)
    finding = await load_finding(db, current_user, finding_id)

    changed = {
        key: value
        for key, value in body.model_dump(exclude_unset=True).items()
        # Only these may be cleared
        if value is not None or key in _CLEARABLE
    }
    await _check_assignee(db, finding.engagement_id, changed.get("assignee_id"))
    if changed.get("cvss_vector"):
        try:
            changed["cvss_score"] = cvss_svc.calculate(changed["cvss_vector"])["score"]
        except cvss_svc.CVSSParseError as exc:
            raise problem(422, "Invalid CVSS Vector", str(exc))
    before_state = _audit_state({key: getattr(finding, key) for key in changed})

    for field, value in changed.items():
        setattr(finding, field, value)
    finding.updated_at = datetime.now(UTC)

    await audit_svc.log(
        db,
        action="finding.update",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        resource_type="finding",
        resource_id=str(finding.id),
        before_state=before_state,
        after_state=_audit_state(changed),
        request_id=request.headers.get("x-request-id"),
    )
    await db.commit()
    await db.refresh(finding)
    return FindingResponse.model_validate(finding)


@router.delete(
    "/findings/{finding_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    tags=["findings"],
)
async def delete_finding(
    finding_id: uuid.UUID,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    require_role(current_user.role, Role.tester)
    finding = await load_finding(db, current_user, finding_id)

    await audit_svc.log(
        db,
        action="finding.delete",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        resource_type="finding",
        resource_id=str(finding.id),
        before_state={"title": finding.title, "severity": finding.severity},
        request_id=request.headers.get("x-request-id"),
    )
    await db.delete(finding)
    await db.commit()


# ---------------------------------------------------------------------------
# Triage
# ---------------------------------------------------------------------------


@router.post("/engagements/{engagement_id}/findings/bulk", response_model=list[FindingResponse])
async def bulk_update_findings(
    engagement_id: uuid.UUID,
    body: FindingBulkRequest,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Accept, reject, assign or re-rate several findings."""
    require_role(current_user.role, Role.tester)
    await get_engagement(db, current_user, engagement_id)
    changed = {
        key: value
        for key, value in body.model_dump(exclude_unset=True, exclude={"ids"}).items()
        if value is not None or key == "assignee_id"
    }
    if not changed:
        raise problem(422, "Nothing To Change", "Choose a status, severity or assignee.")
    await _check_assignee(db, engagement_id, changed.get("assignee_id"))

    findings = await _load_many(db, engagement_id, body.ids)
    before = [
        {"id": str(f.id), **_audit_state({key: getattr(f, key) for key in changed})}
        for f in findings
    ]
    for finding in findings:
        for key, value in changed.items():
            setattr(finding, key, value)
        finding.updated_at = datetime.now(UTC)
    await _audit(
        db,
        request,
        current_user,
        "finding.bulk_update",
        engagement_id,
        before_state={"findings": before},
        after_state=_audit_state(changed),
    )
    return findings


@router.post("/findings/{finding_id}/merge", response_model=FindingResponse)
async def merge_findings(
    finding_id: uuid.UUID,
    body: FindingMergeRequest,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Merge duplicates into this finding.

    The duplicates are kept with the status "duplicate", so that a later scan does not
    report them again.
    """
    require_role(current_user.role, Role.tester)
    finding = await load_finding(db, current_user, finding_id)
    if finding_id in body.duplicate_ids:
        raise problem(422, "Invalid Merge", "A finding cannot be merged into itself.")
    if finding.status == FindingStatus.duplicate.value:
        raise problem(422, "Invalid Merge", "This finding is itself a duplicate.")
    duplicates = await _load_many(db, finding.engagement_id, body.duplicate_ids)

    everything = [finding, *duplicates]
    merged = {*finding.deduplicated_from, *(d.id for d in duplicates)}
    merged |= {old for d in duplicates for old in d.deduplicated_from}
    finding.deduplicated_from = sorted(merged, key=str)
    finding.cve_ids = sorted({cve for f in everything for cve in f.cve_ids})
    finding.tags = sorted({tag for f in everything for tag in f.tags})
    finding.cisa_kev = any(f.cisa_kev for f in everything)
    finding.updated_at = datetime.now(UTC)
    for duplicate in duplicates:
        duplicate.status = FindingStatus.duplicate.value
        duplicate.updated_at = datetime.now(UTC)
    await _audit(
        db,
        request,
        current_user,
        "finding.merge",
        finding.engagement_id,
        after_state={"into": str(finding.id), "duplicates": [str(d.id) for d in duplicates]},
    )
    return finding


@router.post(
    "/findings/{finding_id}/retest",
    response_model=RunResponse,
    status_code=status.HTTP_201_CREATED,
)
async def retest_finding(
    finding_id: uuid.UUID, request: Request, current_user: CurrentUser, db: DB
):
    """Run the tool that found this again. The outcome is added to the finding's retests."""
    require_role(current_user.role, Role.tester)
    finding = await load_finding(db, current_user, finding_id)
    tool = str(finding.evidence.get("plugin") or "")
    source = await db.get(EngagementRun, finding.run_id) if finding.run_id else None
    if not finding.fingerprint or source is None or not source.pipeline_config:
        raise problem(
            409,
            "Cannot Retest",
            "Only a finding from a scan whose run still exists can be retested.",
        )

    orch = OrchestratorService(db)
    try:
        run = await orch.create_run(
            engagement_id=finding.engagement_id,
            triggered_by=current_user.id,
            plugin_names=[tool],
            params=params_for(tool, orch.stored_params(source)),
            targets=_retest_targets(
                tool, finding.affected_target, run_targets(source.pipeline_config)
            ),
            chain=False,
            retest_finding_id=finding.id,
            requests_per_second=source.pipeline_config.get("requests_per_second"),
        )
    except PluginNotFoundError:
        raise problem(409, "Cannot Retest", f"The tool '{tool}' is not available.")
    except AuthorizationNotConfirmedError as e:
        raise problem(403, "Authorization Required", str(e))
    await _audit(
        db,
        request,
        current_user,
        "finding.retest",
        finding.engagement_id,
        after_state={"finding_id": str(finding.id), "run_id": str(run.id)},
    )
    return run


def _retest_targets(tool: str, affected: str, originals: list[str]) -> list[str]:
    """The targets that make the tool look at the same place again."""
    if target_kind(tool) != "host":
        return originals
    # "10.0.0.1" is not the start of "10.0.0.10"
    same = [t for t in originals if re.match(re.escape(t.rstrip("/")) + r"(?![\w.-])", affected)]
    return [max(same, key=len) if same else _place(affected)]


def _place(affected: str) -> str:
    if "://" in affected:
        parts = urlsplit(affected)
        return f"{parts.scheme}://{parts.netloc}"
    if bracketed := re.fullmatch(r"\[(.+)\](?::\d+)?", affected):
        return bracketed[1]
    return re.sub(r":\d+$", "", affected) if affected.count(":") == 1 else affected


async def _load_many(db: DB, engagement_id: uuid.UUID, ids: list[uuid.UUID]) -> list[Finding]:
    rows = await db.scalars(
        select(Finding)
        .where(Finding.engagement_id == engagement_id, Finding.id.in_(ids))
        .order_by(Finding.id)
        .with_for_update()
    )
    findings = list(rows)
    if len(findings) != len(set(ids)):
        raise not_found("Finding")
    return findings


async def _check_assignee(db: DB, engagement_id: uuid.UUID, user_id: uuid.UUID | None) -> None:
    if user_id is None:
        return
    user = await db.get(User, user_id)
    if user is None or not user.is_active or not await may_see_engagement(db, user, engagement_id):
        raise problem(422, "Invalid Assignee", "This person has no access to the engagement.")


def _audit_state(values: dict) -> dict:
    """Values that fit in the audit log. Evidence can be large, so only its change is noted."""
    return {
        key: "(changed)"
        if key == "evidence"
        else str(value)
        if isinstance(value, uuid.UUID)
        else value
        for key, value in values.items()
    }


async def _audit(
    db: DB, request: Request, user: User, action: str, engagement_id: uuid.UUID, **state
) -> None:
    await audit_svc.log(
        db,
        action=action,
        actor_id=user.id,
        actor_ip=audit_svc.get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        resource_type="engagement",
        resource_id=str(engagement_id),
        request_id=request.headers.get("x-request-id"),
        **state,
    )


# ---------------------------------------------------------------------------
# CVE Enrichment
# ---------------------------------------------------------------------------


@router.post(
    "/findings/enrich-cves",
    response_model=CVEEnrichResponse,
    tags=["findings"],
)
async def enrich_cves(
    body: CVEEnrichRequest,
    current_user: CurrentUser,
    _db: DB,
):
    """Fetch NVD + EPSS + CISA KEV data for a list of CVE IDs."""
    require_role(current_user.role, Role.tester)
    import asyncio

    from app.services.correlation import enrich_cves_batch, fetch_cisa_kev, fetch_epss

    nvd, epss, kev = await asyncio.gather(
        enrich_cves_batch(body.cve_ids),
        fetch_epss(body.cve_ids),
        fetch_cisa_kev(),
    )

    results: dict = {}
    for cve_id in body.cve_ids:
        entry = nvd.get(cve_id, {})
        entry["epss"] = epss.get(cve_id, {})
        entry["cisa_kev"] = kev.get(cve_id, False)
        results[cve_id] = entry

    return CVEEnrichResponse(results=results)


# ---------------------------------------------------------------------------
# CVSS Calculator
# ---------------------------------------------------------------------------


@router.post(
    "/findings/calculate-cvss",
    response_model=CVSSCalculateResponse,
    tags=["findings"],
)
async def calculate_cvss(
    body: CVSSCalculateRequest,
    current_user: CurrentUser,
    _db: DB,
):
    """Calculate CVSS 3.1 base score from a vector string."""
    require_role(current_user.role, Role.viewer)
    try:
        result = cvss_svc.calculate(body.vector)
    except cvss_svc.CVSSParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "type": "about:blank",
                "title": "Invalid CVSS Vector",
                "status": 422,
                "detail": str(exc),
            },
        )
    return CVSSCalculateResponse(**result)
