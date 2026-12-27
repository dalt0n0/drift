"""Reports router: generate and download engagement reports."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime

import structlog
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import defer

from app.core import audit as audit_svc
from app.core.access import get_engagement, not_found, problem, visible_engagements
from app.core.deps import DB, CurrentUser
from app.core.permissions import Role, require_role
from app.models.engagement import Engagement
from app.models.finding import Finding
from app.models.report import Report
from app.models.scope import ScopeItem
from app.schemas.report import (
    ReleasedReportResponse,
    ReportContent,
    ReportDraftResponse,
    ReportRequest,
    ReportSaveRequest,
    ReportVersionResponse,
)
from app.services import reporting

logger = structlog.get_logger(__name__)
router = APIRouter(prefix="/reports", tags=["reports"])

_MIME_TYPES = {
    "pdf": "application/pdf",
    "html": "text/html; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "sarif": "application/json; charset=utf-8",
}

_FILE_EXTS = {
    "pdf": "pdf",
    "html": "html",
    "json": "json",
    "csv": "csv",
    "sarif": "sarif.json",
}


# Reports show what a person has reviewed
_NOT_REPORTED = ("suggested", "false_positive", "duplicate")
_METHODOLOGY = (
    "Testing followed four steps: discovery of hosts and services, automated scanning, manual "
    "review of the results, and reporting. Only targets in the agreed scope were tested."
)


# ── Writing and signing ─────────────────────────────────────────────────────


@router.get("/released", response_model=list[ReleasedReportResponse])
async def list_released(current_user: CurrentUser, db: DB):
    """Signed reports of the engagements the caller may see. What a client starts from."""
    require_role(current_user.role, Role.client_readonly)
    rows = await db.execute(
        select(Report, Engagement)
        .join(Engagement, Engagement.id == Report.engagement_id)
        .where(Report.version.is_not(None), visible_engagements(current_user))
        .order_by(Report.signed_at.desc())
    )
    return [
        ReleasedReportResponse(
            engagement_id=engagement.id,
            title=engagement.title,
            client_name=engagement.client_name,
            version=report.version,
            signed_by=report.signed_by,
            signed_at=report.signed_at,
        )
        for report, engagement in rows
    ]


@router.get("/engagements/{engagement_id}", response_model=ReportDraftResponse)
async def get_draft(engagement_id: uuid.UUID, current_user: CurrentUser, db: DB):
    """The text of the report, and its signed versions."""
    require_role(current_user.role, Role.viewer)
    await get_engagement(db, current_user, engagement_id)
    return await _draft_response(db, engagement_id)


@router.put("/engagements/{engagement_id}", response_model=ReportDraftResponse)
async def save_draft(
    engagement_id: uuid.UUID, body: ReportSaveRequest, current_user: CurrentUser, db: DB
):
    require_role(current_user.role, Role.tester)
    await get_engagement(db, current_user, engagement_id)
    draft = await _load(db, engagement_id, None, lock=True)
    if (draft.updated_at if draft else None) != body.base_updated_at:
        raise problem(409, "Changed By Someone Else", "Reload the report to see the latest text.")
    if draft is None:
        draft = Report(engagement_id=engagement_id)
        db.add(draft)
    draft.content = body.model_dump(exclude={"base_updated_at"})
    draft.updated_by = current_user.id
    draft.updated_at = datetime.now(UTC)
    try:
        await db.flush()
    except IntegrityError:
        raise problem(409, "Changed By Someone Else", "Reload the report to see the latest text.")
    return await _draft_response(db, engagement_id)


@router.post(
    "/engagements/{engagement_id}/sign",
    response_model=ReportVersionResponse,
    status_code=status.HTTP_201_CREATED,
)
async def sign_report(
    engagement_id: uuid.UUID, request: Request, current_user: CurrentUser, db: DB
):
    """Turn the draft into a version that never changes and that clients can download."""
    require_role(current_user.role, Role.lead)
    engagement = await get_engagement(db, current_user, engagement_id)
    draft = await _load(db, engagement_id, None, lock=True)
    if draft is None or not draft.content.get("summary", "").strip():
        raise problem(409, "Nothing To Sign", "Write and save a summary first.")

    findings = await _get_findings(db, engagement_id)
    scope = await _get_scope(db, engagement_id)
    last = await db.scalar(
        select(func.max(Report.version)).where(Report.engagement_id == engagement_id)
    )
    draft.version = (last or 0) + 1
    draft.snapshot = {
        "engagement": reporting._engagement_to_dict(engagement),
        "scope": reporting._scope_to_list(scope),
        "findings": [reporting._finding_to_dict(f) for f in findings],
    }
    draft.signed_by = current_user.full_name or current_user.username
    draft.signed_at = datetime.now(UTC)
    await audit_svc.log(
        db,
        action="report.sign",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        resource_type="engagement",
        resource_id=str(engagement_id),
        after_state={"version": draft.version, "findings_count": len(findings)},
        request_id=request.headers.get("x-request-id"),
    )
    return _version(draft)


def _version(report: Report) -> ReportVersionResponse:
    return ReportVersionResponse(
        version=report.version, signed_by=report.signed_by, signed_at=report.signed_at
    )


async def _load(
    db: DB, engagement_id: uuid.UUID, version: int | None, lock: bool = False
) -> Report | None:
    query = select(Report).where(
        Report.engagement_id == engagement_id, Report.version.is_not_distinct_from(version)
    )
    return await db.scalar(query.with_for_update() if lock else query)


async def _last_signed(db: DB, engagement_id: uuid.UUID) -> Report | None:
    """The version whose text a new draft starts from."""
    return await db.scalar(
        select(Report)
        .where(Report.engagement_id == engagement_id, Report.version.is_not(None))
        .order_by(Report.version.desc())
        .limit(1)
    )


async def _draft_response(db: DB, engagement_id: uuid.UUID) -> ReportDraftResponse:
    draft = await _load(db, engagement_id, None)
    source = draft or await _last_signed(db, engagement_id)
    signed = await db.scalars(
        select(Report)
        .where(Report.engagement_id == engagement_id, Report.version.is_not(None))
        .options(defer(Report.snapshot))
        .order_by(Report.version.desc())
    )
    versions = list(signed)
    counts = await db.execute(
        select(Finding.status, func.count())
        .where(Finding.engagement_id == engagement_id)
        .group_by(Finding.status)
    )
    by_status = dict(counts.tuples().all())
    return ReportDraftResponse(
        content=ReportContent(**source.content)
        if source
        else ReportContent(methodology=_METHODOLOGY),
        updated_at=draft.updated_at if draft else None,
        findings=sum(n for name, n in by_status.items() if name not in _NOT_REPORTED),
        to_review=by_status.get("suggested", 0),
        versions=[_version(v) for v in versions],
    )


# ── Downloading ─────────────────────────────────────────────────────────────


@router.post("/engagements/{engagement_id}/reports", tags=["reports"])
async def generate_report(
    engagement_id: uuid.UUID,
    body: ReportRequest,
    request: Request,
    current_user: CurrentUser,
    db: DB,
):
    """Generate and return a report for an engagement.

    Clients can download the ``client`` report of signed versions. Viewers can also get its
    current state. The other types need the ``tester`` role.
    """
    fmt = body.format
    report_type = body.report_type
    if report_type != "client":
        require_role(current_user.role, Role.tester)
    else:
        require_role(current_user.role, Role.client_readonly if body.version else Role.viewer)
    if body.preview and fmt != "html":
        raise problem(422, "Invalid Preview", "A preview is always HTML.")

    engagement = await get_engagement(db, current_user, engagement_id)
    report = await _load(db, engagement_id, body.version)
    if body.version:
        if report is None:
            raise not_found("Report version")
        engagement = report.snapshot["engagement"]
        scope_items = report.snapshot["scope"]
        findings = report.snapshot["findings"]
    else:
        findings = await _get_findings(db, engagement_id)
        scope_items = reporting._scope_to_list(await _get_scope(db, engagement_id))
        report = report or await _last_signed(db, engagement_id)
    text = dict(report.content) if report else {"methodology": _METHODOLOGY}
    if body.version:
        text["signed"] = {
            "version": report.version,
            "by": report.signed_by,
            "at": f"{report.signed_at:%Y-%m-%d}",
        }

    if report_type == "client":
        # Before choosing a format: every format must leave the internal details out
        findings = reporting.redact_for_client(findings)
        scope_items = [{**item, "notes": ""} for item in scope_items]

    try:
        if fmt == "json":
            report_bytes, actual_mime = await asyncio.to_thread(
                reporting.generate_json_report, engagement, findings, scope_items
            )
        elif fmt == "csv":
            report_bytes, actual_mime = await asyncio.to_thread(
                reporting.generate_csv_report, engagement, findings
            )
        elif fmt == "sarif":
            report_bytes, actual_mime = await asyncio.to_thread(
                reporting.generate_sarif_report, engagement, findings
            )
        elif report_type == "executive":
            report_bytes, actual_mime = await asyncio.to_thread(
                reporting.generate_executive_report,
                engagement,
                findings,
                scope_items,
                as_pdf=(fmt == "pdf"),
                text=text,
            )
        elif report_type == "client":
            report_bytes, actual_mime = await asyncio.to_thread(
                reporting.generate_client_report,
                engagement,
                findings,
                scope_items,
                as_pdf=(fmt == "pdf"),
                text=text,
            )
        else:  # technical (default)
            report_bytes, actual_mime = await asyncio.to_thread(
                reporting.generate_technical_report,
                engagement,
                findings,
                scope_items,
                as_pdf=(fmt == "pdf"),
                text=text,
            )
    except Exception as exc:
        logger.error("reports.generate_error", engagement_id=str(engagement_id), error=str(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "type": "about:blank",
                "title": "Report Error",
                "status": 500,
                "detail": f"Report generation failed: {exc}",
            },
        )

    if body.preview:
        return Response(content=report_bytes, media_type=actual_mime)

    await audit_svc.log(
        db,
        action="report.generate",
        actor_id=current_user.id,
        actor_ip=audit_svc.get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        resource_type="engagement",
        resource_id=str(engagement_id),
        after_state={
            "report_type": report_type,
            "format": fmt,
            "version": body.version,
            "findings_count": len(findings),
        },
        request_id=request.headers.get("x-request-id"),
    )
    await db.commit()

    # Store in MinIO asynchronously (non-blocking — don't fail the response if storage fails)
    asyncio.create_task(
        reporting.store_report_minio(report_bytes, str(engagement_id), report_type, _FILE_EXTS[fmt])
    )

    # If WeasyPrint was unavailable the PDF fell back to HTML — fix the extension
    if fmt == "pdf" and actual_mime.startswith("text/html"):
        ext = "html"
    else:
        ext = _FILE_EXTS[fmt]
    state = f"v{body.version}" if body.version else "draft"
    filename = f"drift_{report_type}_{state}_{engagement_id}.{ext}"

    return Response(
        content=report_bytes,
        media_type=actual_mime,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _get_findings(db: DB, engagement_id: uuid.UUID) -> list[Finding]:
    result = await db.execute(
        select(Finding)
        .where(Finding.engagement_id == engagement_id)
        # Only reviewed findings: suggestions from tools have not been checked by a person
        .where(Finding.status.not_in(_NOT_REPORTED))
        .order_by(Finding.created_at)
    )
    return list(result.scalars().all())


async def _get_scope(db: DB, engagement_id: uuid.UUID) -> list[ScopeItem]:
    result = await db.execute(select(ScopeItem).where(ScopeItem.engagement_id == engagement_id))
    return list(result.scalars().all())
