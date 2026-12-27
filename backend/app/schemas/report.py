"""Schemas for reports."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class ReportContent(BaseModel):
    """The parts of a report that people write. Findings and scope are filled in."""

    summary: str = Field(default="", max_length=50_000)
    methodology: str = Field(default="", max_length=50_000)
    conclusion: str = Field(default="", max_length=50_000)


class ReportSaveRequest(ReportContent):
    # The updated_at of the draft that was edited, to notice changes by someone else
    base_updated_at: datetime | None = None


class ReportVersionResponse(BaseModel):
    version: int
    signed_by: str
    signed_at: datetime


class ReportDraftResponse(BaseModel):
    content: ReportContent
    updated_at: datetime | None  # None if nothing was saved since the last version
    findings: int  # reviewed findings that the report includes
    to_review: int  # suggestions that it leaves out
    versions: list[ReportVersionResponse]


class ReleasedReportResponse(ReportVersionResponse):
    engagement_id: uuid.UUID
    title: str
    client_name: str


class ReportRequest(BaseModel):
    format: Literal["pdf", "html", "json", "csv", "sarif"] = "pdf"
    report_type: Literal["executive", "technical", "client"] = "technical"
    # A signed version, or None for the current state
    version: int | None = Field(default=None, ge=1)
    # Only to look at: not recorded as an export
    preview: bool = False
