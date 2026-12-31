"""Pydantic schemas for engagements, scope items, and runs."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field, field_validator, model_validator

from app.core.permissions import RoleName
from app.models.engagement import EngagementStatus
from app.models.run import RunStatus
from app.models.scope import ScopeType

# A time without an offset is taken as UTC
UtcDatetime = Annotated[
    datetime, AfterValidator(lambda v: v if v.tzinfo else v.replace(tzinfo=UTC))
]


# ---------------------------------------------------------------------------
# Engagement schemas
# ---------------------------------------------------------------------------


class EngagementCreateRequest(BaseModel):
    title: str
    client_name: str = ""
    description: str | None = None
    start_date: UtcDatetime | None = None
    end_date: UtcDatetime | None = None
    organization_id: uuid.UUID | None = None

    @field_validator("title")
    @classmethod
    def title_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Title cannot be empty")
        return v.strip()

    @model_validator(mode="after")
    def dates_in_order(self):
        if self.start_date and self.end_date and self.end_date < self.start_date:
            raise ValueError("The end date cannot be before the start date")
        return self


class EngagementUpdateRequest(BaseModel):
    title: str | None = None
    client_name: str | None = None
    description: str | None = None
    status: EngagementStatus | None = None
    start_date: UtcDatetime | None = None
    end_date: UtcDatetime | None = None
    allow_private_targets: bool | None = None
    max_concurrent_runs: int | None = Field(default=None, ge=1, le=20)
    max_requests_per_second: int | None = Field(default=None, ge=1, le=10_000)
    max_tool_minutes: int | None = Field(default=None, ge=1, le=1440)

    model_config = {"use_enum_values": True}


class EngagementResponse(BaseModel):
    id: uuid.UUID
    title: str
    client_name: str
    description: str | None
    status: EngagementStatus
    start_date: datetime | None
    end_date: datetime | None
    owner_id: uuid.UUID
    organization_id: uuid.UUID | None
    authorization_filename: str | None
    authorization_hash: str | None
    authorization_signatory: str | None
    authorization_expires_at: datetime | None
    authorization_confirmed: bool
    authorization_confirmed_at: datetime | None
    authorization_confirmed_by: uuid.UUID | None
    allow_private_targets: bool
    max_concurrent_runs: int
    max_requests_per_second: int | None
    max_tool_minutes: int | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class EngagementSummaryResponse(EngagementResponse):
    """An engagement with what needs attention in it."""

    open_findings: dict[str, int] = {}  # by severity
    to_review: int = 0  # findings that tools suggested
    active_runs: int = 0


class EngagementListResponse(BaseModel):
    items: list[EngagementSummaryResponse]
    total: int
    page: int
    page_size: int
    pages: int


class MemberAddRequest(BaseModel):
    user_id: uuid.UUID


class MemberResponse(BaseModel):
    user_id: uuid.UUID
    username: str
    full_name: str
    role: RoleName
    added_at: datetime

    @classmethod
    def from_member(cls, member) -> MemberResponse:
        return cls(
            user_id=member.user.id,
            username=member.user.username,
            full_name=member.user.full_name,
            role=member.user.role,
            added_at=member.added_at,
        )


# ---------------------------------------------------------------------------
# Scope schemas
# ---------------------------------------------------------------------------


class ScopeItemCreateRequest(BaseModel):
    type: ScopeType
    value: str
    is_excluded: bool = False
    notes: str | None = None

    model_config = {"use_enum_values": True}

    @field_validator("value")
    @classmethod
    def value_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Value cannot be empty")
        return v.strip()


class ScopeItemResponse(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    type: ScopeType
    value: str
    is_excluded: bool
    notes: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class ScopeItemBatchRequest(BaseModel):
    items: list[ScopeItemCreateRequest]


# ---------------------------------------------------------------------------
# Run schemas
# ---------------------------------------------------------------------------


class RunCreateRequest(BaseModel):
    plugin_names: list[str] | None = None
    safe_mode: bool = False
    # What to test, up to 50. A single one may be sent as the parameter "target" instead
    targets: list[Annotated[str, Field(max_length=2048)]] | None = Field(None, max_length=50)
    params: dict | None = None  # the parameters each tool accepts
    # A limit for the tools that can keep to one. The engagement's own always applies too
    requests_per_second: int | None = Field(None, ge=1, le=10_000)
    # Take the username and password from the vault
    credential_id: uuid.UUID | None = None
    chain: bool = True  # also test what earlier tools discover, within scope


class RunResumeRequest(BaseModel):
    # Which unfinished tools to run. The others are left out. Default: all of them
    tools: list[str] | None = None
    # A limit for the tools that can keep to one. 0 removes it. Default: as before
    requests_per_second: int | None = Field(None, ge=0, le=10_000)


class RunResponse(BaseModel):
    id: uuid.UUID
    engagement_id: uuid.UUID
    status: RunStatus
    pipeline_config: dict | None
    checkpoint: dict | None
    triggered_by: uuid.UUID | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    updated_at: datetime
    error_message: str | None

    model_config = {"from_attributes": True}

    @field_validator("pipeline_config")
    @classmethod
    def hide_secrets(cls, v: dict | None) -> dict | None:
        return {k: x for k, x in v.items() if k != "secrets"} if v else v


class RunEventResponse(BaseModel):
    id: int
    created_at: datetime
    step: str | None
    kind: Literal["output", "status", "error"]
    text: str

    model_config = {"from_attributes": True}


class RunListResponse(BaseModel):
    items: list[RunResponse]
    total: int
    page: int
    page_size: int
    pages: int


class BlockedReason(BaseModel):
    cause: Literal["needs_letter", "speed_limit", "not_allowed"]
    text: str


class PlannedTool(BaseModel):
    name: str
    category: str
    is_intrusive: bool
    timeout_seconds: int
    dependencies: list[str]
    blocked: BlockedReason | None  # why it will be skipped
    after_discovery: bool  # only tests what earlier tools discover
    unusable_targets: list[str]  # it cannot take these directly, such as ranges
    requests_per_second: int | None  # its limit. None: its default, or see own_speed
    own_speed: bool  # contacts the target and has no setting for its speed


class DryRunResponse(BaseModel):
    engagement_id: str
    safe_mode: bool
    plugins: list[PlannedTool]  # in the order they run
    total_plugins: int
    authorization_confirmed: bool
    authorization_issues: list[str]
    problems: list[str]  # why the run would be refused


# ---------------------------------------------------------------------------
# Module (plugin) schemas
# ---------------------------------------------------------------------------


class ModuleResponse(BaseModel):
    name: str
    version: str
    category: str
    is_intrusive: bool
    safe_mode_allowed: bool
    experimental: bool
    target_form: str
    params: list[str]
    timeout_seconds: int
    rate_limit: int
    inputs: list[str]
    outputs: list[str]
    dependencies: list[str]


# ---------------------------------------------------------------------------
# Organization schemas
# ---------------------------------------------------------------------------


class OrganizationCreateRequest(BaseModel):
    name: str
    description: str | None = None
    website: str | None = None

    @field_validator("name")
    @classmethod
    def name_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Name cannot be empty")
        return v.strip()


class OrganizationUpdateRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    website: str | None = None


class OrganizationResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str | None
    website: str | None
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class OrganizationListResponse(BaseModel):
    items: list[OrganizationResponse]
    total: int
    page: int
    page_size: int
    pages: int
