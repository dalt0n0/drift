"""Finding model: stores vulnerabilities discovered during engagement runs."""

from __future__ import annotations

import enum
import re
import uuid
from datetime import UTC, datetime
from ipaddress import ip_address
from urllib.parse import urlsplit

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _now() -> datetime:
    return datetime.now(UTC)


def host_of(target: str) -> str:
    """The host in an affected target, or "" when it names no single host."""
    target = target.strip()
    if "://" in target:
        try:
            name = urlsplit(target).hostname or ""
        except ValueError:
            return ""
    else:
        name, _, rest = target.partition("/")
        if rest.isdigit():
            return ""  # an address range
        if match := re.fullmatch(r"\[(.+)\](?::\d+)?|([^:]+):\d+", name):
            name = match[1] or match[2]
    name = name.lower().rstrip(".")
    try:
        return str(ip_address(name))
    except ValueError:
        return name if len(name) <= 255 and re.fullmatch(r"[\w-]+(\.[\w-]+)*", name) else ""


class FindingSeverity(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class FindingStatus(str, enum.Enum):
    suggested = "suggested"
    open = "open"
    confirmed = "confirmed"
    false_positive = "false_positive"
    remediated = "remediated"
    accepted_risk = "accepted_risk"
    duplicate = "duplicate"  # merged into another finding


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_engagement_id", "engagement_id"),
        Index("ix_findings_engagement_host", "engagement_id", "host"),
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_status", "status"),
        Index("ix_findings_run_id", "run_id"),
        UniqueConstraint("engagement_id", "fingerprint", name="uq_findings_fingerprint"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagement_runs.id", ondelete="SET NULL"),
        nullable=True,
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default=FindingSeverity.info.value
    )
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(256), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    cve_ids: Mapped[list] = mapped_column(ARRAY(String), nullable=False, default=list)
    cisa_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    attack_technique_ids: Mapped[list] = mapped_column(ARRAY(String), nullable=False, default=list)
    affected_target: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    # Follows affected_target. Empty when that names no single host, such as a cloud account.
    host: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    # JSONB: screenshots, output snippets, request/response pairs
    evidence: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=FindingStatus.open.value
    )
    discovered_by: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    # UUIDs of findings that were merged into this one
    deduplicated_from: Mapped[list] = mapped_column(
        ARRAY(UUID(as_uuid=True)), nullable=False, default=list
    )
    category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cwe: Mapped[str | None] = mapped_column(String(32), nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[list] = mapped_column(
        ARRAY(String), nullable=False, default=list, server_default="{}"
    )
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", name="fk_findings_assignee_id", ondelete="SET NULL"),
        nullable=True,
    )
    # Identifies the same issue across scans. Empty for findings written by hand.
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    times_seen: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # One entry per retest: when, what it found and how the status changed
    retests: Mapped[list] = mapped_column(JSONB, nullable=False, default=list, server_default="[]")
    # Analyst notes
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now, nullable=False
    )

    # Relationships
    engagement = relationship("Engagement", foreign_keys=[engagement_id])
    run = relationship("EngagementRun", foreign_keys=[run_id])


@event.listens_for(Finding, "before_insert")
@event.listens_for(Finding, "before_update")
def _set_host(_mapper, _connection, finding: Finding) -> None:
    # Cloud checks name a resource or a service there
    finding.host = "" if finding.category == "cloud" else host_of(finding.affected_target or "")
