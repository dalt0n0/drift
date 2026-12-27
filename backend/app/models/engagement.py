from __future__ import annotations

import enum
import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    false,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _now() -> datetime:
    return datetime.now(UTC)


class EngagementStatus(str, enum.Enum):
    draft = "draft"
    active = "active"
    paused = "paused"
    completed = "completed"
    archived = "archived"


class Engagement(Base):
    __tablename__ = "engagements"
    __table_args__ = (
        Index("ix_engagements_owner_id", "owner_id"),
        Index("ix_engagements_status", "status"),
        Index("ix_engagements_organization_id", "organization_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    client_name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=EngagementStatus.draft.value
    )
    start_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="SET NULL"),
        nullable=True,
    )
    authorization_letter_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    authorization_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    authorization_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Who signed the letter for the client, and when it stops being valid
    authorization_signatory: Mapped[str | None] = mapped_column(String(256), nullable=True)
    authorization_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    authorization_confirmed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    authorization_confirmed_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey(
            "users.id", name="fk_engagements_authorization_confirmed_by", ondelete="SET NULL"
        ),
        nullable=True,
    )
    # Limits for every scan
    max_concurrent_runs: Mapped[int] = mapped_column(
        Integer, nullable=False, default=2, server_default="2"
    )
    max_requests_per_second: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_tool_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Lets this engagement test private (RFC 1918) addresses. ALLOW_RFC1918 must
    # also be enabled for the instance.
    allow_private_targets: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false(), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now, nullable=False
    )

    # Relationships
    owner = relationship("User", foreign_keys=[owner_id], lazy="selectin")
    organization = relationship(
        "Organization", foreign_keys=[organization_id], back_populates="engagements"
    )
    scope_items = relationship(
        "ScopeItem", back_populates="engagement", cascade="all, delete-orphan"
    )
    members = relationship("EngagementMember", cascade="all, delete-orphan")
    runs = relationship("EngagementRun", back_populates="engagement", cascade="all, delete-orphan")
