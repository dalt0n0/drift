from __future__ import annotations

import enum
import os
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.config import get_settings
from app.core.targets import Target, TargetError, check_hard_blocks, parse_scope_item
from app.database import Base


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ScopeType(str, enum.Enum):
    cidr = "cidr"
    domain = "domain"
    url = "url"
    ip = "ip"
    wildcard = "wildcard"


class ScopeItem(Base):
    __tablename__ = "scope_items"
    __table_args__ = (
        Index("ix_scope_items_engagement_id", "engagement_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("engagements.id", ondelete="CASCADE"),
        nullable=False,
    )
    type: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    is_excluded: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, nullable=False
    )

    engagement = relationship("Engagement", back_populates="scope_items")


# ---------------------------------------------------------------------------
# Scope Validator
# ---------------------------------------------------------------------------


class ScopeValidationError(Exception):
    """Raised when a scope item fails validation."""

    def __init__(self, message: str, blocked_reason: str = "hard_block"):
        super().__init__(message)
        self.blocked_reason = blocked_reason


class ScopeValidator:
    """Validates scope items before they are saved."""

    @staticmethod
    def private_ranges_enabled() -> bool:
        """Instance-wide switch. Each engagement must also opt in."""
        env = os.environ.get("ALLOW_RFC1918", "").lower() in ("true", "1", "yes")
        return env or get_settings().ALLOW_RFC1918

    @staticmethod
    def parse(scope_type: str, value: str) -> Target:
        """Parse a scope item and check it matches its declared type."""
        if scope_type not in {t.value for t in ScopeType}:
            raise ScopeValidationError(
                f"Unknown scope type: {scope_type}", blocked_reason="invalid"
            )
        try:
            target = parse_scope_item(value)
        except TargetError as e:
            raise ScopeValidationError(str(e), blocked_reason="invalid") from None

        expected = {scope_type}
        if scope_type in (ScopeType.ip.value, ScopeType.cidr.value):
            expected = {ScopeType.ip.value, ScopeType.cidr.value}
        if target.kind not in expected:
            raise ScopeValidationError(
                f"'{value}' is a {target.kind}, not a {scope_type}", blocked_reason="invalid"
            )
        if target.port is not None and target.kind != ScopeType.url.value:
            raise ScopeValidationError(
                "Scope items cannot include a port. Use a URL to limit scope to one service.",
                blocked_reason="invalid",
            )
        return target

    @classmethod
    def validate(
        cls, scope_type: str, value: str, allow_private: bool | None = None
    ) -> Target:
        """Return the parsed scope item, or raise ScopeValidationError."""
        target = cls.parse(scope_type, value)
        if allow_private is None:
            allow_private = cls.private_ranges_enabled()
        try:
            check_hard_blocks(target, allow_private)
        except TargetError as e:
            raise ScopeValidationError(str(e)) from None
        return target

    @classmethod
    def validate_batch(
        cls, items: list[dict], allow_private: bool | None = None
    ) -> list[dict]:
        """Validate multiple scope items. Returns list of error dicts for failures."""
        errors = []
        for item in items:
            try:
                if item.get("is_excluded"):
                    cls.parse(item["type"], item["value"])
                else:
                    cls.validate(item["type"], item["value"], allow_private)
            except ScopeValidationError as e:
                errors.append({
                    "type": item["type"],
                    "value": item["value"],
                    "error": str(e),
                    "blocked_reason": e.blocked_reason,
                })
        return errors
