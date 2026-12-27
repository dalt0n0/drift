"""Rules that decide whether an engagement may be tested right now.

Checked when a run is requested and again before every tool starts, because an
engagement can be paused, expire or lose its authorization while a run is going.
"""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta

from app.models.engagement import Engagement, EngagementStatus

_RUNNABLE_STATUSES = {EngagementStatus.active.value, EngagementStatus.draft.value}


def is_closed(engagement: Engagement) -> bool:
    return engagement.status in (EngagementStatus.completed.value, EngagementStatus.archived.value)


def passed(end: datetime | None, now: datetime) -> bool:
    if end is None:
        return False
    end = end.astimezone(UTC)
    # The UI sends dates as midnight UTC. The end date itself is still in range.
    if end.time() == time.min:
        end += timedelta(days=1)
    return now >= end


def engagement_block_reason(engagement: Engagement, now: datetime | None = None) -> str | None:
    """Return why the engagement cannot be tested now, or None if it can."""
    now = now or datetime.now(UTC)

    if engagement.status not in _RUNNABLE_STATUSES:
        return f"Engagement is '{engagement.status}', must be 'active' or 'draft'."

    if engagement.start_date and now < engagement.start_date:
        return f"The engagement does not start until {engagement.start_date:%Y-%m-%d} (UTC)."

    if passed(engagement.end_date, now):
        return f"The engagement ended on {engagement.end_date:%Y-%m-%d} (UTC)."

    return None


def plugin_block_reason(
    engagement: Engagement, plugin_name: str, is_intrusive: bool, now: datetime | None = None
) -> str | None:
    """Return why this plugin cannot run on the engagement, or None if it can."""
    if not is_intrusive:
        return None
    if not engagement.authorization_confirmed:
        return (
            f"'{plugin_name}' is intrusive and needs confirmed authorization. "
            "Upload the signed letter and have a lead confirm it."
        )
    if passed(engagement.authorization_expires_at, now or datetime.now(UTC)):
        return (
            f"'{plugin_name}' is intrusive and the authorization letter expired on "
            f"{engagement.authorization_expires_at:%Y-%m-%d} (UTC)."
        )
    return None
