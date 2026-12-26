"""Rules that decide whether an engagement may be tested right now.

Checked when a run is requested and again before every tool starts, because an
engagement can be paused, expire or lose its authorization while a run is going.
"""
from __future__ import annotations

from datetime import datetime, time, timedelta, timezone

from app.models.engagement import Engagement, EngagementStatus

_RUNNABLE_STATUSES = {EngagementStatus.active.value, EngagementStatus.draft.value}


def engagement_block_reason(engagement: Engagement, now: datetime | None = None) -> str | None:
    """Return why the engagement cannot be tested now, or None if it can."""
    now = now or datetime.now(timezone.utc)

    if engagement.status not in _RUNNABLE_STATUSES:
        return f"Engagement is '{engagement.status}', must be 'active' or 'draft'."

    if engagement.start_date and now < engagement.start_date:
        return f"The engagement does not start until {engagement.start_date:%Y-%m-%d} (UTC)."

    if engagement.end_date:
        end = engagement.end_date.astimezone(timezone.utc)
        # The UI sends dates as midnight UTC. The end date itself is still in range.
        if end.time() == time.min:
            end += timedelta(days=1)
        if now >= end:
            return f"The engagement ended on {engagement.end_date:%Y-%m-%d} (UTC)."

    return None


def plugin_block_reason(engagement: Engagement, plugin_name: str, is_intrusive: bool) -> str | None:
    """Return why this plugin cannot run on the engagement, or None if it can."""
    if is_intrusive and not engagement.authorization_confirmed:
        return (
            f"Cannot run intrusive plugin '{plugin_name}' without "
            f"confirmed authorization on engagement {engagement.id}"
        )
    return None
