"""Who may open a run's live output."""

from types import SimpleNamespace

from app.core.security import create_access_token
from app.core.websocket import _authorize
from app.models import Engagement, EngagementMember, EngagementRun

from .conftest import _create_user


def _socket(user=None):
    token = create_access_token({"sub": str(user.id)})[0] if user else "nonsense"
    return SimpleNamespace(scope={"subprotocols": ["drift", token]})


async def test_only_people_on_the_engagement_can_watch(db):
    owner = await _create_user(db, "owner", "tester")
    member = await _create_user(db, "member", "viewer")
    client = await _create_user(db, "client", "client_readonly")
    outsider = await _create_user(db, "outsider", "tester")
    engagement = Engagement(title="t", client_name="", owner_id=owner.id)
    db.add(engagement)
    await db.flush()
    for user in (member, client):
        db.add(EngagementMember(engagement_id=engagement.id, user_id=user.id))
    run = EngagementRun(engagement_id=engagement.id, status="completed", pipeline_config={})
    db.add(run)
    await db.commit()
    eid = str(run.id)

    assert await _authorize(_socket(owner), eid)
    assert await _authorize(_socket(member), eid)
    assert not await _authorize(_socket(client), eid)
    assert not await _authorize(_socket(outsider), eid)
    assert not await _authorize(_socket(), eid)
    assert not await _authorize(_socket(owner), "not-a-uuid")

    owner.is_active = False
    await db.commit()
    assert not await _authorize(_socket(owner), eid)
