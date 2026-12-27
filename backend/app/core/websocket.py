"""Live run output over WebSocket.

The client offers two subprotocols, ``drift`` and its access token. That keeps the
token out of the URL, which proxies write to their logs.
"""

from __future__ import annotations

import asyncio
import time
import uuid

import structlog
from fastapi import HTTPException, WebSocket, WebSocketDisconnect, status
from sqlalchemy import select

from app import database
from app.core.access import get_run
from app.core.permissions import Role, require_role
from app.core.security import decode_access_token
from app.models.run import EngagementRun, RunEvent, RunStatus
from app.models.user import User
from app.schemas.engagement import RunEventResponse, RunResponse

logger = structlog.get_logger(__name__)

PROTOCOL = "drift"
_POLL_SECONDS = 0.5
_CHECK_ACCESS_SECONDS = 30
_BATCH = 500
_ACTIVE = (RunStatus.pending.value, RunStatus.running.value)


async def _authorize(websocket: WebSocket, run_id: str) -> User | None:
    """Return the signed-in user if they may watch this run."""
    offered = websocket.scope.get("subprotocols") or []
    token = next((value for value in offered if value != PROTOCOL), "")
    payload = decode_access_token(token)
    if not payload or not payload.get("sub"):
        return None
    try:
        run_uuid, user_uuid = uuid.UUID(run_id), uuid.UUID(payload["sub"])
    except ValueError:
        return None
    async with database.AsyncSessionLocal() as db:
        user = await db.get(User, user_uuid)
        if user is None or not user.is_active or user.must_change_password:
            return None
        try:
            require_role(user.role, Role.viewer)
            await get_run(db, user, run_uuid)
        except HTTPException:
            return None
        return user


async def ws_run_handler(websocket: WebSocket, run_id: str, after: int = 0) -> None:
    """Send a run's output after line ``after``, then follow it until it ends.

    Messages: ``{"type": "events", "events": [...]}`` and ``{"type": "run", "run": {...}}``.
    To reconnect, the client passes the id of the last line it has.
    """
    if await _authorize(websocket, run_id) is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    await websocket.accept(subprotocol=PROTOCOL)

    async def until_disconnect() -> None:
        while True:
            await websocket.receive_text()

    tasks = [
        asyncio.create_task(_follow(websocket, run_id, after)),
        asyncio.create_task(until_disconnect()),
    ]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            error = task.exception()
            if error and not isinstance(error, (WebSocketDisconnect, RuntimeError)):
                logger.warning("ws.error", run_id=run_id, error=str(error))
        if tasks[0] in done:
            await websocket.close()
    except (WebSocketDisconnect, RuntimeError):
        pass  # already closed by the client
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _follow(websocket: WebSocket, run_id: str, after: int) -> None:
    last_run: dict | None = None
    checked = time.monotonic()
    while True:
        if time.monotonic() - checked > _CHECK_ACCESS_SECONDS:
            # The token may have expired, or the user may have lost access
            if await _authorize(websocket, run_id) is None:
                return
            checked = time.monotonic()

        async with database.AsyncSessionLocal() as db:
            # Read the run before its output. Its last lines are saved before it ends.
            run = await db.get(EngagementRun, uuid.UUID(run_id))
            if run is None:
                return
            events = (
                await db.scalars(
                    select(RunEvent)
                    .where(RunEvent.run_id == run.id, RunEvent.id > after)
                    .order_by(RunEvent.id)
                    .limit(_BATCH)
                )
            ).all()
        if events:
            after = events[-1].id
            items = [RunEventResponse.model_validate(e).model_dump(mode="json") for e in events]
            await websocket.send_json({"type": "events", "events": items})
            if len(events) == _BATCH:
                continue
        current = RunResponse.model_validate(run).model_dump(mode="json", exclude={"updated_at"})
        if current != last_run:
            await websocket.send_json({"type": "run", "run": current})
            last_run = current
        if run.status not in _ACTIVE:
            return
        await asyncio.sleep(_POLL_SECONDS)
