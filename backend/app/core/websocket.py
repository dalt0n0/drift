"""WebSocket handler with JWT auth and Redis pub/sub streaming."""

from __future__ import annotations

import asyncio
import json
import uuid

import structlog
from fastapi import HTTPException, WebSocket, WebSocketDisconnect, status

from app.core.access import get_engagement
from app.core.permissions import Role, require_role
from app.core.security import decode_access_token
from app.database import AsyncSessionLocal
from app.models.user import User

logger = structlog.get_logger(__name__)


async def _authorize(websocket: WebSocket, engagement_id: str) -> User | None:
    """Return the signed-in user if they may watch this engagement."""
    payload = decode_access_token(websocket.query_params.get("token") or "")
    if not payload or not payload.get("sub"):
        return None
    try:
        engagement_uuid, user_uuid = uuid.UUID(engagement_id), uuid.UUID(payload["sub"])
    except ValueError:
        return None
    async with AsyncSessionLocal() as db:
        user = await db.get(User, user_uuid)
        if user is None or not user.is_active or user.must_change_password:
            return None
        try:
            require_role(user.role, Role.viewer)
            await get_engagement(db, user, engagement_uuid)
        except HTTPException:
            return None
        return user


async def ws_engagement_handler(websocket: WebSocket, engagement_id: str) -> None:
    """Handle WebSocket connection for engagement streaming.

    Authenticates via JWT query param, subscribes to Redis pub/sub
    channel `engagement:{id}:stream`, and streams events to the client.

    Event types: output, progress, finding, error, done
    """
    user = await _authorize(websocket, engagement_id)
    if user is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    user_id = str(user.id)

    await websocket.accept()

    channel = f"engagement:{engagement_id}:stream"

    logger.info(
        "ws.connected",
        engagement_id=engagement_id,
        user_id=user_id,
        channel=channel,
    )

    # Try to connect to Redis pub/sub
    redis_conn = None
    pubsub = None
    try:
        from app.config import get_settings

        settings = get_settings()
        import redis.asyncio as aioredis

        redis_conn = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        pubsub = redis_conn.pubsub()
        await pubsub.subscribe(channel)

        # Stream messages from Redis to WebSocket
        async def _stream_redis():
            try:
                async for message in pubsub.listen():
                    if message["type"] == "message":
                        try:
                            data = json.loads(message["data"])
                        except (json.JSONDecodeError, TypeError):
                            data = {"type": "output", "data": str(message["data"])}
                        await websocket.send_json(data)
                        if data.get("type") == "done":
                            break
            except WebSocketDisconnect:
                pass
            except Exception as e:
                logger.warning("ws.redis_stream_error", error=str(e))

        # Listen for client messages (ping/pong, commands)
        async def _receive_client():
            try:
                while True:
                    data = await websocket.receive_text()
                    try:
                        msg = json.loads(data)
                    except json.JSONDecodeError:
                        msg = {"type": "text", "data": data}

                    if msg.get("type") == "ping":
                        await websocket.send_json(
                            {
                                "type": "pong",
                                "engagement_id": engagement_id,
                            }
                        )
            except WebSocketDisconnect:
                pass

        # Run both tasks concurrently
        redis_task = asyncio.create_task(_stream_redis())
        client_task = asyncio.create_task(_receive_client())

        done, pending = await asyncio.wait(
            [redis_task, client_task],
            return_when=asyncio.FIRST_COMPLETED,
        )

        for task in pending:
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

    except ImportError:
        # Redis not available — fallback to simple echo mode for development
        logger.warning("ws.redis_unavailable", msg="Falling back to echo mode")
        try:
            while True:
                data = await websocket.receive_text()
                await websocket.send_json(
                    {
                        "type": "echo",
                        "engagement_id": engagement_id,
                        "data": data,
                    }
                )
        except WebSocketDisconnect:
            pass
    except Exception as e:
        logger.warning("ws.redis_connect_error", error=str(e))
        # Fallback to echo mode
        try:
            while True:
                data = await websocket.receive_text()
                await websocket.send_json(
                    {
                        "type": "echo",
                        "engagement_id": engagement_id,
                        "data": data,
                    }
                )
        except WebSocketDisconnect:
            pass
    finally:
        if pubsub:
            try:
                await pubsub.unsubscribe(channel)
                await pubsub.close()
            except Exception:
                pass
        if redis_conn:
            try:
                await redis_conn.close()
            except Exception:
                pass

        logger.info(
            "ws.disconnected",
            engagement_id=engagement_id,
            user_id=user_id,
        )


async def publish_to_engagement(engagement_id: str | uuid.UUID, event: dict) -> None:
    """Publish an event to an engagement's WebSocket channel via Redis.

    Used by the orchestrator/plugins to push events to connected clients.
    """
    channel = f"engagement:{engagement_id}:stream"
    try:
        import redis.asyncio as aioredis

        from app.config import get_settings

        settings = get_settings()
        r = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        await r.publish(channel, json.dumps(event, default=str))
        await r.close()
    except Exception as e:
        logger.warning("ws.publish_error", channel=channel, error=str(e))
