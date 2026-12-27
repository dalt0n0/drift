"""Scan worker: ``python -m app.worker``.

The only service that can start tools. It serves no requests, and takes its work from
the database.
"""

from __future__ import annotations

import asyncio
import signal

import structlog

from app.config import get_settings
from app.core.audit import run_daily_integrity_check
from app.database import AsyncSessionLocal, engine
from app.plugins.registry import register_all_plugins
from app.services.run_executor import run_next

logger = structlog.get_logger(__name__)

_IDLE_SECONDS = 1.0


async def _slot() -> None:
    while True:
        try:
            busy = await run_next()
        except Exception as exc:
            # The database may be restarting
            logger.error("worker.error", error=str(exc))
            await asyncio.sleep(5)
            continue
        if not busy:
            await asyncio.sleep(_IDLE_SECONDS)


async def _check_audit_log() -> None:
    """Once a day, make sure that nobody altered the audit log."""
    while True:
        try:
            async with AsyncSessionLocal() as db:
                await run_daily_integrity_check(db)
                await db.commit()
        except Exception as exc:
            logger.error("worker.audit_check_error", error=str(exc))
        await asyncio.sleep(24 * 60 * 60)


async def main() -> None:
    settings = get_settings()
    if settings.placeholder_secrets:
        raise RuntimeError(
            "Set real values before starting: " + ", ".join(settings.placeholder_secrets)
        )
    register_all_plugins()
    logger.info("worker.start", slots=settings.WORKER_CONCURRENCY)

    stop = asyncio.Event()
    for name in ("SIGTERM", "SIGINT"):
        try:
            asyncio.get_running_loop().add_signal_handler(getattr(signal, name), stop.set)
        except NotImplementedError:
            pass  # Windows; Ctrl+C still ends the process

    slots = [asyncio.create_task(_slot()) for _ in range(settings.WORKER_CONCURRENCY)]
    slots.append(asyncio.create_task(_check_audit_log()))
    await stop.wait()
    logger.info("worker.stop")
    for slot in slots:
        slot.cancel()  # each stops its tool and puts its run back in the queue
    await asyncio.gather(*slots, return_exceptions=True)
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
