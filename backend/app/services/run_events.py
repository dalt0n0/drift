"""Run output: written in batches by the worker, read by the UI."""

from __future__ import annotations

import asyncio
import uuid

import structlog
from sqlalchemy import insert

from app import database
from app.models.run import RunEvent

logger = structlog.get_logger(__name__)

_FLUSH_SECONDS = 0.5
_MAX_EVENTS = 20_000
_MAX_LINE = 2_000


class RunLog:
    """Collects a run's output and saves it twice a second."""

    def __init__(self, run_id: uuid.UUID):
        self.run_id = run_id
        self._buffer: list[dict] = []
        self._count = 0
        self._task: asyncio.Task | None = None

    async def __aenter__(self) -> RunLog:
        self._task = asyncio.create_task(self._flush_forever())
        return self

    async def __aexit__(self, *exc) -> None:
        self._task.cancel()
        await asyncio.gather(self._task, return_exceptions=True)
        await self.flush()

    def add(self, kind: str, text: str, step: str | None = None) -> None:
        if kind == "output":
            self._count += 1
            if self._count > _MAX_EVENTS:
                return
            if self._count == _MAX_EVENTS:
                text = "Output is too long to show. Download the full output of each step below."
        # Postgres cannot store NUL characters
        text = text.replace("\x00", "")[:_MAX_LINE]
        self._buffer.append({"run_id": self.run_id, "step": step, "kind": kind, "text": text})

    async def flush(self) -> None:
        batch, self._buffer = self._buffer, []
        if not batch:
            return
        try:
            async with database.AsyncSessionLocal() as db:
                await db.execute(insert(RunEvent), batch)
                await db.commit()
        except Exception as exc:
            # The scan matters more than its live output. The full output is an artifact.
            logger.warning("run_log.write_failed", run_id=str(self.run_id), error=str(exc))

    async def _flush_forever(self) -> None:
        while True:
            await asyncio.sleep(_FLUSH_SECONDS)
            # A cancelled write would lose its batch
            await asyncio.shield(self.flush())
