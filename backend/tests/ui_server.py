"""The API and the worker for the UI's end-to-end tests: ``python -m tests.ui_server``.

Everything is real except the scanners and the file storage. The database, whose name must
contain "test", is emptied first.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

from sqlalchemy.engine import make_url

_URL = os.environ.get("TEST_DATABASE_URL", "")
if "test" not in (make_url(_URL).database or "" if _URL else ""):
    sys.exit("Set TEST_DATABASE_URL to a database with 'test' in its name. It will be emptied.")

os.environ.update(
    {
        "DATABASE_URL": _URL,
        "ENVIRONMENT": "development",
        "REDIS_URL": "memory://",
        "SECRET_KEY": "ui-tests-only-secret-key-0123456789",  # pragma: allowlist secret
        "JWT_SECRET": "ui-tests-only-jwt-secret-0123456789",  # pragma: allowlist secret
        "VAULT_MASTER_KEY": "dWktdGVzdHMtb25seS11aS10ZXN0cy1vbmx5LTMyISE=",  # pragma: allowlist secret
        "MINIO_ROOT_PASSWORD": "ui-tests-only",  # pragma: allowlist secret
        "AUDIT_LOG_PATH": str(Path(tempfile.mkdtemp(prefix="drift-ui-")) / "audit.jsonl"),
        "ENRICH_CVES": "false",
    }
)

import uvicorn

from app import worker
from app.core.limits import limiter
from app.core.security import hash_password
from app.database import AsyncSessionLocal, Base, engine
from app.main import app
from app.models.user import User
from app.plugins import scope_guard
from app.plugins.tool_runner import ToolResult, ToolRunner
from app.services import storage

PASSWORD = "Ui-Test-Password-1"  # pragma: allowlist secret
USERS = {"ada": "admin", "lee": "lead", "tess": "tester", "carl": "client_readonly"}

_OUTPUT = {
    "httpx": {"url": "https://example.com", "host": "example.com", "status_code": 200},
    "nuclei": {
        "template-id": "exposed-git",
        "matched-at": "https://example.com/.git/config",
        "host": "example.com",
        "info": {
            "name": "Exposed Git repository",
            "severity": "high",
            "description": "The source code can be downloaded.",
        },
    },
}


async def _run_tool(self, cmd: list[str], **_kwargs) -> ToolResult:
    lines = [f"running {cmd[0]}"]
    if cmd[0] in _OUTPUT:
        lines.append(json.dumps(_OUTPUT[cmd[0]]))
    if cmd[0] == "ffuf" and "-rate" not in cmd:  # a site that only takes slow visitors
        lines += [json.dumps({"url": f"https://example.com/p{n}", "status": 429}) for n in range(9)]
    for line in lines:
        await asyncio.sleep(0.1)
        await self._emit({"type": "output", "tool": cmd[0], "line": line})
    return ToolResult(exit_code=0, stdout="\n".join(lines), stderr="", duration_seconds=0.6)


async def _no_records(host: str) -> list[str]:
    return []


def _fake_storage() -> None:
    objects: dict[tuple[str, str], bytes] = {}

    async def put(bucket: str, key: str, data: bytes, content_type: str) -> None:
        objects[bucket, key] = data

    async def get(bucket: str, key: str) -> bytes:
        return objects[bucket, key]

    storage.put, storage.get = put, get


async def main() -> None:
    ToolRunner.run = _run_tool
    scope_guard.resolve_host = _no_records
    _fake_storage()
    limiter.enabled = False
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    async with AsyncSessionLocal() as db:
        for name, role in USERS.items():
            db.add(
                User(
                    username=name,
                    email=f"{name}@test.example",
                    full_name=name.title(),
                    role=role,
                    hashed_password=hash_password(PASSWORD),
                )
            )
        await db.commit()

    port = int(os.environ.get("PORT", "8010"))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    working = asyncio.create_task(worker.main())
    await server.serve()
    working.cancel()


if __name__ == "__main__":
    asyncio.run(main())
