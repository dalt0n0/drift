"""Maintenance commands: ``python -m app.cli <command>``."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys


async def _verify_audit() -> int:
    from app.core.audit import verify_chain
    from app.database import AsyncSessionLocal, engine

    async with AsyncSessionLocal() as db:
        valid, message = await verify_chain(db)
    await engine.dispose()
    print("Audit chain is intact." if valid else message)
    return 0 if valid else 1


def _openapi() -> int:
    from app.main import app

    print(json.dumps(app.openapi(), indent=2, sort_keys=True))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("verify-audit", help="check that the audit log has not been altered")
    commands.add_parser("openapi", help="print the API schema that the UI's types come from")
    command = parser.parse_args().command
    return asyncio.run(_verify_audit()) if command == "verify-audit" else _openapi()


if __name__ == "__main__":
    sys.exit(main())
