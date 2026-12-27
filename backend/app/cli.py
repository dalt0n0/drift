"""Maintenance commands: ``python -m app.cli <command>``."""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys


async def _verify_audit() -> int:
    from app.core.audit import verify_chain
    from app.database import AsyncSessionLocal, engine

    async with AsyncSessionLocal() as db:
        valid, message = await verify_chain(db)
    await engine.dispose()
    print("Audit chain is intact." if valid else message)
    return 0 if valid else 1


def _check_tools() -> int:
    """List the programs that plugins need and that cannot be started."""
    from app.config import get_settings
    from app.plugins.manifest import registry
    from app.plugins.registry import register_all_plugins

    register_all_plugins()
    container = get_settings().TOOLS_CONTAINER
    prefix = ["docker", "exec", container] if container else []
    needed = {"setsid", "timeout"} | {plugin.binary for plugin in registry.list_all()}
    missing = [
        binary
        for binary in sorted(needed)
        if subprocess.run(
            [*prefix, "sh", "-c", 'command -v "$0" || test -x "$0"', binary], capture_output=True
        ).returncode
    ]
    print("Missing: " + ", ".join(missing) if missing else f"All {len(needed)} programs found.")
    return 1 if missing else 0


def _openapi() -> int:
    from app.main import app

    print(json.dumps(app.openapi(), indent=2, sort_keys=True))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("verify-audit", help="check that the audit log has not been altered")
    commands.add_parser("openapi", help="print the API schema that the UI's types come from")
    commands.add_parser("check-tools", help="check that every scanner is installed")
    command = parser.parse_args().command
    if command == "verify-audit":
        return asyncio.run(_verify_audit())
    return _check_tools() if command == "check-tools" else _openapi()


if __name__ == "__main__":
    sys.exit(main())
