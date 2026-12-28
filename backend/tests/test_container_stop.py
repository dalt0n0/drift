"""Stopping a tool must also stop what it started inside the container.

Runs the real start and stop scripts in a Linux shell, without Docker.
"""

from __future__ import annotations

import asyncio
import shutil
import subprocess
import sys
import uuid

import pytest

from app.plugins import tool_runner
from app.plugins.tool_runner import ToolRunner

# On Windows, use the Linux subsystem if there is one
SHELL = ["wsl.exe", "-e"] if sys.platform == "win32" else []


def _linux(*cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run([*SHELL, *cmd], capture_output=True, text=True, timeout=20)


def _available() -> bool:
    if sys.platform != "win32":
        return shutil.which("setsid") is not None
    try:
        return _linux("which", "setsid").returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


pytestmark = pytest.mark.skipif(not _available(), reason="needs a Linux shell")


@pytest.fixture
def container(monkeypatch):
    start, kill = tool_runner.container_command, tool_runner.container_kill_command
    monkeypatch.setattr(tool_runner, "container_command", lambda *a: [*SHELL, *start(*a)[6:]])
    monkeypatch.setattr(tool_runner, "container_kill_command", lambda *a: [*SHELL, *kill(*a)[5:]])


def _alive(mark: str) -> bool:
    return _linux("pgrep", "-f", f"[s]leep {mark}").returncode == 0


def _mark() -> str:
    """A sleep time that identifies this test's process."""
    return f"300.{uuid.uuid4().int % 10**9:09d}"


async def test_normal_exit_code_and_input(container):
    runner = ToolRunner(timeout=20, tools_container="tools")
    result = await runner.run(["sh", "-c", "cat; exit 3"], stdin="hello\n")
    assert (result.exit_code, result.stdout, result.timed_out) == (3, "hello", False)


async def test_timeout_stops_the_tool_and_its_children(container):
    mark = _mark()
    runner = ToolRunner(timeout=2, tools_container="tools")
    result = await runner.run(["sh", "-c", f"echo started; sleep {mark} & wait"])
    assert (result.timed_out, result.stdout) == (True, "started")
    assert not _alive(mark)


async def test_cancel_stops_the_tool_and_its_children(container):
    mark = _mark()
    runner = ToolRunner(timeout=60, tools_container="tools")
    task = asyncio.create_task(runner.run(["sh", "-c", f"sleep {mark} & wait"]))
    for _ in range(50):
        if _alive(mark):
            break
        await asyncio.sleep(0.1)
    assert _alive(mark)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not _alive(mark)


async def test_a_tool_that_ignores_the_stop_signal_is_killed(container):
    mark = _mark()
    runner = ToolRunner(timeout=2, tools_container="tools")
    result = await runner.run(["sh", "-c", f"trap '' TERM; sleep {mark} & wait; sleep {mark}"])
    assert result.timed_out
    assert not _alive(mark)
