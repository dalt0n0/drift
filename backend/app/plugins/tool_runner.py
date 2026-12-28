"""ToolRunner: async subprocess execution with timeout and graceful kill."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field

import structlog

logger = structlog.get_logger(__name__)

# Grace period before SIGKILL after SIGTERM
_KILL_GRACE_SECONDS = 5
# Longest single line of output. Some tools print a whole report as one line.
_MAX_LINE_BYTES = 32 * 1024 * 1024
# Output kept in memory per stream. The rest is read and dropped.
_MAX_OUTPUT_CHARS = 64 * 1024 * 1024

# Stopping "docker exec" leaves the program running inside the container. So start it as
# the leader of its own process group, and remember the group's number to stop it later.
# "timeout" ends it even if this worker disappears.
_START_SCRIPT = 'echo $PPID > "$0"; "$@"; r=$?; rm -f "$0"; exit $r'
# "kill -s", because dash (the usual /bin/sh) does not accept "kill -TERM -- -123".
# The file may be missing for a moment if the program is only just starting.
_KILL_SCRIPT = (
    'for i in 1 2 3 4 5; do [ -f "$0" ] && break; sleep 0.2; done; [ -f "$0" ] || exit 0; '
    'g=$(cat "$0"); rm -f "$0"; kill -s TERM -- "-$g" 2>/dev/null; '
    'for i in 1 2 3 4 5; do kill -s 0 -- "-$g" 2>/dev/null || exit 0; sleep 1; done; '
    'kill -s KILL -- "-$g" 2>/dev/null; exit 0'
)


def container_command(
    container: str, cmd: list[str], pid_file: str, timeout: int, user: str = "drift"
) -> list[str]:
    """Wrap a command so that it runs in the tools container and can be stopped there."""
    return [
        *("docker", "exec", "-i", "-u", user, container),
        *("setsid", "-w", "timeout", "-k", "5", str(timeout)),
        *("sh", "-c", _START_SCRIPT, pid_file),
        *cmd,
    ]


def container_kill_command(container: str, pid_file: str, user: str = "drift") -> list[str]:
    # Without the KILL capability, even root can only stop its own processes
    return ["docker", "exec", "-u", user, container, "sh", "-c", _KILL_SCRIPT, pid_file]


@dataclass
class ToolResult:
    """Result of a tool execution."""

    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    duration_seconds: float = 0.0
    command: list[str] = field(default_factory=list)


class ToolRunnerError(Exception):
    """Raised when a tool execution fails fatally."""


class ToolRunner:
    """Async subprocess runner with streaming, timeout, and graceful kill.

    When tools_container is set, every command is prefixed with
    ``docker exec -i <container>`` so that binaries are executed inside the
    dedicated Kali tools container rather than the API container.

    Usage:
        runner = ToolRunner(timeout=300)
        result = await runner.run(["nmap", "-sV", "target.com"])
    """

    def __init__(
        self,
        timeout: int = 300,
        publish: Callable[[dict], Coroutine] | None = None,
        tools_container: str = "",
        as_root: bool = False,
    ):
        self.timeout = timeout
        self.publish = publish
        self.tools_container = tools_container
        self.container_user = "root" if as_root else "drift"

    async def _emit(self, event: dict) -> None:
        """Publish an event if a publish callback is set."""
        if self.publish:
            try:
                await self.publish(event)
            except Exception as e:
                logger.warning("tool_runner.publish_error", error=str(e))

    async def run(
        self,
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        stream_stdout: bool = True,
        stdin: str | None = None,
    ) -> ToolResult:
        """Execute a command as an async subprocess.

        Args:
            cmd: Command as a LIST of arguments. Never shell=True.
            env: Optional environment variables to merge.
            cwd: Working directory.
            stream_stdout: If True, stream stdout lines via publish callback.
            stdin: Text to send on standard input. Without it, stdin is empty.

        Returns:
            ToolResult with exit code, captured output, timing info.
        """
        if not cmd or not isinstance(cmd, list):
            raise ToolRunnerError("Command must be a non-empty list of strings")

        # Route execution through the tools container if configured
        tool_name = cmd[0]
        kill_command: list[str] | None = None
        if self.tools_container:
            pid_file = f"/tmp/drift-{uuid.uuid4().hex}.pid"  # nosec B108: in the container
            where = (self.tools_container, self.container_user)
            kill_command = container_kill_command(where[0], pid_file, where[1])
            cmd = container_command(where[0], cmd, pid_file, self.timeout + 10, where[1])

        # Arguments can hold passwords, so they are not logged
        logger.info("tool_runner.start", cmd=tool_name, timeout=self.timeout)
        await self._emit({"type": "progress", "tool": tool_name, "status": "starting"})

        start_time = time.monotonic()
        timed_out = False
        stdout_lines: list[str] = []
        stderr_lines: list[str] = []

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.DEVNULL if stdin is None else asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                cwd=cwd,
                limit=_MAX_LINE_BYTES,
            )
        except FileNotFoundError:
            raise ToolRunnerError(f"Binary not found: {tool_name}")
        except PermissionError:
            raise ToolRunnerError(f"Permission denied: {tool_name}")
        except OSError as e:
            raise ToolRunnerError(f"OS error executing {tool_name}: {e}")

        async def _read_stream(
            stream: asyncio.StreamReader,
            lines_buf: list[str],
            stream_name: str,
        ) -> None:
            kept = 0
            while True:
                try:
                    line_bytes = await stream.readline()
                except ValueError:
                    continue  # longer than the limit; asyncio has dropped it
                if not line_bytes:
                    break
                line = line_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                kept += len(line)
                if kept <= _MAX_OUTPUT_CHARS:
                    lines_buf.append(line)
                if stream_stdout and stream_name == "stdout":
                    await self._emit({"type": "output", "tool": tool_name, "line": line})

        async def _write_stdin() -> None:
            if stdin is None:
                return
            try:
                proc.stdin.write(stdin.encode("utf-8"))
                await proc.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass  # the tool exited without reading its input
            finally:
                proc.stdin.close()

        try:
            stdout_task = asyncio.create_task(_read_stream(proc.stdout, stdout_lines, "stdout"))
            stderr_task = asyncio.create_task(_read_stream(proc.stderr, stderr_lines, "stderr"))

            await asyncio.wait_for(
                asyncio.gather(_write_stdin(), stdout_task, stderr_task, proc.wait()),
                timeout=self.timeout,
            )
        except TimeoutError:
            timed_out = True
            logger.warning(
                "tool_runner.timeout",
                cmd=cmd[0],
                pid=proc.pid,
                timeout=self.timeout,
            )
            await self._emit(
                {
                    "type": "error",
                    "tool": tool_name,
                    "message": f"Timed out after {self.timeout}s",
                }
            )
            await self._kill(proc, kill_command)
            await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        except asyncio.CancelledError:
            logger.info("tool_runner.cancelled", cmd=tool_name)
            await asyncio.shield(self._kill(proc, kill_command))
            raise

        duration = time.monotonic() - start_time
        exit_code = proc.returncode if proc.returncode is not None else -1
        # "timeout" in the container reports 124, or 137 if it had to kill
        if kill_command and exit_code in (124, 137) and duration >= self.timeout:
            timed_out = True

        result = ToolResult(
            exit_code=exit_code,
            stdout="\n".join(stdout_lines),
            stderr="\n".join(stderr_lines),
            timed_out=timed_out,
            duration_seconds=round(duration, 2),
            command=cmd,
        )

        logger.info(
            "tool_runner.complete",
            cmd=tool_name,
            exit_code=exit_code,
            duration=result.duration_seconds,
            timed_out=timed_out,
            stdout_lines=len(stdout_lines),
            stderr_lines=len(stderr_lines),
        )

        await self._emit(
            {
                "type": "progress",
                "tool": tool_name,
                "status": "timeout" if timed_out else ("success" if exit_code == 0 else "error"),
                "exit_code": exit_code,
                "duration": result.duration_seconds,
            }
        )

        return result

    async def _kill(self, proc: asyncio.subprocess.Process, kill_command: list[str] | None) -> None:
        """Stop the tool: inside the container first, then the local process."""
        if kill_command:
            try:
                killer = await asyncio.create_subprocess_exec(
                    *kill_command,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                await asyncio.wait_for(killer.wait(), timeout=_KILL_GRACE_SECONDS * 3)
            except (OSError, TimeoutError) as e:
                logger.error("tool_runner.container_kill_failed", error=str(e))
        await self._graceful_kill(proc)

    @staticmethod
    async def _graceful_kill(proc: asyncio.subprocess.Process) -> None:
        """SIGTERM, wait grace period, then SIGKILL if still alive."""
        try:
            proc.terminate()
        except ProcessLookupError:
            return

        try:
            await asyncio.wait_for(proc.wait(), timeout=_KILL_GRACE_SECONDS)
        except TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                await proc.wait()
            except Exception:
                pass
