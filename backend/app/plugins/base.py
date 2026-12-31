"""Base plugin class: defines the standard interface all tool plugins implement."""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime

import structlog

from app.config import get_settings
from app.plugins.manifest import PluginManifest
from app.plugins.rate_limiter import RateLimiter
from app.plugins.scope_guard import scope_guard
from app.plugins.tool_runner import ToolResult, ToolRunner
from app.services import storage

logger = structlog.get_logger(__name__)


RESULT_KEYS = ("findings", "subdomains", "hosts", "ports", "urls", "results", "emails")


def artifact_prefix(engagement_id: str | uuid.UUID, run_id: str | uuid.UUID) -> str:
    """Where a run's artifacts are stored."""
    return f"artifacts/{engagement_id}/{run_id}/"


# Fewer refusals than this can be one page that is limited by itself
_REFUSALS_THAT_COUNT = 5


def refused_requests(count: int) -> dict:
    """Marks a step as failed if the site answered "too many requests" (429) to many of them.

    What was refused was not tested, so an empty result would look better than it is.
    """
    if count < _REFUSALS_THAT_COUNT:
        return {}
    return {
        "error": f"The site refused {count} requests because there were too many (429).",
        "cause": "refused",
    }


def _redactor(secret: str | None) -> Callable[[str], str]:
    """Return a function that hides a password that a tool repeats in its output."""
    if not secret:
        return lambda text: text
    # Short passwords would also match inside ordinary words
    pattern = re.compile(
        re.escape(secret) if len(secret) > 3 else rf"(?<!\w){re.escape(secret)}(?!\w)"
    )
    return lambda text: pattern.sub("********", text)


# However slow a tool has to be, it ends after this
_LONGEST_SLOW_SCAN = 4 * 3600


def _count_ports(inputs: dict) -> int:
    if not inputs.get("ports"):
        return int(inputs.get("top_ports") or 1000)  # what the port scanners use by default
    ends = [[int(n) for n in part.split("-")] for part in inputs["ports"].split(",")]
    return sum(max(1, e[-1] - e[0] + 1) for e in ends)


def _count_addresses(target: str) -> int:
    try:
        return ipaddress.ip_network(target, strict=False).num_addresses
    except ValueError:
        return 1


def time_limit(manifest: PluginManifest, inputs: dict) -> int:
    """Seconds that the tool may take. One that is slowed down gets the time it needs."""
    seconds = manifest.timeout_seconds
    each = manifest.requests_per_target + _count_ports(inputs) * manifest.requests_per_port
    if inputs.get("rate") and each:
        requests = each * sum(_count_addresses(t) for t in inputs.get("targets", []))
        needed = 60 + 1.25 * requests / inputs["rate"]
        seconds = max(seconds, int(min(needed, _LONGEST_SLOW_SCAN)))
    if inputs.get("max_seconds"):
        seconds = min(seconds, inputs["max_seconds"])
    return seconds


class BasePlugin(ABC):
    """Abstract base class for all Drift tool plugins.

    Subclasses must define:
        - manifest: PluginManifest class attribute
        - build_command(): construct the command list from inputs
        - parse_output(): parse ToolResult into structured findings

    The `run()` method handles the full lifecycle:
        1. Validate inputs vs scope (via ScopeGuard)
        2. Acquire rate-limit slot
        3. Build and execute the subprocess
        4. Stream stdout to publish callback
        5. Parse output into structured data
        6. Store artifacts to MinIO
        7. Release rate-limit slot
    """

    manifest: PluginManifest

    def __init__(self, rate_limiter: RateLimiter | None = None):
        self._rate_limiter = rate_limiter

    @abstractmethod
    def build_command(self, inputs: dict) -> list[str]:
        """Build the command-line argument list from inputs.

        Args:
            inputs: Dict with at minimum "targets" key.

        Returns:
            Command as a list of strings. NEVER use shell=True.
        """
        ...

    @abstractmethod
    def parse_output(self, result: ToolResult, inputs: dict) -> dict:
        """Parse raw tool output into structured findings.

        Args:
            result: The ToolResult from execution.
            inputs: Original inputs for context.

        Returns:
            Dict with structured output (findings, subdomains, ports, etc.). An "error"
            marks the step as failed, for tools that report success regardless, and a
            "cause" says which kind of failure it is (see run_executor.py).
        """
        ...

    def build_stdin(self, inputs: dict) -> str | None:
        """Text to send to the tool on standard input, if it needs any."""
        return None

    @scope_guard
    async def run(
        self,
        inputs: dict,
        run_id: str | uuid.UUID,
        publish: Callable[[dict], Coroutine] | None = None,
    ) -> dict:
        """Execute the plugin's tool and return structured results.

        Callers must also pass ``scope``, a ScopePolicy. The scope_guard decorator
        consumes it, and nothing runs without it.

        Args:
            inputs: Must contain "targets" and optionally "engagement_id".
            run_id: The EngagementRun ID for artifact storage.
            publish: Async callback for streaming events to WebSocket.

        Returns:
            Dict with parsed results, timing, and artifact paths.
        """
        engagement_id = inputs.get("engagement_id", "unknown")
        tool_name = self.manifest.name

        # Acquire rate limit
        if self._rate_limiter and self.manifest.rate_limit > 0:
            await self._rate_limiter.acquire(
                tool_name,
                max_concurrent=self.manifest.rate_limit,
                timeout=self.manifest.timeout_seconds,
            )

        try:
            # Build command
            cmd = self.build_command(inputs)

            if publish:
                await publish(
                    {
                        "type": "progress",
                        "tool": tool_name,
                        "status": "running",
                        "command": cmd[0],
                    }
                )

            # Execute — route through tools container if configured
            tools_container = get_settings().TOOLS_CONTAINER

            hide = _redactor(inputs.get("password"))

            async def publish_safely(event: dict) -> None:
                if "line" in event:
                    event = {**event, "line": hide(event["line"])}
                await publish(event)

            runner = ToolRunner(
                timeout=time_limit(self.manifest, inputs),
                publish=publish_safely if publish else None,
                tools_container=tools_container,
                as_root=self.manifest.needs_root,
            )
            result = await runner.run(cmd, stdin=self.build_stdin(inputs))

            result.stdout, result.stderr = hide(result.stdout), hide(result.stderr)

            # Parse output
            parsed = self.parse_output(result, inputs)

            # Build artifact JSONL
            artifact_lines = self._build_artifact_lines(parsed, result, inputs)

            # Store the parsed results and the untouched output
            part = f"-{inputs['part'] + 1}" if inputs.get("part") else ""
            names = []
            for name, lines in (
                (f"{tool_name}{part}.jsonl", artifact_lines),
                (f"{tool_name}{part}.stdout.txt", [result.stdout]),
                (f"{tool_name}{part}.stderr.txt", [result.stderr]),
            ):
                path = f"{artifact_prefix(engagement_id, run_id)}{name}"
                if any(lines) and await self._store_artifact(path, lines):
                    names.append(name)
            # Some scanners exit with a code that counts the problems they found
            useful = any(parsed.get(key) for key in RESULT_KEYS)
            problem, cause = parsed.pop("error", None), parsed.pop("cause", None)
            ok = not result.timed_out and not problem and (result.exit_code == 0 or useful)

            if publish:
                await publish(
                    {
                        "type": "progress",
                        "tool": tool_name,
                        "status": "completed",
                        "exit_code": result.exit_code,
                        "duration": result.duration_seconds,
                        "findings_count": len(parsed.get("findings", [])),
                    }
                )

            return {
                "tool": tool_name,
                "status": "success" if ok else "error",
                "exit_code": result.exit_code,
                "timed_out": result.timed_out,
                "duration_seconds": result.duration_seconds,
                "artifacts": names,
                "parsed": parsed,
                "error": problem,
                "cause": cause,
                # Include stderr tail so executor can surface a useful error message
                "stderr": result.stderr[-500:] if result.stderr else "",
            }

        except Exception as e:
            logger.error(
                "plugin.run_error",
                plugin=tool_name,
                error=str(e),
                run_id=str(run_id),
            )
            if publish:
                await publish(
                    {
                        "type": "error",
                        "tool": tool_name,
                        "message": str(e),
                    }
                )
            return {
                "tool": tool_name,
                "status": "error",
                "error": str(e),
            }
        finally:
            # Release rate limit
            if self._rate_limiter and self.manifest.rate_limit > 0:
                await self._rate_limiter.release(tool_name)

    def _build_artifact_lines(self, parsed: dict, result: ToolResult, inputs: dict) -> list[str]:
        """Build JSONL artifact lines from parsed output."""
        lines = []
        meta = {
            "tool": self.manifest.name,
            "version": self.manifest.version,
            "timestamp": datetime.now(UTC).isoformat(),
            "exit_code": result.exit_code,
            "duration_seconds": result.duration_seconds,
            "timed_out": result.timed_out,
            "targets": inputs.get("targets", []),
        }
        lines.append(json.dumps({"type": "meta", **meta}, default=str))

        # Add individual findings/results as JSONL entries
        for key in RESULT_KEYS:
            items = parsed.get(key, [])
            for item in items:
                if isinstance(item, dict):
                    lines.append(json.dumps({"type": key, **item}, default=str))
                else:
                    lines.append(json.dumps({"type": key, "value": str(item)}, default=str))

        return lines

    async def _store_artifact(self, path: str, lines: list[str]) -> bool:
        """Store one artifact. Returns False if storage is not available."""
        data = ("\n".join(lines) + "\n").encode("utf-8")
        try:
            await storage.put(get_settings().MINIO_BUCKET_ARTIFACTS, path, data, "text/plain")
            return True
        except storage.StorageError as e:
            # Don't fail the run if artifact storage fails
            logger.warning("plugin.artifact_store_error", path=path, error=str(e))
            return False
