"""testssl.sh: comprehensive TLS/SSL testing."""

from __future__ import annotations

import json
import re

from app.plugins.base import BasePlugin
from app.plugins.manifest import PluginManifest
from app.plugins.tool_runner import ToolResult

_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "info",
    "OK": "info",
    "WARN": "low",
    "NOT ok": "medium",
}

# The JSON goes to stdout together with the readable report, so pick out the entries
_ENTRY_RE = re.compile(r'\{\s*"id"\s*:')
# "WARN" is about problems of the scan itself, not about the server
_NOT_A_PROBLEM = ("OK", "INFO", "WARN")


class TestsslPlugin(BasePlugin):
    manifest = PluginManifest(
        name="testssl",
        version="3.2",
        category="web",
        is_intrusive=False,
        binary="testssl.sh",
        inputs=["targets"],
        outputs=["findings"],
        dependencies=[],
        rate_limit=5,
        timeout_seconds=300,
        safe_mode_allowed=True,
        target_form="host",
    )

    def build_command(self, inputs: dict) -> list[str]:
        targets = inputs.get("targets", [])
        target = targets[0] if targets else ""
        return [
            "testssl.sh",
            "--jsonfile",
            "/dev/stdout",
            "--quiet",
            "--fast",
            "--color",
            "0",
            target,
        ]

    def parse_output(self, result: ToolResult, inputs: dict) -> dict:
        findings = []
        for match in _ENTRY_RE.finditer(result.stdout):
            try:
                entry, _ = json.JSONDecoder().raw_decode(result.stdout, match.start())
            except json.JSONDecodeError:
                continue
            severity = _SEVERITY_MAP.get(entry.get("severity", "INFO").upper(), "info")
            name = entry.get("id", "")
            # Single ciphers repeat what the "cipherlist_" entries say about all of them
            if entry.get("severity") in _NOT_A_PROBLEM or name.startswith(("cipher-", "overall_")):
                continue
            findings.append(
                {
                    "id": name,
                    "ip": entry.get("ip", ""),
                    "port": entry.get("port", ""),
                    "finding": entry.get("finding", ""),
                    "severity": severity,
                    "cve": entry.get("cve", ""),
                    "cwe": entry.get("cwe", ""),
                }
            )

        return {"findings": findings, "total": len(findings)}
