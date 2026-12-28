"""Nikto: web server scanner."""

from __future__ import annotations

import re

from app.plugins.base import BasePlugin
from app.plugins.manifest import PluginManifest
from app.plugins.tool_runner import ToolResult


class NiktoPlugin(BasePlugin):
    manifest = PluginManifest(
        name="nikto",
        version="2.1.6",
        category="web",
        is_intrusive=True,
        binary="nikto",
        inputs=["targets"],
        outputs=["findings"],
        dependencies=[],
        rate_limit=2,
        timeout_seconds=600,
        safe_mode_allowed=False,
        target_form="url",
    )

    def build_command(self, inputs: dict) -> list[str]:
        targets = inputs.get("targets", [])
        target = targets[0] if targets else ""
        return [
            "nikto",
            "-h",
            target,
            "-nointeractive",
            "-Tuning",
            "x",  # all checks
        ]

    def parse_output(self, result: ToolResult, inputs: dict) -> dict:
        findings = []
        raw = (result.stdout or "") + "\n" + (result.stderr or "")

        # Findings name a path: "+ [013587] /path: Description" or, in older versions,
        # "+ OSVDB-123: /path: Description". Other lines describe the scan itself.
        pattern = re.compile(
            r"^\+\s+(?:\[\d+\]\s+)?(?:OSVDB-\d+:\s+)?(/\S*):\s+(.+)$", re.MULTILINE
        )
        for m in pattern.finditer(raw):
            path = m.group(1).strip()
            msg = m.group(2).strip()
            osvdb_match = re.search(r"OSVDB-(\d+)", m.group(0))
            findings.append(
                {
                    "path": path,
                    "msg": msg,
                    "osvdb": osvdb_match.group(1) if osvdb_match else "",
                    "severity": _infer_severity(msg),
                }
            )

        return {"findings": findings, "total": len(findings)}


def _infer_severity(msg: str) -> str:
    msg_l = msg.lower()
    if any(
        k in msg_l
        for k in ("remote file inclusion", "rfi", "rce", "remote code", "shell", "backdoor")
    ):
        return "critical"
    if any(
        k in msg_l
        for k in (
            "sql injection",
            "sqli",
            "xss",
            "cross-site",
            "directory traversal",
            "lfi",
            "path traversal",
        )
    ):
        return "high"
    if any(
        k in msg_l
        for k in (
            "csrf",
            "clickjacking",
            "default credential",
            "default password",
            "weak",
            "insecure",
        )
    ):
        return "medium"
    if any(k in msg_l for k in ("information disclosure", "version", "banner", "header", "cookie")):
        return "low"
    return "info"
