"""ffuf: fast web fuzzer for directory and parameter discovery."""

from __future__ import annotations

import json
import re

from app.plugins.base import BasePlugin, refused_requests
from app.plugins.manifest import PluginManifest
from app.plugins.tool_runner import ToolResult

_DEFAULT_WORDLIST = "/opt/drift/wordlists/minimal.txt"


class FfufPlugin(BasePlugin):
    manifest = PluginManifest(
        name="ffuf",
        version="2.1.0",
        category="web",
        is_intrusive=True,
        binary="ffuf",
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
        wordlist = inputs.get("wordlist") or _DEFAULT_WORDLIST
        filter_codes = inputs.get("filter_codes", "404,400,403")
        extensions = inputs.get("extensions", "")

        url = target.rstrip("/") + "/FUZZ"

        cmd = [
            "ffuf",
            "-u",
            url,
            "-w",
            wordlist,
            "-json",  # JSONL to stdout — no temp file, works in container
            "-noninteractive",
            "-ac",  # leave out answers that the site gives to any path
            "-fc",
            filter_codes,
            "-mc",  # the default, and 429 to notice that the site refuses requests
            "200-299,301,302,307,401,403,405,429,500",
            # -ac learns what to leave out while other requests are already going. With the
            # default of 40, it can learn to leave out the refusals.
            "-t",
            "10",
        ]
        if extensions:
            cmd.extend(["-e", extensions])
        if inputs.get("rate"):
            cmd.extend(["-rate", str(inputs["rate"])])
        return cmd

    def parse_output(self, result: ToolResult, inputs: dict) -> dict:
        findings = []
        refused = 0
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
                if r.get("status") == 429:
                    refused += 1
                    continue
                findings.append(
                    {
                        "url": r.get("url", ""),
                        "path": r.get("input", {}).get("FUZZ", ""),
                        "status": r.get("status", 0),
                        "length": r.get("length", 0),
                        "words": r.get("words", 0),
                        "lines": r.get("lines", 0),
                        "content_type": r.get("content-type", ""),
                        "redirect_location": r.get("redirectlocation", ""),
                    }
                )
            except json.JSONDecodeError:
                continue

        parsed = {"findings": findings, "total": len(findings), **refused_requests(refused)}
        # ffuf reports success even if it could not reach the site
        progress = re.findall(r"Progress: \[\d+/(\d+)\].*?Errors: (\d+)", result.stderr)
        if progress and not findings and 0 < int(progress[-1][0]) <= int(progress[-1][1]):
            parsed["error"] = f"All {progress[-1][0]} requests failed. Is the address right?"
        return parsed
