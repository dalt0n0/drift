"""theHarvester: email, name, subdomain, IP, and URL harvesting."""

from __future__ import annotations

from app.plugins.base import BasePlugin
from app.plugins.manifest import PluginManifest
from app.plugins.tool_runner import ToolResult


class TheHarvesterPlugin(BasePlugin):
    manifest = PluginManifest(
        name="theharvester",
        version="4.6.0",
        category="recon",
        is_intrusive=False,
        binary="theHarvester",
        inputs=["domains"],
        outputs=["emails", "subdomains", "hosts"],
        dependencies=[],
        rate_limit=2,
        timeout_seconds=300,
        safe_mode_allowed=True,
        target_form="domain",
        experimental=True,
    )

    def build_command(self, inputs: dict) -> list[str]:
        targets = inputs.get("targets", [])
        target = targets[0] if targets else ""
        sources = inputs.get(
            "sources",
            "certspotter,crtsh,hackertarget,otx,rapiddns,urlscan",  # none needs an API key
        )
        return [
            "theHarvester",
            "-d",
            target,
            "-b",
            sources,
        ]

    def parse_output(self, result: ToolResult, inputs: dict) -> dict:
        import re

        emails: dict[str, dict] = {}
        subdomains = []
        hosts = []

        # Lists follow a heading such as "[*] Hosts found: 12" and a line of dashes
        section = ""
        for line in result.stdout.splitlines():
            line = line.strip()
            heading = re.match(r"\[[*!]\]\s*(.*)", line)
            if heading:
                found = re.match(r"(\w+) found: \d+", heading.group(1))
                section = found.group(1).lower() if found else ""
            elif not line or not line.strip("-"):
                continue
            elif section == "emails" and "@" in line:
                emails[line.lower()] = {"email": line.lower(), "source": "theharvester"}
            elif section == "hosts":
                name, _, address = line.partition(":")
                if address:
                    address = address.split(",")[0].strip()
                    hosts.append({"ip": address, "hostname": name, "source": "theharvester"})
                else:
                    subdomains.append({"subdomain": name, "source": "theharvester"})

        return {
            "emails": list(emails.values()),
            "subdomains": subdomains,
            "hosts": hosts,
            "total_emails": len(emails),
            "total_subdomains": len(subdomains),
            "total_hosts": len(hosts),
        }
