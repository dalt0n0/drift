"""Reads results exported from Nmap, Burp Suite and Nessus."""

from __future__ import annotations

import base64
import binascii
from html import unescape

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from app.plugins.recon.nmap import NmapPlugin
from app.plugins.tool_runner import ToolResult
from app.services.results import (
    AssetData,
    AssetKind,
    FindingData,
    _host,
    _number,
    _plain,
    _service,
    _url,
    assets_from,
    with_port,
)


class ImportFormatError(ValueError):
    """The file is not in a supported format."""


_NESSUS_SEVERITY = {"0": "info", "1": "low", "2": "medium", "3": "high", "4": "critical"}
_EVIDENCE_CHARS = 20_000


def read(content: bytes) -> tuple[str, list[AssetData], list[FindingData]]:
    """Return the tool's name, its assets and its findings."""
    try:
        root = fromstring(content)
    except (ParseError, DefusedXmlException, ValueError, LookupError):
        raise ImportFormatError("This is not a readable XML file.") from None
    if root.tag == "nmaprun":
        text = content.decode("utf-8", errors="replace")
        parsed = NmapPlugin().parse_output(ToolResult(exit_code=0, stdout=text, stderr=""), {})
        return "nmap", assets_from("nmap", parsed), []
    if root.tag == "issues":
        return "burp", *_burp(root)
    if root.tag == "NessusClientData_v2":
        return "nessus", *_nessus(root)
    raise ImportFormatError("Upload Nmap XML (-oX), a Burp XML report or a .nessus file.")


def _text(element, name: str) -> str:
    return unescape(element.findtext(name) or "").strip()


def _burp_message(issue, name: str) -> str:
    node = issue.find(f"requestresponse/{name}")
    if node is None or not node.text:
        return ""
    if node.get("base64") != "true":
        return node.text[:_EVIDENCE_CHARS]
    try:
        return base64.b64decode(node.text).decode("utf-8", errors="replace")[:_EVIDENCE_CHARS]
    except binascii.Error:
        return ""


def _burp(root) -> tuple[list[AssetData], list[FindingData]]:
    assets, findings = [], []
    for issue in root.iter("issue"):
        base, path = _text(issue, "host"), _text(issue, "path")
        severity = _text(issue, "severity").lower()
        if severity == "false positive":
            continue
        findings.append(
            FindingData(
                title=_text(issue, "name"),
                target=base + path,
                severity={"information": "info"}.get(severity, severity),
                description="\n\n".join(
                    filter(
                        None,
                        (
                            _plain(_text(issue, "issueBackground")),
                            _plain(_text(issue, "issueDetail")),
                        ),
                    )
                ),
                key=f"burp:{_text(issue, 'type')}:{_text(issue, 'location')}",
                category="web",
                remediation=_plain(_text(issue, "remediationBackground")) or None,
                evidence={
                    "plugin": "burp",
                    "request": _burp_message(issue, "request"),
                    "response": _burp_message(issue, "response"),
                    "confidence": _text(issue, "confidence"),
                },
            )
        )
        site = _url(AssetKind.web, base)
        assets += [a for a in (site, _host(site.host) if site else None) if a]
    return assets, findings


def _nessus(root) -> tuple[list[AssetData], list[FindingData]]:
    assets, findings = [], []
    for host in root.iter("ReportHost"):
        name = host.get("name", "")
        tags = {t.get("name"): t.text for t in host.iter("tag")}
        ip = tags.get("host-ip")
        found = _host(
            name,
            addresses=[ip] if ip else [],
            os=[tags["operating-system"]] if tags.get("operating-system") else [],
        )
        assets += [found] if found else []
        for item in host.iter("ReportItem"):
            port, protocol = item.get("port", "0"), item.get("protocol", "tcp")
            assets += _service(name, port, protocol, name=item.get("svc_name", "").rstrip("?"))
            severity = _NESSUS_SEVERITY.get(item.get("severity", "0"), "info")
            if severity == "info":
                continue
            findings.append(
                FindingData(
                    title=item.get("pluginName", ""),
                    **(with_port(f"{name}:{port}") if port != "0" else {"target": name}),
                    severity=severity,
                    description=_text(item, "description") or _text(item, "synopsis"),
                    key=f"nessus:{item.get('pluginID')}",
                    category=(item.get("pluginFamily") or "")[:64] or None,
                    cwe=f"CWE-{_text(item, 'cwe')}" if _text(item, "cwe").isdigit() else None,
                    remediation=_text(item, "solution") or None,
                    cve_ids=sorted({c.text.strip().upper() for c in item.findall("cve") if c.text}),
                    cvss_score=_number(
                        _text(item, "cvss3_base_score") or _text(item, "cvss_base_score")
                    ),
                    cvss_vector=_text(item, "cvss3_vector") or None,
                    evidence={
                        "plugin": "nessus",
                        "output": _text(item, "plugin_output")[:_EVIDENCE_CHARS],
                    },
                )
            )
    return assets, findings
