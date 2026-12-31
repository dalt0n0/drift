"""Turns each tool's parsed output into assets and findings, and saves them without duplicates."""

from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import case, func, literal_column
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset import Asset, AssetKind
from app.models.finding import Finding, FindingSeverity, FindingStatus, host_of

# Crawlers can return tens of thousands of pages. The rest stays in the artifact.
MAX_URLS_PER_STEP = 1_000
_MAX_VALUE = 1024
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE_RE = re.compile(r"(?:CWE-)?(\d{1,5})", re.IGNORECASE)
_HOST_RE = re.compile(r"[a-z0-9_]([a-z0-9_.-]*[a-z0-9])?", re.IGNORECASE)


@dataclass
class AssetData:
    kind: AssetKind
    value: str
    host: str = ""
    data: dict = field(default_factory=dict)


@dataclass
class FindingData:
    title: str
    target: str
    severity: str = "info"
    description: str = ""
    # What makes two reports the same issue, together with the target
    key: str = ""
    # An earlier spelling of the target, so that stored findings are still recognised
    known_as: str = ""
    category: str | None = None
    cwe: str | None = None
    remediation: str | None = None
    cve_ids: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None
    tags: list[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)

    def fingerprint(self) -> str:
        # Paths, queries and parameter names can differ by case alone
        identity = (
            f"{(self.key or self.title).strip()}\n{normal_target(self.known_as or self.target)}"
        )
        return hashlib.sha256(identity.encode()).hexdigest()


def clean(value: Any) -> Any:
    """Remove NUL characters, which Postgres cannot store."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean(v) for v in value]
    return value


def normal_target(target: str) -> str:
    """One spelling per place, so that repeated scans agree with each other."""
    target = target.strip()
    if "://" not in target:
        host, slash, path = target.partition("/")
        return f"{host.lower()}{slash}{path}".rstrip("/")
    parts = urlsplit(target)
    port = {("https", ":443"): "", ("http", ":80"): ""}
    host = parts.netloc.lower()
    for (scheme, suffix), new in port.items():
        if parts.scheme.lower() == scheme and host.endswith(suffix):
            host = host[: -len(suffix)] + new
    return f"{parts.scheme.lower()}://{host}{parts.path.rstrip('/')}" + (
        f"?{parts.query}" if parts.query else ""
    )


# ── Assets ───────────────────────────────────────────────────────────────────


def _host(value: Any, **data) -> AssetData | None:
    name = str(value or "").strip().lower().rstrip(".").removeprefix("*.")
    is_ip = re.fullmatch(r"[0-9a-f:.]*[:.][0-9a-f:.]*", name)
    if not name or len(name) > 255 or not (is_ip or ("." in name and _HOST_RE.fullmatch(name))):
        return None
    return AssetData(AssetKind.host, name, name, {k: v for k, v in data.items() if v})


def _service(host: Any, port: Any, protocol: str = "tcp", **data) -> list[AssetData]:
    owner = _host(host)
    if owner is None or not str(port).isdigit() or not 0 < int(port) < 65536:
        return []
    data = {
        "port": int(port),
        "protocol": protocol or "tcp",
        **{k: v for k, v in data.items() if v},
    }
    shown = f"[{owner.host}]" if ":" in owner.host else owner.host
    return [
        owner,
        AssetData(AssetKind.service, f"{shown}:{int(port)}/{data['protocol']}", owner.host, data),
    ]


def _url(kind: AssetKind, value: Any, **data) -> AssetData | None:
    url = str(value or "").strip()
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    if not host or not url.lower().startswith(("http://", "https://")) or len(url) > _MAX_VALUE:
        return None
    return AssetData(kind, normal_target(url), host[:255], {k: v for k, v in data.items() if v})


def assets_from(plugin: str, parsed: dict) -> list[AssetData]:
    """The hosts, services and pages in one tool's parsed output."""
    found: list[AssetData | None] = []
    for item in _dicts(parsed.get("subdomains")):
        found.append(_host(item.get("subdomain")))
    for item in _dicts(parsed.get("ports")):
        found.extend(
            _service(
                item.get("ip"), item.get("port"), item.get("protocol"), name=item.get("service")
            )
        )
    for item in _dicts(parsed.get("hosts")):
        if plugin != "nmap":
            found.append(
                _host(item.get("hostname"), addresses=[item["ip"]] if item.get("ip") else [])
            )
            continue
        addresses = [
            a["addr"] for a in item.get("addresses", []) if a.get("addrtype", "").startswith("ip")
        ]
        names = [h["name"] for h in item.get("hostnames", []) if h.get("type") == "user"]
        name = (names or addresses or [""])[0]
        found.append(
            _host(name, addresses=addresses, os=[o["name"] for o in item.get("os_matches", [])])
        )
        for port in _dicts(item.get("ports")):
            service = port.get("service") or {}
            found.extend(
                _service(
                    name,
                    port.get("port"),
                    port.get("protocol"),
                    **{
                        k: service.get(k)
                        for k in ("name", "product", "version", "extrainfo", "cpe")
                    },
                )
            )
    if plugin == "dnsx":
        for item in _dicts(parsed.get("results")):
            records = {k: item.get(k) for k in ("cname", "mx", "ns", "txt")}
            addresses = [*(item.get("a") or []), *(item.get("aaaa") or [])]
            found.append(_host(item.get("host"), addresses=addresses, **records))
    if plugin == "httpx":
        for item in _dicts(parsed.get("results")):
            fields = ("status_code", "title", "tech", "webserver", "content_length", "location")
            site = _url(AssetKind.web, item.get("url"), **{k: item.get(k) for k in fields})
            found.extend([site, _host(site.host) if site else None])

    pages = [*_dicts(parsed.get("urls"))]
    if plugin in ("ffuf", "feroxbuster", "gobuster"):
        pages += _dicts(parsed.get("findings"))
    for item in pages[:MAX_URLS_PER_STEP]:
        found.append(
            _url(
                AssetKind.url,
                item.get("url"),
                status_code=item.get("status"),
                method=item.get("method"),
            )
        )

    # Merge repeats within this step: one statement cannot update a row twice
    merged: dict[tuple, AssetData] = {}
    for asset in found:
        if asset is None:
            continue
        seen = merged.setdefault((asset.kind, asset.value), asset)
        seen.data |= asset.data
    return list(merged.values())


# ── Findings ─────────────────────────────────────────────────────────────────


def _dicts(value: Any) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    return [str(v) for v in value] if isinstance(value, (list, tuple)) else []


def _number(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if 0 < number <= 10 else None


def _join(host: str, path: str) -> str:
    if path.startswith("/") and "://" in host:
        parts = urlsplit(host)
        return f"{parts.scheme}://{parts.netloc}{path}"
    return path if "://" in path else host


def with_port(target: str) -> dict[str, str]:
    """The target for "address:port". An IPv6 address needs brackets to keep the two apart."""
    address, _, port = target.rpartition(":")
    if ":" not in address:
        return {"target": target}
    return {"target": f"[{address.strip('[]')}]:{port}", "known_as": target}


def _nuclei(item: dict, target: str) -> FindingData:
    return FindingData(
        title=item.get("name") or item.get("template_id") or "",
        target=item.get("matched_at") or item.get("host") or target,
        description=item.get("description") or "",
        key=item.get("template_id") or "",
        category="web",
        cwe=next(iter(_strings(item.get("cwe_id"))), None),
        remediation=item.get("remediation") or None,
        cvss_vector=item.get("cvss_vector") or None,
        tags=_strings(item.get("tags")),
    )


def _nikto(item: dict, target: str) -> FindingData:
    message = item.get("msg") or ""
    return FindingData(
        title=message.split(". ")[0],
        target=_join(target, item.get("path") or ""),
        description=message,
        # The contents of a header can differ on every visit
        key=f"nikto:{message.split(', with contents:')[0].split('. ')[0]}",
        category="web",
    )


def _testssl(item: dict, target: str) -> FindingData | None:
    if item.get("severity") == "info":
        return None  # hundreds of lines describing a normal configuration
    host = (item.get("ip") or target).split("/")[0]
    return FindingData(
        title=f"TLS: {item.get('id', '')}: {item.get('finding', '')}",
        **with_port(f"{host}:{item.get('port') or 443}"),
        key=f"testssl:{item.get('id', '')}",
        category="tls",
        cwe=item.get("cwe"),
    )


def _sslyze(item: dict, target: str) -> FindingData | None:
    kind, title = item.get("type"), ""
    remediation = None
    if kind == "certificate":
        if item.get("verified"):
            return None
        title, item = "TLS certificate is not trusted", {**item, "severity": "medium"}
        remediation = "Install a certificate from a trusted authority, with its full chain."
    elif kind == "weak_protocol":
        version = str(item.get("protocol", "")).upper().replace(".", " ", 1)
        title = f"Outdated protocol accepted: {version}"
        remediation = "Accept only TLS 1.2 and TLS 1.3."
    elif kind == "vulnerability":
        title = f"TLS weakness: {str(item.get('name', '')).replace('_', ' ')}"
    return FindingData(
        title=title,
        **(with_port(item["host"]) if item.get("host") else {"target": target}),
        severity=item.get("severity") or "info",
        description=item.get("detail") or "",
        category="tls",
        remediation=remediation,
    )


def _wapiti(item: dict, target: str) -> FindingData:
    parameter = item.get("parameter") or ""
    return FindingData(
        title=item.get("name") or "",
        target=_join(target, item.get("path") or ""),
        description=item.get("info") or "",
        key=f"wapiti:{item.get('name')}:{parameter}",
        category="web",
    )


def _zap(item: dict, target: str) -> FindingData:
    pages = _dicts(item.get("instances"))
    return FindingData(
        title=item.get("name") or "",
        target=(pages[0].get("uri") if pages else "") or target,
        description=_plain(item.get("description")),
        key=f"zap:{item.get('alert_ref') or item.get('name')}",
        category="web",
        cwe=item.get("cwe"),
        remediation=_plain(item.get("solution")) or None,
    )


def _smb(item: dict, target: str) -> FindingData | None:
    place = {"target": item.get("host") or item.get("ip") or target}
    kind, detail = item.get("type"), str(item.get("detail") or "")
    if kind == "smb_share":
        if item.get("severity") == "info":
            return None
        title = f"SMB share '{item.get('share')}' is accessible"
        detail = f"Access: {item.get('access')}. {item.get('comment') or ''}".strip()
    elif kind in ("smb_users", "smb_groups"):
        title = f"SMB {kind.removeprefix('smb_')} can be listed"
    elif kind == "password_policy" and item.get("severity") == "high":
        title = f"Short passwords allowed: minimum length {item.get('min_length')}"
    elif kind == "ldap_summary":
        title = "LDAP directory can be read anonymously"
    elif kind == "snmp_community":
        title = f"SNMP community string '{item.get('community')}' is accepted"
        detail = str(item.get("sysDescr") or "")
    elif kind == "netexec_result" and item.get("severity") != "info":
        title = f"{item.get('protocol')} login " + (
            "as administrator" if item.get("admin") else "accepted"
        )
        detail = str(item.get("result") or "")
        place = with_port(f"{item.get('ip')}:{item.get('port')}")
    else:
        return None
    return FindingData(title=title, **place, description=detail, category="network")


def _cloud(item: dict, target: str) -> FindingData:
    resource = item.get("resource_arn") or item.get("resource_id") or item.get("resource")
    check = item.get("check_id") or item.get("plugin") or ""
    return FindingData(
        title=item.get("check_title") or item.get("title") or item.get("description") or check,
        target=resource or item.get("service") or target or "cloud account",
        description="\n\n".join(
            str(item[k]) for k in ("description", "message", "risk") if item.get(k)
        ),
        key=check,
        category="cloud",
        remediation=_plain(item.get("recommendation")) or None,
    )


def _plain(value: Any) -> str:
    """Text without HTML tags, which ZAP and Prowler include."""
    return re.sub(r"<[^>]+>", " ", str(value or "")).strip()


_BUILDERS = {
    "nuclei": _nuclei,
    "nikto": _nikto,
    "testssl": _testssl,
    "sslyze": _sslyze,
    "wapiti": _wapiti,
    "zap": _zap,
    "smbmap": _smb,
    "enum4linux-ng": _smb,
    "netexec": _smb,
    "ldapsearch": _smb,
    "onesixtyone": _smb,
    "prowler": _cloud,
    "scoutsuite": _cloud,
    "cloudsploit": _cloud,
}


def findings_from(plugin: str, parsed: dict, target: str) -> list[FindingData]:
    """The issues in one tool's parsed output."""
    build = _BUILDERS.get(plugin)
    if build is None:
        return []
    merged: dict[str, FindingData] = {}
    for item in _dicts(parsed.get("findings")):
        finding = build(item, target)
        if finding is None or not finding.title.strip():
            continue
        if finding.severity == "info":
            finding.severity = str(item.get("severity") or "info").lower()
        if finding.severity not in FindingSeverity.__members__:
            finding.severity = "info"
        text = " ".join([*_strings(item.get("cve_id")), str(item.get("cve") or "")])
        finding.cve_ids = sorted({cve.upper() for cve in _CVE_RE.findall(text)})
        finding.cvss_score = _number(item.get("cvss_score"))
        cwe = _CWE_RE.fullmatch(str(finding.cwe or "").split(" ")[0])
        finding.cwe = f"CWE-{int(cwe.group(1))}" if cwe else None
        finding.evidence = {"raw": item, "plugin": plugin}
        merged.setdefault(finding.fingerprint(), finding)
    return list(merged.values())


# ── Saving ───────────────────────────────────────────────────────────────────


async def save_assets(
    db: AsyncSession,
    engagement_id: uuid.UUID,
    run_id: uuid.UUID | None,
    source: str,
    assets: Iterable[AssetData],
) -> int:
    """Add new assets and refresh known ones. Returns how many are new."""
    now = datetime.now(UTC)
    rows = [
        {
            "id": uuid.uuid4(),
            "engagement_id": engagement_id,
            "run_id": run_id,
            "kind": a.kind.value,
            "value": clean(a.value),
            "host": clean(a.host),
            "data": clean(a.data),
            "sources": [source],
            "first_seen_at": now,
            "last_seen_at": now,
        }
        # A fixed order keeps two runs from locking the same rows in opposite orders
        for a in sorted(assets, key=lambda a: (a.kind.value, a.value))
    ]
    new = 0
    for start in range(0, len(rows), 500):
        stmt = insert(Asset).values(rows[start : start + 500])
        stmt = stmt.on_conflict_do_update(
            constraint="uq_assets_identity",
            set_={
                "data": Asset.data.op("||")(stmt.excluded.data),
                "sources": case(
                    (Asset.sources.any(source), Asset.sources),
                    else_=func.array_append(Asset.sources, source),
                ),
                "last_seen_at": now,
                "run_id": func.coalesce(stmt.excluded.run_id, Asset.run_id),
            },
        ).returning(literal_column("(xmax = 0)"))
        new += sum((await db.execute(stmt)).scalars())
    return new


async def save_findings(
    db: AsyncSession,
    engagement_id: uuid.UUID,
    run_id: uuid.UUID | None,
    source: str,
    findings: Iterable[FindingData],
) -> list[str]:
    """Add new findings as suggestions and count known ones as seen again.

    A person's edits are never overwritten. A finding marked as fixed opens again.
    Returns the severity of each new one.
    """
    from app.core.attack import tag_finding

    now = datetime.now(UTC)
    rows = [
        {
            "id": uuid.uuid4(),
            "engagement_id": engagement_id,
            "run_id": run_id,
            "title": clean(f.title)[:512],
            "description": clean(f.description or f.title),
            "severity": f.severity,
            "status": FindingStatus.suggested.value,
            "affected_target": clean(f.target)[:512],
            "host": "" if f.category == "cloud" else host_of(clean(f.target)[:512]),
            "category": f.category,
            "cwe": f.cwe,
            "remediation": clean(f.remediation),
            "cve_ids": f.cve_ids,
            "cvss_score": f.cvss_score,
            "cvss_vector": (f.cvss_vector or "")[:256] or None,
            "cisa_kev": False,
            "attack_technique_ids": tag_finding(f.title, f.description, source),
            "tags": clean(f.tags)[:20],
            "evidence": clean(f.evidence),
            "discovered_by": source[:128],
            "deduplicated_from": [],
            "fingerprint": f.fingerprint(),
            "times_seen": 1,
            "last_seen_at": now,
            "retests": [],
            "created_at": now,
            "updated_at": now,
        }
        for f in sorted(findings, key=lambda f: f.fingerprint())
    ]
    new: list[str] = []
    for start in range(0, len(rows), 200):
        stmt = insert(Finding).values(rows[start : start + 200])
        stmt = stmt.on_conflict_do_update(
            constraint="uq_findings_fingerprint",
            set_={
                "times_seen": Finding.times_seen + 1,
                "last_seen_at": now,
                "status": case(
                    (Finding.status == FindingStatus.remediated.value, FindingStatus.open.value),
                    else_=Finding.status,
                ),
            },
        ).returning(literal_column("(xmax = 0)"), Finding.severity)
        new += [severity for is_new, severity in await db.execute(stmt) if is_new]
    return new
