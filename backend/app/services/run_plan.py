"""What each tool of a run would do. The worker and the check before a run both use this,
so that what the check says is what happens.
"""

from __future__ import annotations

from app.models.engagement import Engagement
from app.plugins.manifest import PluginManifest
from app.plugins.params import PLUGIN_PARAMS, target_kind
from app.plugins.scope_guard import ScopePolicy, ScopeViolationError
from app.services.run_policy import engagement_block_reason, plugin_block_reason

RATE_PARAMS = ("rate", "rate_limit")

# What a tool's results give the tools after it to test
_FINDS_HOSTS = {"subdomains", "hosts", "dns_records", "ports", "http_services"}
_FINDS_WEBSITES = {"http_services"}


def run_targets(config: dict | None) -> list[str]:
    """The targets a run was started with. Runs from before there could be several have one."""
    config = config or {}
    target = (config.get("params") or {}).get("target")
    return config.get("targets") or ([target] if target else [])


# ── Whether a tool may run ───────────────────────────────────────────────────


def block_reason(engagement: Engagement, manifest: PluginManifest) -> tuple[str, str] | None:
    """Why the tool may not start now, if so: the kind of reason and its text."""
    name, intrusive = manifest.name, manifest.is_intrusive
    reasons = (
        ("not_allowed", engagement_block_reason(engagement)),
        ("needs_letter", plugin_block_reason(engagement, name, intrusive)),
        ("speed_limit", _limit_problem(engagement, manifest)),
    )
    return next(((cause, text) for cause, text in reasons if text), None)


def _limit_problem(engagement: Engagement, manifest: PluginManifest) -> str | None:
    limit = engagement.max_requests_per_second
    if not limit or not manifest.is_intrusive or has_rate(manifest.name):
        return None
    return (
        f"The engagement is limited to {limit} requests per "
        f"second, and '{manifest.name}' cannot keep to a limit."
    )


# ── How fast ─────────────────────────────────────────────────────────────────


def has_rate(tool: str) -> bool:
    return any(name in PLUGIN_PARAMS.get(tool, {}) for name in RATE_PARAMS)


def rate_for(tool: str, params: dict, own: int | None, engagement: Engagement) -> int | None:
    """Requests per second for one tool: the lowest of its setting, the run's limit and the
    engagement's. None = the tool's default, or it has no such setting.
    """
    if not has_rate(tool):
        return None
    chosen = [params.get(name) for name in RATE_PARAMS if name in PLUGIN_PARAMS[tool]]
    limits = [int(n) for n in (*chosen, own, engagement.max_requests_per_second) if n]
    return min(limits, default=None)


# ── What it tests ────────────────────────────────────────────────────────────


def start_value(
    manifest: PluginManifest, target: str, scope: ScopePolicy
) -> tuple[str, str | None]:
    """A target of the run in the form this tool takes, before anything was discovered.

    Or "", and why the tool cannot have it. A target that the scope does not allow is
    returned as it is: the scope guard refuses it, with the reason.
    """
    form = manifest.target_form
    if target_kind(manifest.name) != "host":
        return target, None
    try:
        checked = scope.check(target)
    except ScopeViolationError:
        return target, None
    if form == "domain":
        if checked.network is not None:
            return "", "it only looks up domain names"
        return (checked.host if checked.kind == "url" else target), None
    if checked.kind == "wildcard":
        try:
            return scope.check_contact(target).host, None
        except ScopeViolationError as e:
            # Its subdomains may still be tested, once they are known
            return "", f"the scope only has its subdomains ({e.target}: {e.reason})"
    if checked.kind == "cidr" and not manifest.takes_ranges:
        return "", "it takes single addresses, not ranges"
    if form == "host" and checked.kind == "url":
        return checked.host, None
    return target, None


def describe(
    manifests: list[PluginManifest],
    engagement: Engagement,
    scope: ScopePolicy,
    targets: list[str],
    params: dict,
    chain: bool,
    requests_per_second: int | None,
) -> list[dict]:
    """For each tool, in order: whether it will run, and how fast."""
    tools, found = [], set()
    for manifest in manifests:
        blocked = block_reason(engagement, manifest)
        kind, later, unusable = target_kind(manifest.name), False, []
        if not blocked and kind == "host" and targets:
            starts = [start_value(manifest, t, scope) for t in targets]
            unusable = [t for t, (value, _) in zip(targets, starts, strict=True) if not value]
            if len(unusable) == len(targets):
                needed = _FINDS_WEBSITES if manifest.target_form == "url" else _FINDS_HOSTS
                later = chain and manifest.target_form != "domain" and bool(found & needed)
                if not later:
                    reasons = dict.fromkeys(reason for _, reason in starts)
                    blocked = ("not_allowed", f"Nothing to test: {', and '.join(reasons)}.")
        if not blocked:
            found |= set(manifest.outputs)
        tools.append(
            {
                "name": manifest.name,
                "category": manifest.category,
                "is_intrusive": manifest.is_intrusive,
                "timeout_seconds": manifest.timeout_seconds,
                "dependencies": manifest.dependencies,
                "blocked": {"cause": blocked[0], "text": blocked[1]} if blocked else None,
                "after_discovery": later,
                "unusable_targets": unusable,
                "requests_per_second": rate_for(
                    manifest.name, params, requests_per_second, engagement
                ),
                # Tools that only look names up in public sources do not contact the target
                "own_speed": kind == "host"
                and manifest.target_form != "domain"
                and not has_rate(manifest.name),
            }
        )
    return tools
