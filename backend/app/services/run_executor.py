"""Claims queued runs from the database and executes their tools.

The ``engagement_runs`` table is the queue, so runs survive restarts. A worker owns a
run through its ``worker_token`` and keeps ``heartbeat_at`` fresh. When a worker dies,
the heartbeat goes stale and another one continues from the last finished step.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin, urlsplit

import structlog
from sqlalchemy import func, or_, select, text, update
from sqlalchemy.orm import aliased

from app import database
from app.config import get_settings
from app.core import secretbox
from app.models.asset import Asset, AssetKind
from app.models.engagement import Engagement
from app.models.finding import Finding
from app.models.run import EngagementRun, RunStatus
from app.plugins.params import PLUGIN_PARAMS, params_for, target_kind
from app.plugins.scope_guard import ScopePolicy, ScopeViolationError
from app.services import results
from app.services.run_events import RunLog
from app.services.run_policy import engagement_block_reason, plugin_block_reason

logger = structlog.get_logger(__name__)

HEARTBEAT_SECONDS = 2.0
_STALE_AFTER = timedelta(seconds=60)
_MAX_ATTEMPTS = 3
# Most targets one step takes from what earlier steps discovered
MAX_CHAINED_TARGETS = 100
# Results that do not make the whole run count as failed
_FINE = ("success", "left_out")
_SEVERITIES = ("critical", "high", "medium", "low", "info")
# Any fixed number works, as long as nothing else in the database uses it.
_CLAIM_LOCK = 0x44524946_51


@dataclass(frozen=True)
class Claim:
    run_id: uuid.UUID
    token: uuid.UUID


class ClaimLostError(Exception):
    """The run was cancelled, or another worker has taken it over."""


# ── Queue ────────────────────────────────────────────────────────────────────


async def claim_next() -> Claim | None:
    """Take the oldest run that may start now, or None."""
    now = datetime.now(UTC)
    async with database.AsyncSessionLocal() as db:
        # One worker chooses at a time, or two could pass the same limit together
        await db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _CLAIM_LOCK})

        stale = (
            EngagementRun.status == RunStatus.running.value,
            or_(
                EngagementRun.heartbeat_at.is_(None),
                EngagementRun.heartbeat_at < now - _STALE_AFTER,
            ),
        )
        await db.execute(
            update(EngagementRun)
            .where(*stale, EngagementRun.attempts >= _MAX_ATTEMPTS)
            .values(
                status=RunStatus.failed.value,
                completed_at=now,
                worker_token=None,
                error_message=f"The worker stopped {_MAX_ATTEMPTS} times during this run.",
            )
            .execution_options(synchronize_session=False)
        )
        await db.execute(
            update(EngagementRun)
            .where(*stale)
            .values(status=RunStatus.pending.value, worker_token=None)
            .execution_options(synchronize_session=False)
        )

        active = aliased(EngagementRun)
        running = (
            select(func.count(active.id))
            .where(
                active.engagement_id == EngagementRun.engagement_id,
                active.status == RunStatus.running.value,
            )
            .scalar_subquery()
        )
        run = await db.scalar(
            select(EngagementRun)
            .join(Engagement, Engagement.id == EngagementRun.engagement_id)
            .where(
                EngagementRun.status == RunStatus.pending.value,
                running < Engagement.max_concurrent_runs,
            )
            .order_by(EngagementRun.created_at)
            .limit(1)
            .with_for_update(of=EngagementRun)
        )
        claim = None
        if run is not None:
            claim = Claim(run.id, uuid.uuid4())
            run.status = RunStatus.running.value
            run.worker_token = claim.token
            run.heartbeat_at = now
            run.attempts += 1
            run.started_at = run.started_at or now
            run.completed_at = None
        await db.commit()
        return claim


async def _update(claim: Claim, **values) -> None:
    """Change the run, but only while it is still ours."""
    async with database.AsyncSessionLocal() as db:
        changed = await db.execute(
            update(EngagementRun)
            .where(
                EngagementRun.id == claim.run_id,
                EngagementRun.worker_token == claim.token,
                EngagementRun.status == RunStatus.running.value,
            )
            .values(heartbeat_at=datetime.now(UTC), **values)
            .execution_options(synchronize_session=False)
        )
        await db.commit()
    if changed.rowcount != 1:
        raise ClaimLostError


async def run_next() -> bool:
    """Claim and execute one run. Returns False if none was waiting."""
    claim = await claim_next()
    if claim is None:
        return False
    await process(claim)
    return True


async def process(claim: Claim) -> None:
    """Execute a claimed run, stopping within seconds if it is cancelled."""
    logger.info("run.start", run_id=str(claim.run_id))
    async with RunLog(claim.run_id) as log:
        work = asyncio.create_task(_execute(claim, log))
        last_beat = time.monotonic()
        try:
            while not (await asyncio.wait({work}, timeout=HEARTBEAT_SECONDS))[0]:
                try:
                    await _update(claim)
                    last_beat = time.monotonic()
                except ClaimLostError:
                    raise
                except Exception as exc:
                    logger.warning("run.heartbeat_failed", error=str(exc))
                    # Stop before another worker may take the run over
                    if time.monotonic() - last_beat > _STALE_AFTER.total_seconds() / 2:
                        raise ClaimLostError from exc
            await work
        except ClaimLostError:
            await _stop(work)
            log.add("status", "Stopped.")
            logger.info("run.stopped", run_id=str(claim.run_id))
        except asyncio.CancelledError:
            # The worker is shutting down. Put the run back for the next worker.
            await _stop(work)
            log.add("status", "The worker is restarting. The run will continue shortly.")
            await _give_back(claim)
            raise
        except Exception as exc:
            logger.exception("run.crashed", run_id=str(claim.run_id))
            log.add("error", f"Unexpected error: {exc}")
            try:
                await _update(
                    claim,
                    status=RunStatus.failed.value,
                    completed_at=datetime.now(UTC),
                    error_message=f"Unexpected error: {exc}"[:2000],
                )
            except ClaimLostError:
                pass


async def _stop(work: asyncio.Task) -> None:
    work.cancel()
    await asyncio.gather(work, return_exceptions=True)


async def _give_back(claim: Claim) -> None:
    async with database.AsyncSessionLocal() as db:
        await db.execute(
            update(EngagementRun)
            .where(
                EngagementRun.id == claim.run_id,
                EngagementRun.worker_token == claim.token,
                EngagementRun.status == RunStatus.running.value,
            )
            .values(
                status=RunStatus.pending.value,
                worker_token=None,
                attempts=EngagementRun.attempts - 1,
            )
            .execution_options(synchronize_session=False)
        )
        await db.commit()


# ── Steps ────────────────────────────────────────────────────────────────────


async def _execute(claim: Claim, log: RunLog) -> None:
    async with database.AsyncSessionLocal() as db:
        run = await db.get(EngagementRun, claim.run_id)
    config = run.pipeline_config or {}
    steps: list[str] = config.get("plugins") or []
    params: dict = dict(config.get("params") or {})
    if config.get("secrets"):
        params |= json.loads(secretbox.decrypt(config["secrets"]))

    checkpoint = {
        "completed_plugins": list((run.checkpoint or {}).get("completed_plugins") or []),
        "current_plugin": None,
        "results": dict((run.checkpoint or {}).get("results") or {}),
    }

    for step in steps:
        if step in checkpoint["completed_plugins"]:
            continue
        started = datetime.now(UTC).isoformat()
        checkpoint["current_plugin"] = step
        checkpoint["current_started_at"] = started
        checkpoint["progress"] = None
        await _update(claim, checkpoint=checkpoint)

        async def show(progress: dict) -> None:
            checkpoint["progress"] = progress
            await _update(claim, checkpoint=checkpoint)

        chain = bool(config.get("chain", True))
        try:
            result = await _run_step(run, step, params, chain, log, show)
        except ClaimLostError:
            raise
        except Exception as exc:
            logger.exception("run.step_failed", step=step, run_id=str(claim.run_id))
            result = {"status": "error", "cause": "other", "error": str(exc)}

        message = result.get("error")
        if result["status"] == "success":
            log.add(
                "status",
                f"Done in {result.get('duration_seconds', 0)}s. New assets: "
                f"{result['new_assets']}. New findings: {result['new_findings']}.",
                step,
            )
        else:
            log.add("error", f"{result['status'].capitalize()}: {message}", step)
        result |= {"started_at": started, "finished_at": datetime.now(UTC).isoformat()}
        checkpoint["results"][step] = results.clean(result)
        checkpoint["completed_plugins"].append(step)
        checkpoint["current_plugin"] = None
        checkpoint["current_started_at"] = None
        checkpoint["progress"] = None
        await _update(claim, checkpoint=checkpoint)

    failed = [
        f"{step}: {result.get('error') or result.get('status')}"
        for step, result in checkpoint["results"].items()
        if result.get("status") not in _FINE
    ]
    if not steps:
        failed = ["No tools were selected."]
    await _enrich(claim.run_id)
    if config.get("retest_finding_id"):
        # A tool that was left out has not looked
        ok = not failed and all(r["status"] == "success" for r in checkpoint["results"].values())
        await _finish_retest(uuid.UUID(config["retest_finding_id"]), run, ok=ok, log=log)
    await _update(
        claim,
        status=(RunStatus.failed if failed else RunStatus.completed).value,
        completed_at=datetime.now(UTC),
        error_message="; ".join(failed)[:2000] or None,
    )
    logger.info("run.finished", run_id=str(claim.run_id), failed_steps=len(failed))


async def _run_step(
    run: EngagementRun,
    step: str,
    params: dict,
    chain: bool,
    log: RunLog,
    show: Callable[[dict], Awaitable[None]],
) -> dict:
    """Run one tool against everything it should look at, and save what it finds.

    ``show`` tells those who follow the run how far the tool is. A result that is not a
    success has a "cause": timed_out, not_installed, needs_letter, speed_limit, not_allowed,
    refused or other.
    """
    from app.plugins.registry import get_plugin_class

    plugin_cls = get_plugin_class(step)
    if plugin_cls is None:
        return {
            "status": "error",
            "cause": "not_installed",
            "error": "This tool is not installed on the server.",
        }
    manifest = plugin_cls.manifest

    engagement, scope, blocked = await _current_rules(run, manifest)
    if blocked:
        return {"status": "skipped", "cause": blocked[0], "error": blocked[1]}
    async with database.AsyncSessionLocal() as db:
        targets = await _targets(db, run, manifest, params.get("target", ""), scope, chain, log)

    async def publish(event: dict) -> None:
        if event.get("type") == "output" and event.get("line"):
            log.add("output", event["line"], step)

    outcomes: list[dict] = []
    marks: list[dict] = []  # when new findings were saved, for the timeline
    batches = [targets] if manifest.multi_target or not targets else [[t] for t in targets]
    for number, batch in enumerate(batches):
        if number:
            # The tool may have worked on the previous target for a long time
            engagement, scope, blocked = await _current_rules(run, manifest)
            if blocked:
                reason = f"Stopped after {number} of {len(batches)} targets. {blocked[1]}"
                outcomes.append({"status": "skipped", "cause": blocked[0], "error": reason})
                break
        await show({"target": number + 1, "targets": len(batches), "marks": marks})
        shown = ", ".join(batch[:3]) + (f" and {len(batch) - 3} more" if len(batch) > 3 else "")
        log.add("status", f"Starting. Target: {shown or 'none'}", step)
        outcome = await plugin_cls().run(
            inputs={**_inputs(run, step, params, engagement), "targets": batch, "part": number},
            run_id=run.id,
            publish=publish,
            scope=scope,
        )
        parsed = outcome.pop("parsed", {}) or {}
        async with database.AsyncSessionLocal() as db:
            place = (run.engagement_id, run.id, step)
            found_assets = results.assets_from(step, parsed)
            found_issues = results.findings_from(step, parsed, batch[0] if batch else "")
            outcome["new_assets"] = await results.save_assets(db, *place, found_assets)
            new = await results.save_findings(db, *place, found_issues)
            await db.commit()
        outcome["new_findings"] = len(new)
        if new:
            worst = min(new, key=_SEVERITIES.index)
            at = datetime.now(UTC).isoformat()
            marks.append({"at": at, "count": len(new), "severity": worst})
        if outcome["status"] != "success":
            outcome["cause"] = _cause(outcome)
            outcome["error"] = outcome.get("error") or _reason(outcome)
        outcomes.append(outcome)

    return _merge(outcomes) | {"marks": marks}


async def _current_rules(
    run: EngagementRun, manifest
) -> tuple[Engagement, ScopePolicy, tuple[str, str] | None]:
    """The engagement and scope as they are now, and why the tool may not start, if so: the
    kind of reason and its text.

    Either may have changed since the run was requested, so this is read before every
    start of a tool.
    """
    async with database.AsyncSessionLocal() as db:
        engagement = await db.get(Engagement, run.engagement_id)
        scope = await ScopePolicy.load(db, engagement)
    name, intrusive = manifest.name, manifest.is_intrusive
    reasons = (
        ("not_allowed", engagement_block_reason(engagement)),
        ("needs_letter", plugin_block_reason(engagement, name, intrusive)),
        ("speed_limit", _limit_problem(engagement, name, intrusive)),
    )
    blocked = next(((cause, text) for cause, text in reasons if text), None)
    return engagement, scope, blocked


def _inputs(run: EngagementRun, step: str, params: dict, engagement: Engagement) -> dict:
    """The tool's settings, kept within the limits of the run and of the engagement."""
    inputs = {**params_for(step, params), "engagement_id": str(run.engagement_id)}
    own = (run.pipeline_config or {}).get("requests_per_second")
    if limits := [n for n in (own, engagement.max_requests_per_second) if n]:
        for name in ("rate", "rate_limit"):
            if name in PLUGIN_PARAMS.get(step, {}):
                inputs[name] = min(int(inputs.get(name, min(limits))), *limits)
    if engagement.max_tool_minutes:
        inputs["max_seconds"] = engagement.max_tool_minutes * 60
    return inputs


def _limit_problem(engagement: Engagement, step: str, intrusive: bool) -> str | None:
    if not engagement.max_requests_per_second or not intrusive:
        return None
    if {"rate", "rate_limit"} & PLUGIN_PARAMS.get(step, {}).keys():
        return None
    return (
        f"The engagement is limited to {engagement.max_requests_per_second} requests per "
        f"second, and '{step}' cannot keep to a limit."
    )


def _cause(outcome: dict) -> str:
    if outcome.get("cause"):
        return outcome["cause"]
    if outcome.get("reason"):  # the scope guard refused it
        return "not_allowed"
    if outcome.get("timed_out"):
        return "timed_out"
    # What a shell answers if there is no such program
    missing = str(outcome.get("error") or "").startswith("Binary not found")
    return "not_installed" if missing or outcome.get("exit_code") == 127 else "other"


def _reason(outcome: dict) -> str:
    if outcome.get("reason"):
        return {
            "no_valid_targets": "No target is allowed by the engagement scope.",
        }.get(outcome["reason"], outcome["reason"])
    if outcome.get("timed_out"):
        return f"Timed out after {outcome.get('duration_seconds')}s. Results so far were kept."
    lines = (outcome.get("stderr") or "").strip().splitlines()
    return lines[-1] if lines else f"Exited with code {outcome.get('exit_code', '?')}."


def _merge(outcomes: list[dict]) -> dict:
    """One result for a tool that ran once per target."""
    worst = next(
        (o for status in ("error", "skipped") for o in outcomes if o["status"] == status),
        outcomes[0],
    )
    return {
        "status": worst["status"],
        "cause": worst.get("cause"),
        "error": worst.get("error"),
        "exit_code": worst.get("exit_code"),
        "duration_seconds": round(sum(o.get("duration_seconds") or 0 for o in outcomes), 2),
        "artifacts": [name for o in outcomes for name in o.get("artifacts", [])],
        "new_assets": sum(o.get("new_assets", 0) for o in outcomes),
        "new_findings": sum(o.get("new_findings", 0) for o in outcomes),
    }


async def _targets(
    db, run: EngagementRun, manifest, target: str, scope: ScopePolicy, chain: bool, log: RunLog
) -> list[str]:
    """The run's own target in the form this tool takes, plus what earlier steps found."""
    if target_kind(manifest.name) != "host":
        return [target] if target else []

    form = manifest.target_form
    base = target
    if form in ("domain", "host") and "://" in target:
        try:
            base = scope.check(target).host
        except ScopeViolationError:
            pass  # the scope guard refuses it, with the reason
    if form != "domain" and target.strip().startswith("*."):
        try:
            base = scope.check_contact(target).host
        except ScopeViolationError as e:
            base = ""  # its subdomains may still be tested, once they are known
            log.add("status", f"{e.target} itself is left out: {e.reason}.", manifest.name)
    if not chain or form == "domain":
        if form == "url" and base and "://" not in base:
            base = _as_url(base, scope, log, manifest.name)
        return [base] if base else []

    kind = AssetKind.web if form == "url" else AssetKind.host
    found = await db.execute(
        select(Asset.value, Asset.data)
        .where(Asset.run_id == run.id, Asset.kind == kind.value)
        .order_by(Asset.first_seen_at, Asset.value)
    )
    allowed, outside, moved = [], 0, {}
    for value, data in found:
        try:
            scope.check(value)
        except ScopeViolationError:
            outside += 1
        else:
            allowed.append(value)
            if form == "url" and (data or {}).get("location"):
                try:
                    site = _site(urljoin(value, data["location"]))
                except ValueError:
                    continue  # the server sent a broken address, so keep it as a target
                if site != value:
                    moved[value] = site
    if outside:
        log.add(
            "status", f"Left out {outside} discovered target(s) outside the scope.", manifest.name
        )

    # A server that only sends visitors on to another one in the list has no pages itself
    allowed = [a for a in allowed if moved.get(a) in moved or moved.get(a) not in allowed]
    if form == "url" and base and "://" not in base:
        if allowed:
            base = ""  # the live web servers replace a bare host name
        else:
            base = _as_url(base, scope, log, manifest.name)
    combined = list(dict.fromkeys([*([base] if base else []), *allowed]))
    if len(combined) > MAX_CHAINED_TARGETS:
        log.add(
            "status",
            f"Using the first {MAX_CHAINED_TARGETS} of {len(combined)} targets.",
            manifest.name,
        )
    return combined[:MAX_CHAINED_TARGETS]


def _site(url: str) -> str:
    """The server part of an address, spelled like a web asset."""
    parts = urlsplit(results.normal_target(url))
    return f"{parts.scheme}://{parts.netloc}"


def _as_url(target: str, scope: ScopePolicy, log: RunLog, step: str) -> str:
    """Web tools need a full address. Without one, some of them silently test nothing."""
    try:
        checked = scope.check(target)
    except ScopeViolationError:
        return target  # the scope guard refuses it, with the reason
    if checked.kind == "cidr":
        return target
    host = f"[{checked.host}]" if ":" in checked.host else checked.host
    url = f"https://{host}" + (f":{checked.port}" if checked.port else "")
    log.add("status", f"No web server is known yet, so this uses {url}. Run httpx first.", step)
    return url


# ── After the last step ──────────────────────────────────────────────────────


async def _enrich(run_id: uuid.UUID) -> None:
    """Add exploit likelihood (EPSS) and known-exploited status to findings with CVEs."""
    if not get_settings().ENRICH_CVES:
        return
    from app.services.correlation import fetch_cisa_kev, fetch_epss

    async with database.AsyncSessionLocal() as db:
        findings = list(
            await db.scalars(
                select(Finding).where(
                    Finding.run_id == run_id,
                    Finding.epss_score.is_(None),
                    func.cardinality(Finding.cve_ids) > 0,
                )
            )
        )
        if not findings:
            return
        cves = sorted({cve for f in findings for cve in f.cve_ids})
        epss: dict[str, dict] = {}
        for start in range(0, len(cves), 100):
            epss |= await fetch_epss(cves[start : start + 100])
        kev = await fetch_cisa_kev()
        for finding in findings:
            scores = [epss[c] for c in finding.cve_ids if c in epss]
            if scores:
                best = max(scores, key=lambda s: s["score"])
                finding.epss_score, finding.epss_percentile = best["score"], best["percentile"]
            finding.cisa_kev = any(kev.get(c) for c in finding.cve_ids)
        await db.commit()


async def _finish_retest(finding_id: uuid.UUID, run: EngagementRun, ok: bool, log: RunLog) -> None:
    """Record whether the finding showed up again.

    Its status is left to a person: a tool that could not reach the target also finds nothing.
    """
    async with database.AsyncSessionLocal() as db:
        finding = await db.get(Finding, finding_id, with_for_update=True)
        if finding is None or any(r.get("run_id") == str(run.id) for r in finding.retests):
            return
        seen = finding.last_seen_at is not None and finding.last_seen_at >= run.started_at
        outcome = "still_present" if seen else "not_found" if ok else "inconclusive"
        finding.retests = [
            *finding.retests,
            {
                "run_id": str(run.id),
                "at": datetime.now(UTC).isoformat(),
                "outcome": outcome,
            },
        ]
        await db.commit()
    log.add("status", f"Retest of '{finding.title}': {outcome.replace('_', ' ')}.")
