"""Orchestrator service: manages engagement runs and plugin execution."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

import structlog
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import secretbox
from app.core.access import problem
from app.models.engagement import Engagement
from app.models.run import EngagementRun, RunStatus
from app.plugins.manifest import PluginRegistry, registry
from app.plugins.params import ParamError, clean_params, target_kind
from app.plugins.scope_guard import ScopePolicy, ScopeViolationError, check_username
from app.services.run_plan import describe, run_targets
from app.services.run_policy import engagement_block_reason, plugin_block_reason

logger = structlog.get_logger(__name__)


class AuthorizationNotConfirmedError(Exception):
    """Raised when an intrusive plugin is attempted without authorization confirmation."""


class OrchestratorService:
    """Manages the lifecycle of engagement runs."""

    def __init__(self, db: AsyncSession, plugin_registry: PluginRegistry | None = None):
        self.db = db
        self.registry = plugin_registry or registry

    async def _get_engagement(self, engagement_id: uuid.UUID) -> Engagement:
        result = await self.db.execute(select(Engagement).where(Engagement.id == engagement_id))
        engagement = result.scalar_one_or_none()
        if not engagement:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "type": "about:blank",
                    "title": "Not Found",
                    "status": 404,
                    "detail": "Engagement not found.",
                },
            )
        return engagement

    async def _get_run(self, run_id: uuid.UUID) -> EngagementRun:
        result = await self.db.execute(select(EngagementRun).where(EngagementRun.id == run_id))
        run = result.scalar_one_or_none()
        if not run:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "type": "about:blank",
                    "title": "Not Found",
                    "status": 404,
                    "detail": "Run not found.",
                },
            )
        return run

    def _verify_authorization_for_intrusive(
        self, engagement: Engagement, plugins: list[str]
    ) -> None:
        """Verify authorization is confirmed before running any intrusive plugin."""
        for plugin_name in plugins:
            try:
                manifest = self.registry.get(plugin_name)
            except Exception:
                continue
            reason = plugin_block_reason(engagement, plugin_name, manifest.is_intrusive)
            if reason:
                raise AuthorizationNotConfirmedError(reason)

    @staticmethod
    def _target_problems(
        scope: ScopePolicy, plugin_names: list[str], targets: list[str]
    ) -> list[str]:
        """Which targets are not allowed, and why. The executor checks them again."""
        kinds = {target_kind(name) for name in plugin_names}
        check = scope.check if "host" in kinds else check_username if "username" in kinds else None
        problems = []
        for target in targets if check else []:
            try:
                check(target)
            except ScopeViolationError as e:
                problems.append(str(e))
        return problems

    async def create_run(
        self,
        engagement_id: uuid.UUID,
        triggered_by: uuid.UUID,
        plugin_names: list[str] | None = None,
        safe_mode: bool = False,
        params: dict | None = None,
        chain: bool = True,
        retest_finding_id: uuid.UUID | None = None,
        requests_per_second: int | None = None,
        targets: list[str] | None = None,
    ) -> EngagementRun:
        """Create a new engagement run.

        Args:
            engagement_id: The engagement to run against.
            triggered_by: User ID that triggered the run.
            plugin_names: Specific plugins to run. None = all registered.
            safe_mode: If True, only run non-intrusive plugins.
            chain: Whether tools also test what earlier tools discovered, within scope.
            retest_finding_id: A finding whose retest this run is.
            requests_per_second: Limit for the tools that can keep to one, below the
                engagement's own.
            targets: What to test. A single one may be in ``params`` instead.
        """
        engagement = await self._get_engagement(engagement_id)

        blocked = engagement_block_reason(engagement)
        if blocked:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "type": "about:blank",
                    "title": "Bad Request",
                    "status": 400,
                    "detail": blocked,
                },
            )

        # Resolve plugin execution plan
        if plugin_names:
            plan = self.registry.get_execution_plan(plugin_names, safe_mode=safe_mode)
        else:
            all_names = [p.name for p in self.registry.list_all()]
            plan = self.registry.get_execution_plan(all_names, safe_mode=safe_mode)

        plan_names = [p.name for p in plan]

        # Verify authorization for intrusive plugins
        if not safe_mode:
            self._verify_authorization_for_intrusive(engagement, plan_names)

        try:
            params, targets = self._split_targets(params, targets)
            params = clean_params(plan_names, params)
        except ParamError as e:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail={
                    "type": "about:blank",
                    "title": "Invalid Parameters",
                    "status": 422,
                    "detail": str(e),
                },
            )
        scope = await ScopePolicy.load(self.db, engagement)
        if problems := self._target_problems(scope, plan_names, targets):
            raise problem(403, "Target Not Allowed", "; ".join(problems))

        if not plan_names:
            raise problem(422, "No Tools", "None of the selected tools can run in safe mode.")
        if not targets and any(target_kind(n) != "none" for n in plan_names):
            raise problem(422, "No Target", "The selected tools need a target.")

        secrets = {k: params.pop(k) for k in ("password",) if k in params}
        if len(targets) == 1:
            params["target"] = targets[0]  # where API clients know it from
        pipeline_config = {
            "plugins": plan_names,
            "safe_mode": safe_mode,
            "chain": chain,
            "targets": targets,
            "params": params,
            "plugin_configs": {
                p.name: {
                    "timeout_seconds": p.timeout_seconds,
                    "rate_limit": p.rate_limit,
                    "is_intrusive": p.is_intrusive,
                }
                for p in plan
            },
        }
        if secrets:
            pipeline_config["secrets"] = secretbox.encrypt(json.dumps(secrets))
        if requests_per_second:
            pipeline_config["requests_per_second"] = requests_per_second
        if retest_finding_id:
            pipeline_config["retest_finding_id"] = str(retest_finding_id)

        run = EngagementRun(
            engagement_id=engagement_id,
            status=RunStatus.pending.value,
            pipeline_config=pipeline_config,
            checkpoint={"completed_plugins": [], "current_plugin": None},
            triggered_by=triggered_by,
        )
        self.db.add(run)
        await self.db.flush()

        logger.info(
            "orchestrator.run_created",
            run_id=str(run.id),
            engagement_id=str(engagement_id),
            plugins=plan_names,
            safe_mode=safe_mode,
        )

        return run

    @staticmethod
    def _split_targets(params: dict | None, targets: list[str] | None) -> tuple[dict, list[str]]:
        """The parameters without the target, and all targets, each once."""
        params = dict(params or {})
        single = params.pop("target", None)
        if single and targets:
            raise ParamError("Send either 'targets' or the parameter 'target', not both")
        cleaned = [str(t).strip() for t in targets or ([single] if single else [])]
        return params, list(dict.fromkeys(t for t in cleaned if t))

    def stored_params(self, run: EngagementRun) -> dict:
        """The parameters a run was started with, including its password."""
        config = run.pipeline_config or {}
        # Runs created before parameters were validated may hold "flags", which no
        # tool ever used.
        params = {k: v for k, v in (config.get("params") or {}).items() if k != "flags"}
        if config.get("secrets"):
            try:
                params |= json.loads(secretbox.decrypt(config["secrets"]))
            except secretbox.SecretError as e:
                raise problem(409, "Password Not Readable", str(e))
        return params

    async def retry_run(self, run_id: uuid.UUID, triggered_by: uuid.UUID) -> EngagementRun:
        """Create a fresh run with the same configuration as an existing run."""
        original = await self._get_run(run_id)
        if not original.pipeline_config:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "type": "about:blank",
                    "title": "Bad Request",
                    "status": 400,
                    "detail": "Cannot retry a run with no pipeline configuration.",
                },
            )
        params = {k: v for k, v in self.stored_params(original).items() if k != "target"}
        return await self.create_run(
            engagement_id=original.engagement_id,
            triggered_by=triggered_by,
            plugin_names=original.pipeline_config.get("plugins"),
            safe_mode=original.pipeline_config.get("safe_mode", False),
            params=params,
            targets=run_targets(original.pipeline_config),
            chain=original.pipeline_config.get("chain", False),
            requests_per_second=original.pipeline_config.get("requests_per_second"),
        )

    async def resume_run(
        self,
        run_id: uuid.UUID,
        tools: list[str] | None = None,
        requests_per_second: int | None = None,
    ) -> EngagementRun:
        """Put a stopped run back in the queue. Steps that succeeded are not repeated.

        Args:
            tools: Which of the others to run. The rest is left out, and no longer makes the
                run count as failed. None = all that were not left out before.
            requests_per_second: A new limit for the run. 0 removes it, None keeps it.
        """
        run = await self._get_run(run_id)

        resumable = (RunStatus.paused, RunStatus.failed, RunStatus.cancelled)
        if run.status not in {s.value for s in resumable}:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "type": "about:blank",
                    "title": "Bad Request",
                    "status": 400,
                    "detail": f"Run status is '{run.status}', can only resume a run that failed or was cancelled.",
                },
            )

        old = (run.checkpoint or {}).get("results") or {}
        steps = (run.pipeline_config or {}).get("plugins") or []
        status_of = {name: old.get(name, {}).get("status") for name in steps}
        if tools is None:
            tools = [n for n in steps if status_of[n] not in ("success", "left_out")]
        elif wrong := [n for n in tools if status_of.get(n, "success") == "success"]:
            raise problem(
                422, "Cannot Run Again", f"Not an unfinished tool of this scan: {', '.join(wrong)}."
            )
        # A step that is left out keeps the output of its last attempt
        results = {
            name: old[name]
            if status_of[name] == "success"
            else old.get(name, {}) | {"status": "left_out"}
            for name in steps
            if name not in tools
        }
        run.checkpoint = {
            "completed_plugins": list(results),
            "current_plugin": None,
            "results": results,
        }
        if requests_per_second is not None:
            run.pipeline_config = {
                **(run.pipeline_config or {}),
                "requests_per_second": requests_per_second or None,
            }

        # Verify engagement authorization still holds. Without tools, nothing is contacted.
        if tools or not steps:
            engagement = await self._get_engagement(run.engagement_id)
            blocked = engagement_block_reason(engagement)
            if blocked:
                raise problem(400, "Bad Request", blocked)
            if not (run.pipeline_config or {}).get("safe_mode", False):
                self._verify_authorization_for_intrusive(engagement, tools)

        run.status = RunStatus.pending.value
        run.worker_token = None
        run.attempts = 0
        run.completed_at = None
        run.updated_at = datetime.now(UTC)
        run.error_message = None

        logger.info(
            "orchestrator.run_resumed",
            run_id=str(run.id),
            checkpoint=run.checkpoint,
        )

        return run

    async def cancel_run(self, run_id: uuid.UUID) -> EngagementRun:
        """Cancel a pending or running run."""
        run = await self._get_run(run_id)

        if run.status not in (RunStatus.pending.value, RunStatus.running.value):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "type": "about:blank",
                    "title": "Bad Request",
                    "status": 400,
                    "detail": f"Run is already '{run.status}'.",
                },
            )

        # The worker notices within a few seconds and stops the tool
        run.status = RunStatus.cancelled.value
        run.completed_at = datetime.now(UTC)
        run.updated_at = datetime.now(UTC)

        logger.info("orchestrator.run_cancelled", run_id=str(run.id))

        return run

    async def dry_run(
        self,
        engagement_id: uuid.UUID,
        plugin_names: list[str] | None = None,
        safe_mode: bool = False,
        params: dict | None = None,
        chain: bool = True,
        requests_per_second: int | None = None,
        targets: list[str] | None = None,
    ) -> dict:
        """Preview execution plan without creating a run.

        For each tool this says whether the worker will run it, by the same rules.
        ``problems`` are the reasons why the run as a whole would be refused.
        """
        engagement = await self._get_engagement(engagement_id)

        if plugin_names:
            plan = self.registry.get_execution_plan(plugin_names, safe_mode=safe_mode)
        else:
            all_names = [p.name for p in self.registry.list_all()]
            plan = self.registry.get_execution_plan(all_names, safe_mode=safe_mode)

        names = [p.name for p in plan]
        auth_issues = [
            reason
            for p in plan
            if (reason := plugin_block_reason(engagement, p.name, p.is_intrusive))
        ]
        problems = []
        if reason := engagement_block_reason(engagement):
            problems.append(reason)
        scope = await ScopePolicy.load(self.db, engagement)
        try:
            params, targets = self._split_targets(params, targets)
            params = clean_params(names, params)
        except ParamError as e:
            problems.append(str(e))
            params, targets = {}, targets or []
        problems += self._target_problems(scope, names, targets)

        return {
            "engagement_id": str(engagement_id),
            "safe_mode": safe_mode,
            "plugins": describe(
                plan, engagement, scope, targets, params, chain, requests_per_second
            ),
            "total_plugins": len(plan),
            "authorization_confirmed": engagement.authorization_confirmed,
            "authorization_issues": auth_issues,
            "problems": problems,
        }

    async def safe_mode_run(
        self,
        engagement_id: uuid.UUID,
        triggered_by: uuid.UUID,
    ) -> EngagementRun:
        """Create a safe-mode run (non-intrusive plugins only)."""
        return await self.create_run(
            engagement_id=engagement_id,
            triggered_by=triggered_by,
            safe_mode=True,
        )
