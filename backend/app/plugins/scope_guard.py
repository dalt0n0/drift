"""ScopeGuard: the last check before a tool touches a target.

``BasePlugin.run`` is wrapped by ``scope_guard``. It refuses to run without a
``ScopePolicy``, so a caller that forgets to supply one runs nothing.
"""

from __future__ import annotations

import asyncio
import functools
import re
import socket
from dataclasses import dataclass, field
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.targets import (
    Target,
    TargetError,
    check_hard_blocks,
    check_network,
    parse_scope_item,
    parse_target,
    scope_covers,
    scope_overlaps,
)
from app.models.engagement import Engagement
from app.models.scope import ScopeItem, ScopeValidator
from app.plugins.params import target_kind

logger = structlog.get_logger(__name__)

_DNS_TIMEOUT_SECONDS = 10
_NOT_FOUND_ERRORS = {
    getattr(socket, name) for name in ("EAI_NONAME", "EAI_NODATA") if hasattr(socket, name)
}
_USERNAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")


class ScopeViolationError(Exception):
    """Raised when a target must not be tested."""

    def __init__(self, target: str, reason: str):
        self.target = target
        self.reason = reason
        super().__init__(f"Scope violation for '{target}': {reason}")


async def resolve_host(host: str) -> list[str]:
    """Resolve a hostname. Returns [] if the name does not exist."""
    loop = asyncio.get_running_loop()
    if "." in host:
        # A complete name. Otherwise the server's own domain is tried after it, and
        # "missing.example.com" can turn into "missing.example.com.my-office.net".
        host = host.rstrip(".") + "."
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), _DNS_TIMEOUT_SECONDS
        )
    except socket.gaierror as e:
        if e.errno in _NOT_FOUND_ERRORS:
            return []
        raise
    return sorted({info[4][0] for info in infos})


@dataclass(frozen=True)
class ScopePolicy:
    """What one engagement is allowed to test."""

    included: list[Target] = field(default_factory=list)
    excluded: list[Target] = field(default_factory=list)
    allow_private: bool = False
    # Exclusions that cannot be parsed cannot be honoured, so nothing may run.
    unreadable_exclusions: list[str] = field(default_factory=list)

    @classmethod
    def from_items(cls, items: list[ScopeItem], allow_private: bool = False) -> ScopePolicy:
        included, excluded, unreadable = [], [], []
        for item in items:
            try:
                target = parse_scope_item(item.value)
            except TargetError:
                if item.is_excluded:
                    unreadable.append(item.value)
                else:
                    logger.warning("scope_guard.unreadable_scope_item", value=item.value)
                continue
            (excluded if item.is_excluded else included).append(target)
        return cls(included, excluded, allow_private, unreadable)

    @classmethod
    async def load(cls, db: AsyncSession, engagement: Engagement) -> ScopePolicy:
        result = await db.execute(
            select(ScopeItem)
            .where(ScopeItem.engagement_id == engagement.id)
            .execution_options(populate_existing=True)
        )
        return cls.from_items(
            list(result.scalars().all()),
            allow_private=(
                engagement.allow_private_targets and ScopeValidator.private_ranges_enabled()
            ),
        )

    def check(self, raw: str) -> Target:
        """Check a target against hard blocks and scope, without using DNS."""
        try:
            target = parse_target(raw)
            check_hard_blocks(target, self.allow_private)
        except TargetError as e:
            raise ScopeViolationError(str(raw), str(e)) from None

        if self.unreadable_exclusions:
            raise ScopeViolationError(
                raw,
                "the engagement has exclusions that cannot be read: "
                + ", ".join(self.unreadable_exclusions),
            )
        for item in self.excluded:
            if scope_overlaps(item, target):
                raise ScopeViolationError(raw, f"it overlaps the exclusion {item.value}")
        if not any(scope_covers(item, target) for item in self.included):
            raise ScopeViolationError(raw, "it is not in the engagement scope")
        return target

    def check_contact(self, raw: str) -> Target:
        """Like ``check``, for tools that contact the target itself.

        They cannot test "*.example.com", only the domain itself, which the wildcard
        does not authorise.
        """
        target = self.check(raw)
        return self.check(target.host) if target.kind == "wildcard" else target

    async def authorize(self, raw: str, lookup_only: bool = False) -> str:
        """Fully check a target and return the exact value to give the tool.

        ``lookup_only`` is for tools that look a domain up in public sources. They may
        have the base domain of a wildcard to find its subdomains.
        """
        target = self.check(raw) if lookup_only else self.check_contact(raw)
        if target.network is None:
            await self._check_resolved_addresses(raw, target)
        if target.kind == "wildcard":
            return target.host  # tools take the base domain, not "*.example.com"
        return target.value

    async def authorize_addresses(self, raw: str) -> list[str]:
        """Like ``authorize``, for tools that take addresses but no names."""
        target = self.check_contact(raw)
        if target.network is not None:
            return [target.host]
        addresses = await self._check_resolved_addresses(raw, target)
        if not addresses:
            raise ScopeViolationError(raw, f"{target.host} has no address")
        # Most servers have no IPv6 route, and one bad address would stop the whole scan
        return [a for a in addresses if ":" not in a] or addresses

    async def _check_resolved_addresses(self, raw: str, target: Target) -> list[str]:
        try:
            addresses = await resolve_host(target.host)
        except (TimeoutError, OSError, UnicodeError) as e:
            raise ScopeViolationError(
                raw, f"{target.host} could not be resolved, so its address was not checked"
            ) from e

        for address in addresses:
            resolved = parse_target(address)
            try:
                check_network(resolved.network, self.allow_private)
            except TargetError as e:
                raise ScopeViolationError(
                    raw, f"{target.host} resolves to {address}: {e}"
                ) from None
            for item in self.excluded:
                if item.kind in ("ip", "cidr") and scope_overlaps(item, resolved):
                    raise ScopeViolationError(
                        raw, f"{target.host} resolves to the excluded address {address}"
                    )
        return addresses


def check_username(raw: str) -> str:
    """Validate a username for account-search tools, which contact no target host."""
    if not isinstance(raw, str) or not _USERNAME_RE.fullmatch(raw.strip()):
        raise ScopeViolationError(str(raw), "it is not a valid username")
    return raw.strip()


def scope_guard(func):
    """Decorator for ``BasePlugin.run``: drops targets the policy does not allow."""

    @functools.wraps(func)
    async def wrapper(
        self,
        inputs: dict,
        run_id: Any,
        publish: Any = None,
        *,
        scope: ScopePolicy | None = None,
    ):
        name = self.manifest.name

        async def refuse(reason: str, message: str) -> dict:
            logger.warning("scope_guard.refused", plugin=name, reason=reason)
            if publish:
                await publish({"type": "error", "tool": name, "message": message})
            return {"tool": name, "status": "skipped", "reason": reason}

        if scope is None:
            return await refuse("no_scope_policy", "Refused: no scope policy was supplied")

        kind = target_kind(name)
        if kind == "none":
            return await func(self, {**inputs, "targets": []}, run_id, publish)

        allowed: list[str] = []
        for raw in inputs.get("targets", []):
            try:
                if kind == "username":
                    allowed.append(check_username(raw))
                elif getattr(self.manifest, "addresses_only", False):
                    allowed.extend(await scope.authorize_addresses(raw))
                else:
                    lookup_only = getattr(self.manifest, "target_form", "any") == "domain"
                    allowed.append(await scope.authorize(raw, lookup_only))
            except ScopeViolationError as e:
                logger.warning("scope_guard.rejected", plugin=name, target=raw, reason=e.reason)
                if publish:
                    await publish(
                        {"type": "output", "line": f"[ScopeGuard] Blocked {raw}: {e.reason}"}
                    )

        if not allowed:
            return await refuse("no_valid_targets", "No valid targets after scope validation")
        allowed = list(dict.fromkeys(allowed))
        return await func(self, {**inputs, "targets": allowed}, run_id, publish)

    return wrapper
