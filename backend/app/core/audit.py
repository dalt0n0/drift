from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import structlog
from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.client_ip import get_client_ip  # noqa: F401  (used as audit.get_client_ip)
from app.models.audit import AuditEntry

logger = structlog.get_logger(__name__)
settings = get_settings()

_GENESIS = "GENESIS"
# Any fixed number works, as long as nothing else in the database uses it.
_LOCK_KEY = 0x44524946_54


def _canonical_json(data: dict) -> str:
    """Deterministic JSON: sorted keys, no whitespace, str fallback for non-serializable types."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def _entry_dict(entry: AuditEntry) -> dict:
    return {
        "id": str(entry.id),
        "timestamp": entry.timestamp.isoformat(),
        "actor_id": str(entry.actor_id) if entry.actor_id else None,
        "actor_ip": entry.actor_ip,
        "user_agent": entry.user_agent,
        "action": entry.action,
        "resource_type": entry.resource_type,
        "resource_id": entry.resource_id,
        "before_state": entry.before_state,
        "after_state": entry.after_state,
        "request_id": entry.request_id,
        "session_id": entry.session_id,
        "outcome": entry.outcome,
        "chain_hash": entry.chain_hash,
    }


def _compute_hash(canonical: str) -> str:
    return hashlib.sha256(canonical.encode()).hexdigest()


async def _get_last_entry_canonical(db: AsyncSession) -> str:
    """Take the audit lock until this transaction ends, then read the last entry.

    Without the lock, two requests could read the same last entry and both chain
    from it, which verification would later report as tampering.
    """
    # Write this request's own changes first, so that it never waits for a row
    # while holding the audit lock.
    await db.flush()
    await db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _LOCK_KEY})
    result = await db.execute(
        select(AuditEntry)
        .order_by(AuditEntry.seq.desc())
        .limit(1)
    )
    last = result.scalar_one_or_none()
    if last is None:
        return _GENESIS
    return _canonical_json(_entry_dict(last))


_PENDING = "audit_entries"


@event.listens_for(Session, "after_commit")
def _write_pending(session: Session) -> None:
    entries = session.info.pop(_PENDING, None)
    if entries:
        _append_jsonl(entries)


@event.listens_for(Session, "after_rollback")
def _drop_pending(session: Session) -> None:
    session.info.pop(_PENDING, None)


def _append_jsonl(entries: list[dict]) -> None:
    """Append entries to the audit log file, a copy kept outside the database."""
    log_path = Path(settings.AUDIT_LOG_PATH)
    data = "".join(_canonical_json(entry) + "\n" for entry in entries).encode()
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        # One write in append mode, so lines from other workers cannot interleave.
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
    except OSError as exc:
        logger.warning("audit_jsonl_write_failed", error=str(exc))


async def log(
    db: AsyncSession,
    *,
    action: str,
    actor_id: uuid.UUID | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    before_state: dict | None = None,
    after_state: dict | None = None,
    request_id: str | None = None,
    session_id: str | None = None,
    outcome: str = "success",
) -> AuditEntry:
    # Sanitize sensitive fields
    if before_state:
        before_state = _sanitize(before_state)
    if after_state:
        after_state = _sanitize(after_state)

    prev_canonical = await _get_last_entry_canonical(db)
    chain_hash = _compute_hash(prev_canonical)

    entry = AuditEntry(
        timestamp=datetime.now(timezone.utc),
        actor_id=actor_id,
        actor_ip=actor_ip,
        user_agent=user_agent,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        before_state=before_state,
        after_state=after_state,
        request_id=request_id,
        session_id=session_id,
        outcome=outcome,
        chain_hash=chain_hash,
    )
    db.add(entry)
    await db.flush()  # populate id/timestamp without committing

    # The file copy is written once the entry is really in the database.
    db.sync_session.info.setdefault(_PENDING, []).append(_entry_dict(entry))
    return entry


_SENSITIVE_KEYS = frozenset({
    "password", "hashed_password", "token", "secret", "key", "mfa_secret",
    "token_hash", "key_hash", "authorization", "cookie",
})


def _sanitize(data: dict) -> dict:
    out = {}
    for k, v in data.items():
        if k.lower() in _SENSITIVE_KEYS:
            out[k] = "[REDACTED]"
        elif isinstance(v, dict):
            out[k] = _sanitize(v)
        else:
            out[k] = v
    return out


async def verify_chain(db: AsyncSession) -> tuple[bool, str]:
    """Walk all audit entries in insertion order, recompute chain hashes."""
    result = await db.execute(
        select(AuditEntry).order_by(AuditEntry.seq.asc())
    )
    entries = result.scalars().all()

    prev_canonical = _GENESIS
    first_break = ""
    breaks = 0
    for entry in entries:
        expected_hash = _compute_hash(prev_canonical)
        if entry.chain_hash != expected_hash:
            breaks += 1
            first_break = first_break or (
                f"Chain broken at entry {entry.id} "
                f"(action={entry.action}, ts={entry.timestamp.isoformat()}): "
                f"expected chain_hash={expected_hash!r}, got {entry.chain_hash!r}"
            )
        prev_canonical = _canonical_json(_entry_dict(entry))

    if breaks:
        return False, f"{first_break}. {breaks} of {len(entries)} entries do not match."
    return True, ""


async def run_daily_integrity_check(db: AsyncSession) -> dict:
    """Run the daily audit chain integrity check and log the result.

    Returns a dict with timestamp, valid, message, and entries_checked.
    """
    from sqlalchemy import func as sa_func

    count_result = await db.execute(
        select(sa_func.count(AuditEntry.id))
    )
    entries_checked = count_result.scalar_one()

    is_valid, message = await verify_chain(db)

    now = datetime.now(timezone.utc)

    # Log the integrity check itself as an audit entry
    await log(
        db,
        action="audit.integrity_check",
        outcome="success" if is_valid else "failure",
        after_state={
            "valid": is_valid,
            "message": message,
            "entries_checked": entries_checked,
            "checked_at": now.isoformat(),
        },
    )

    logger.info(
        "audit_integrity_check",
        valid=is_valid,
        entries_checked=entries_checked,
        message=message,
    )

    return {
        "timestamp": now.isoformat(),
        "valid": is_valid,
        "message": message if message else "Audit chain integrity verified successfully.",
        "entries_checked": entries_checked,
    }
