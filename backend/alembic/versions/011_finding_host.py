"""the host of each finding, so that findings can be listed by host

Revision ID: 011
Revises: 010
Create Date: 2026-12-30
"""
import re
from ipaddress import ip_address
from urllib.parse import urlsplit

from alembic import op
import sqlalchemy as sa

revision = '011'
down_revision = '010'
branch_labels = None
depends_on = None


# A copy of the rule in app/models/finding.py, because a migration must not change later
def host_of(target: str) -> str:
    """The host in an affected target, or "" when it names no single host."""
    target = target.strip()
    if "://" in target:
        try:
            name = urlsplit(target).hostname or ""
        except ValueError:
            return ""
    else:
        name, _, rest = target.partition("/")
        if rest.isdigit():
            return ""  # an address range
        if match := re.fullmatch(r"\[(.+)\](?::\d+)?|([^:]+):\d+", name):
            name = match[1] or match[2]
    name = name.lower().rstrip(".")
    try:
        return str(ip_address(name))
    except ValueError:
        return name if len(name) <= 255 and re.fullmatch(r"[\w-]+(\.[\w-]+)*", name) else ""


def upgrade() -> None:
    # The default lets the version before this one keep adding findings
    op.add_column('findings', sa.Column('host', sa.String(255), nullable=False, server_default=''))
    op.create_index('ix_findings_engagement_host', 'findings', ['engagement_id', 'host'])
    db = op.get_bind()
    # These tools wrote IPv6 addresses without brackets, so the port looked like a part of them
    joined = db.execute(sa.text(
        "SELECT id, affected_target FROM findings WHERE affected_target LIKE '%:%:%'"
        " AND evidence->>'plugin' IN ('testssl', 'sslyze', 'netexec', 'nessus')"
    )).all()
    split = []
    for finding_id, target in joined:
        address, _, port = target.rpartition(':')
        try:
            ip_address(address)
        except ValueError:
            continue
        if port.isdigit():
            split.append({'id': finding_id, 'target': f'[{address}]:{port}'})
    if split:
        db.execute(sa.text("UPDATE findings SET affected_target = :target WHERE id = :id"), split)
    targets = db.execute(sa.text(
        "SELECT DISTINCT affected_target FROM findings WHERE category IS DISTINCT FROM 'cloud'"
    )).scalars().all()
    hosts = [{'target': t, 'host': host_of(t)} for t in targets if host_of(t)]
    if hosts:
        db.execute(sa.text(
            "UPDATE findings SET host = :host"
            " WHERE affected_target = :target AND category IS DISTINCT FROM 'cloud'"
        ), hosts)


def downgrade() -> None:
    op.drop_index('ix_findings_engagement_host', 'findings')
    op.drop_column('findings', 'host')
