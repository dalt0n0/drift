"""assets, finding deduplication, remediation and ownership

Revision ID: 009
Revises: 008
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID

revision = '009'
down_revision = '008'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'assets',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('engagement_id', UUID(as_uuid=True), sa.ForeignKey('engagements.id', ondelete='CASCADE'), nullable=False),
        sa.Column('run_id', UUID(as_uuid=True), sa.ForeignKey('engagement_runs.id', ondelete='SET NULL'), nullable=True),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('value', sa.String(1024), nullable=False),
        sa.Column('host', sa.String(255), nullable=False),
        sa.Column('data', JSONB, nullable=False),
        sa.Column('sources', ARRAY(sa.String()), nullable=False),
        sa.Column('first_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('engagement_id', 'kind', 'value', name='uq_assets_identity'),
    )
    op.create_index('ix_assets_run_id', 'assets', ['run_id'])
    op.create_index('ix_assets_host', 'assets', ['host'])

    op.add_column('findings', sa.Column('category', sa.String(64), nullable=True))
    op.add_column('findings', sa.Column('cwe', sa.String(32), nullable=True))
    op.add_column('findings', sa.Column('remediation', sa.Text(), nullable=True))
    op.add_column('findings', sa.Column('tags', ARRAY(sa.String()), nullable=False, server_default='{}'))
    op.add_column('findings', sa.Column('assignee_id', UUID(as_uuid=True), sa.ForeignKey('users.id', name='fk_findings_assignee_id', ondelete='SET NULL'), nullable=True))
    op.add_column('findings', sa.Column('fingerprint', sa.String(64), nullable=True))
    op.add_column('findings', sa.Column('times_seen', sa.Integer(), nullable=False, server_default='1'))
    op.add_column('findings', sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('findings', sa.Column('retests', JSONB, nullable=False, server_default='[]'))
    # Findings from before this version have no fingerprint and are never merged
    op.create_unique_constraint('uq_findings_fingerprint', 'findings', ['engagement_id', 'fingerprint'])


def downgrade() -> None:
    op.drop_constraint('uq_findings_fingerprint', 'findings', type_='unique')
    for column in ('retests', 'last_seen_at', 'times_seen', 'fingerprint', 'assignee_id', 'tags', 'remediation', 'cwe', 'category'):
        op.drop_column('findings', column)
    op.drop_table('assets')
