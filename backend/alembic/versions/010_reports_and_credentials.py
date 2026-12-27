"""saved reports with sign-off, and stored credentials

Revision ID: 010
Revises: 009
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = '010'
down_revision = '009'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'reports',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('engagement_id', UUID(as_uuid=True), sa.ForeignKey('engagements.id', ondelete='CASCADE'), nullable=False),
        sa.Column('version', sa.Integer(), nullable=True),
        sa.Column('content', JSONB, nullable=False),
        sa.Column('snapshot', JSONB, nullable=True),
        sa.Column('updated_by', UUID(as_uuid=True), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('signed_by', sa.String(256), nullable=True),
        sa.Column('signed_at', sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint('engagement_id', 'version', name='uq_reports_version'),
    )
    op.create_index('uq_reports_draft', 'reports', ['engagement_id'], unique=True, postgresql_where=sa.text('version IS NULL'))
    op.create_table(
        'credentials',
        sa.Column('id', UUID(as_uuid=True), primary_key=True),
        sa.Column('engagement_id', UUID(as_uuid=True), sa.ForeignKey('engagements.id', ondelete='CASCADE'), nullable=False),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('username', sa.String(256), nullable=False),
        sa.Column('secret', sa.Text(), nullable=False),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.Column('created_by', UUID(as_uuid=True), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('engagement_id', 'name', name='uq_credentials_name'),
    )


def downgrade() -> None:
    op.drop_table('credentials')
    op.drop_table('reports')
