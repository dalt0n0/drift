"""add engagements.allow_private_targets

Revision ID: 006
Revises: 005
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa

revision = '006'
down_revision = '005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        'engagements',
        sa.Column('allow_private_targets', sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column('engagements', 'allow_private_targets')
