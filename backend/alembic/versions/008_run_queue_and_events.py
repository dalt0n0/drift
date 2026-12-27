"""durable run queue, run output table, engagement limits

Revision ID: 008
Revises: 007
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = '008'
down_revision = '007'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('engagement_runs', sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'))
    op.add_column('engagement_runs', sa.Column('worker_token', UUID(as_uuid=True), nullable=True))
    op.add_column('engagement_runs', sa.Column('heartbeat_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('engagements', sa.Column('max_concurrent_runs', sa.Integer(), nullable=False, server_default='2'))
    op.add_column('engagements', sa.Column('max_requests_per_second', sa.Integer(), nullable=True))
    op.add_column('engagements', sa.Column('max_tool_minutes', sa.Integer(), nullable=True))

    op.create_table(
        'run_events',
        sa.Column('id', sa.BigInteger(), sa.Identity(), primary_key=True),
        sa.Column('run_id', UUID(as_uuid=True), sa.ForeignKey('engagement_runs.id', ondelete='CASCADE'), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('step', sa.String(64), nullable=True),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('text', sa.Text(), nullable=False),
    )
    op.create_index('ix_run_events_run_id_id', 'run_events', ['run_id', 'id'])

    # Output used to be kept inside the checkpoint
    op.execute(
        "INSERT INTO run_events (run_id, created_at, kind, text) "
        "SELECT r.id, r.updated_at, 'output', l.line FROM engagement_runs r, "
        "jsonb_array_elements_text(r.checkpoint->'logs') WITH ORDINALITY AS l(line, n) "
        "WHERE jsonb_typeof(r.checkpoint->'logs') = 'array' ORDER BY r.created_at, l.n"
    )
    op.execute("UPDATE engagement_runs SET checkpoint = checkpoint - 'logs' WHERE jsonb_typeof(checkpoint) = 'object'")
    # Passwords used to be stored in plain text. Retrying such a run asks for it again.
    op.execute("UPDATE engagement_runs SET pipeline_config = pipeline_config #- '{params,password}'")
    # Nothing is still working on these: runs used to live inside the API process
    op.execute(
        "UPDATE engagement_runs SET status = 'failed', completed_at = now(), "
        "error_message = 'Interrupted by an upgrade. Resume or retry it.' WHERE status IN ('pending', 'running')"
    )


def downgrade() -> None:
    op.drop_table('run_events')
    for column in ('max_tool_minutes', 'max_requests_per_second', 'max_concurrent_runs'):
        op.drop_column('engagements', column)
    for column in ('heartbeat_at', 'worker_token', 'attempts'):
        op.drop_column('engagement_runs', column)
