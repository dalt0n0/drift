"""engagement members, ordered audit log, authorization details, valid roles

Revision ID: 007
Revises: 006
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

revision = '007'
down_revision = '006'
branch_labels = None
depends_on = None

_ROLES = "'client_readonly', 'viewer', 'tester', 'lead', 'admin'"


def upgrade() -> None:
    op.create_table(
        'engagement_members',
        sa.Column('engagement_id', UUID(as_uuid=True), sa.ForeignKey('engagements.id', ondelete='CASCADE'), primary_key=True),
        sa.Column('user_id', UUID(as_uuid=True), sa.ForeignKey('users.id', ondelete='CASCADE'), primary_key=True),
        sa.Column('added_by', UUID(as_uuid=True), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True),
        sa.Column('added_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index('ix_engagement_members_user_id', 'engagement_members', ['user_id'])

    op.add_column('engagements', sa.Column('authorization_filename', sa.String(255), nullable=True))
    op.add_column('engagements', sa.Column('authorization_signatory', sa.String(256), nullable=True))
    op.add_column('engagements', sa.Column('authorization_expires_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('engagements', sa.Column('authorization_confirmed_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('engagements', sa.Column('authorization_confirmed_by', UUID(as_uuid=True), sa.ForeignKey('users.id', name='fk_engagements_authorization_confirmed_by', ondelete='SET NULL'), nullable=True))
    # Letters were never stored before this version, only their hash. Every
    # engagement needs its letter uploaded and confirmed again.
    op.execute(
        "UPDATE engagements SET authorization_confirmed = false, "
        "authorization_letter_path = NULL, authorization_hash = NULL"
    )

    # Order the audit log by insertion, not by clock.
    op.execute("CREATE SEQUENCE audit_log_seq")
    op.add_column('audit_log', sa.Column('seq', sa.BigInteger(), nullable=True))
    op.execute(
        "UPDATE audit_log SET seq = o.n FROM "
        "(SELECT id, row_number() OVER (ORDER BY timestamp, id) AS n FROM audit_log) o "
        "WHERE o.id = audit_log.id"
    )
    op.execute("SELECT setval('audit_log_seq', (SELECT coalesce(max(seq), 0) + 1 FROM audit_log), false)")
    op.alter_column('audit_log', 'seq', nullable=False, server_default=sa.text("nextval('audit_log_seq')"))
    op.create_index('ix_audit_log_seq', 'audit_log', ['seq'], unique=True)
    # Deleting a user used to blank actor_id, which both lost the record of who
    # acted and broke the hash chain.
    op.drop_constraint('audit_log_actor_id_fkey', 'audit_log', type_='foreignkey')

    # The UI used to offer an 'operator' role that the server refused everywhere.
    op.execute(f"UPDATE users SET role = 'viewer' WHERE role NOT IN ({_ROLES})")
    op.create_index('ix_login_attempts_attempted_at', 'login_attempts', ['attempted_at'])
    op.create_check_constraint('ck_users_role', 'users', f"role IN ({_ROLES})")


def downgrade() -> None:
    op.drop_index('ix_login_attempts_attempted_at', 'login_attempts')
    op.drop_constraint('ck_users_role', 'users', type_='check')
    op.execute("UPDATE audit_log SET actor_id = NULL WHERE actor_id NOT IN (SELECT id FROM users)")
    op.create_foreign_key('audit_log_actor_id_fkey', 'audit_log', 'users', ['actor_id'], ['id'], ondelete='SET NULL')
    op.drop_index('ix_audit_log_seq', 'audit_log')
    op.drop_column('audit_log', 'seq')
    op.execute("DROP SEQUENCE audit_log_seq")
    for column in ('confirmed_by', 'confirmed_at', 'expires_at', 'signatory', 'filename'):
        op.drop_column('engagements', f'authorization_{column}')
    op.drop_table('engagement_members')
