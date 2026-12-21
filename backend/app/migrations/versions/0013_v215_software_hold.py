"""Kiosk-MAV 2.15.0: software "hold and release" (Saeed, 2026-12-20).

* ``software_requests``: a software file every antivirus called clean waits here, encrypted, until an administrator
  approves it; it is then written to the transfer's destination by itself (no second visit with the drive).
* ``role_profiles.software_approvals``: how many different administrators must approve (1 or 2). New roles get 1.
  No hidden loosening on upgrade: a role that already had "only approved files" keeps 2, as before 2.15.
* ``approved_software.roles_json``: the roles an approved file is allowed for. Existing approvals keep "[]"
  (every role with software on), which is what they meant before.

Revision ID: 0013_v215
Revises: 0012_v211
Create Date: 2026-12-20 18:30:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0013_v215'
down_revision = '0012_v211'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('role_profiles') as batch_op:
        batch_op.add_column(sa.Column('software_approvals', sa.Integer(), nullable=False, server_default='1'))
    op.execute("UPDATE role_profiles SET software_approvals = 2 WHERE software_action = 'approved'")
    with op.batch_alter_table('approved_software') as batch_op:
        batch_op.add_column(sa.Column('roles_json', sa.Text(), nullable=False, server_default='[]'))
    op.create_table(
        'software_requests',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('code', sa.String(length=16), nullable=False),
        sa.Column('session_id', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('file_name', sa.String(length=255), nullable=False, server_default=''),
        sa.Column('rel_path', sa.Text(), nullable=False, server_default=''),
        sa.Column('size_bytes', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('username', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('auth_provider', sa.String(length=32), nullable=False, server_default='local'),
        sa.Column('user_role', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('destination_id', sa.Integer(), nullable=True),
        sa.Column('destination_name', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('dest_rel_path', sa.Text(), nullable=False, server_default=''),
        sa.Column('project_name', sa.String(length=255), nullable=False, server_default=''),
        sa.Column('reason', sa.String(length=500), nullable=False, server_default=''),
        sa.Column('scan_json', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('info_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('vault_path', sa.Text(), nullable=False, server_default=''),
        sa.Column('wrapped_key', sa.Text(), nullable=False, server_default=''),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='waiting'),
        sa.Column('approvals_needed', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('approvals_json', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('scope', sa.String(length=16), nullable=False, server_default='once'),
        sa.Column('decided_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('decided_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('note', sa.String(length=500), nullable=False, server_default=''),
        sa.Column('delivered_path', sa.Text(), nullable=False, server_default=''),
        sa.Column('delivered_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('error', sa.Text(), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('software_requests') as batch_op:
        batch_op.create_index(batch_op.f('ix_software_requests_code'), ['code'], unique=True)
        batch_op.create_index(batch_op.f('ix_software_requests_session_id'), ['session_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_software_requests_sha256'), ['sha256'], unique=False)
        batch_op.create_index(batch_op.f('ix_software_requests_username'), ['username'], unique=False)
        batch_op.create_index(batch_op.f('ix_software_requests_status'), ['status'], unique=False)
    # Old-style "requested" rows (a user brought the file, nobody agreed) have no file kept anywhere: they cannot be
    # released by an approval any more, so they are closed. Proposals ("pending") and approvals stay.
    op.execute("UPDATE approved_software SET status = 'rejected', note = 'closed by the 2.15 upgrade: bring the "
               "file again, it now waits on the kiosk for approval' WHERE status = 'requested'")


def downgrade() -> None:
    with op.batch_alter_table('software_requests') as batch_op:
        for ix in ('status', 'username', 'sha256', 'session_id', 'code'):
            batch_op.drop_index(batch_op.f(f'ix_software_requests_{ix}'))
    op.drop_table('software_requests')
    with op.batch_alter_table('approved_software') as batch_op:
        batch_op.drop_column('roles_json')
    with op.batch_alter_table('role_profiles') as batch_op:
        batch_op.drop_column('software_approvals')
