"""Kiosk-MAV 2.17.0: the full review of 2.16 (Saeed, 2026-12-24).

* ``external_accounts``: people who sign in through LDAP or single sign-on, one row per (provider, name): their
  two-step secret and recovery codes, and who the administrators are when a software approval needs "another one".
* ``users``: the last used two-step time step (a code works once) and the encrypted recovery codes.
* ``secure_storage_assignments.provider``: a storage belongs to (provider, name), so a local "ali" and the LDAP "ali"
  are two people. An existing row goes to the local account of that name when there is one, else to the provider the
  person last sent a transfer with, else to LDAP.
* ``central_notifications``: messages about console alerts (e-mail, SMS, webhook).
* ``trusted_publishers``: programs with a checked signature of these publishers need no approval of their own.
* ``quarantine_records.release_json``: approvals and result of giving a file back after a false alarm.
* ``central_groups.shared_json`` / ``shared_draft_json``: roles, destinations and antivirus choices of a group.
* ``transfer_sessions.kind``: a transfer, or a check of a drive without a transfer.
* ``oidc_states.browser_hash``: ties a single sign-on request to the browser that started it.

Revision ID: 0014_v217
Revises: 0013_v215
Create Date: 2026-12-26 22:30:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0014_v217'
down_revision = '0013_v215'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'external_accounts',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('provider', sa.String(length=32), nullable=False),
        sa.Column('username', sa.String(length=128), nullable=False),
        sa.Column('display_name', sa.String(length=255), nullable=False, server_default=''),
        sa.Column('email', sa.String(length=255), nullable=False, server_default=''),
        sa.Column('role', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('first_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('totp_secret_enc', sa.Text(), nullable=False, server_default=''),
        sa.Column('totp_enabled', sa.Boolean(), nullable=False, server_default='0'),
        sa.Column('totp_last_step', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('recovery_codes_enc', sa.Text(), nullable=False, server_default=''),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('provider', 'username', name='uq_external_accounts_identity'),
    )
    op.create_table(
        'central_notifications',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('channel', sa.String(length=16), nullable=False),
        sa.Column('kind', sa.String(length=32), nullable=False),
        sa.Column('severity', sa.String(length=16), nullable=False),
        sa.Column('event', sa.String(length=16), nullable=False),
        sa.Column('device', sa.String(length=128), nullable=False),
        sa.Column('subject', sa.String(length=255), nullable=False),
        sa.Column('body', sa.Text(), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('tries', sa.Integer(), nullable=False),
        sa.Column('error', sa.String(length=500), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('next_try_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('sent_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_table(
        'trusted_publishers',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('publisher', sa.String(length=255), nullable=False),
        sa.Column('pin_json', sa.Text(), nullable=False),
        sa.Column('roles_json', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('from_request', sa.String(length=16), nullable=False),
        sa.Column('proposed_by', sa.String(length=128), nullable=False),
        sa.Column('proposed_provider', sa.String(length=32), nullable=False),
        sa.Column('approved_by', sa.String(length=128), nullable=False),
        sa.Column('approved_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('closed_by', sa.String(length=128), nullable=False),
        sa.Column('used_count', sa.Integer(), nullable=False),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_trusted_publishers_status', 'trusted_publishers', ['status'], unique=False)
    op.create_index('ix_central_notifications_status', 'central_notifications', ['status'], unique=False)
    with op.batch_alter_table('transfer_sessions') as batch_op:
        batch_op.add_column(sa.Column('kind', sa.String(length=16), nullable=False, server_default='transfer'))
        batch_op.create_index('ix_transfer_sessions_kind', ['kind'], unique=False)
    with op.batch_alter_table('users') as batch_op:
        batch_op.add_column(sa.Column('totp_last_step', sa.Integer(), nullable=False, server_default='0'))
        batch_op.add_column(sa.Column('recovery_codes_enc', sa.Text(), nullable=False, server_default=''))
    with op.batch_alter_table('quarantine_records') as batch_op:
        batch_op.add_column(sa.Column('release_json', sa.Text(), nullable=False, server_default='{}'))
    with op.batch_alter_table('central_groups') as batch_op:
        batch_op.add_column(sa.Column('shared_json', sa.Text(), nullable=False, server_default='{}'))
        batch_op.add_column(sa.Column('shared_draft_json', sa.Text(), nullable=False, server_default='{}'))
    with op.batch_alter_table('oidc_states') as batch_op:
        batch_op.add_column(sa.Column('browser_hash', sa.String(length=64), nullable=False, server_default=''))
    with op.batch_alter_table('secure_storage_assignments') as batch_op:
        batch_op.add_column(sa.Column('provider', sa.String(length=32), nullable=False, server_default='local'))
        batch_op.drop_index('ix_secure_storage_assignments_username')
        batch_op.create_index('ix_secure_storage_assignments_username', ['username'], unique=False)
        batch_op.create_unique_constraint('uq_secure_storage_identity', ['provider', 'username'])
    op.execute("""
        UPDATE secure_storage_assignments SET provider = COALESCE(
            (SELECT t.auth_provider FROM transfer_sessions t WHERE lower(t.username) = secure_storage_assignments.username
             AND t.auth_provider <> '' ORDER BY t.started_at DESC LIMIT 1), 'ldap')
        WHERE NOT EXISTS (SELECT 1 FROM users u WHERE lower(u.username) = secure_storage_assignments.username)""")


def downgrade() -> None:
    # a check of a drive would look like a transfer to 2.16
    op.execute("DELETE FROM transfer_files WHERE session_id IN (SELECT id FROM transfer_sessions WHERE kind <> 'transfer')")
    op.execute("DELETE FROM transfer_sessions WHERE kind <> 'transfer'")
    with op.batch_alter_table('transfer_sessions') as batch_op:
        batch_op.drop_index('ix_transfer_sessions_kind')
        batch_op.drop_column('kind')
    # one storage per name again: the local account keeps its own, otherwise the oldest row stays
    op.execute("""
        DELETE FROM secure_storage_assignments WHERE id NOT IN (
            SELECT id FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY username ORDER BY provider <> 'local', id) AS n
                            FROM secure_storage_assignments) WHERE n = 1)""")
    with op.batch_alter_table('secure_storage_assignments') as batch_op:
        batch_op.drop_constraint('uq_secure_storage_identity', type_='unique')
        batch_op.drop_index('ix_secure_storage_assignments_username')
        batch_op.create_index('ix_secure_storage_assignments_username', ['username'], unique=True)
        batch_op.drop_column('provider')
    with op.batch_alter_table('quarantine_records') as batch_op:
        batch_op.drop_column('release_json')
    with op.batch_alter_table('central_groups') as batch_op:
        batch_op.drop_column('shared_draft_json')
        batch_op.drop_column('shared_json')
    with op.batch_alter_table('oidc_states') as batch_op:
        batch_op.drop_column('browser_hash')
    with op.batch_alter_table('users') as batch_op:
        batch_op.drop_column('recovery_codes_enc')
        batch_op.drop_column('totp_last_step')
    op.drop_index('ix_trusted_publishers_status', table_name='trusted_publishers')
    op.drop_table('trusted_publishers')
    op.drop_index('ix_central_notifications_status', table_name='central_notifications')
    op.drop_table('central_notifications')
    op.drop_table('external_accounts')
