"""Kiosk-MAV 2.2.0: any file type (custom formats, active-content and archive rules per role)

Revision ID: 0004_v22
Revises: 0003_role_formats
Create Date: 2026-12-01 19:30:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0004_v22'
down_revision = '0003_role_formats'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('role_profiles', schema=None) as batch_op:
        batch_op.add_column(sa.Column('active_content_action', sa.String(length=16), nullable=False,
                                      server_default='block'))
        batch_op.add_column(sa.Column('archive_action', sa.String(length=16), nullable=False,
                                      server_default='extract'))
    with op.batch_alter_table('scanner_engines', schema=None) as batch_op:
        batch_op.add_column(sa.Column('update_json', sa.Text(), nullable=False, server_default='{}'))
    op.create_table(
        'custom_formats',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('ext', sa.String(length=32), nullable=False),
        sa.Column('label', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('kind', sa.String(length=16), nullable=False, server_default='signature'),
        sa.Column('signatures_json', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('max_size_mb', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('created_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('custom_formats', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_custom_formats_ext'), ['ext'], unique=True)
    op.create_table(
        'org_drives',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('label', sa.String(length=128), nullable=False),
        sa.Column('serial', sa.String(length=255), nullable=False),
        sa.Column('vendor', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('model', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('size_bytes', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('filesystem', sa.String(length=32), nullable=False, server_default=''),
        sa.Column('token', sa.String(length=64), nullable=False),
        sa.Column('retired', sa.Boolean(), nullable=False, server_default='0'),
        sa.Column('registered_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('registered_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('org_drives', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_org_drives_serial'), ['serial'], unique=True)
    op.create_table(
        'secure_storage_assignments',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('username', sa.String(length=128), nullable=False),
        sa.Column('kind', sa.String(length=16), nullable=False),
        sa.Column('org_drive_id', sa.Integer(), nullable=True),
        sa.Column('destination_id', sa.Integer(), nullable=True),
        sa.Column('folder', sa.String(length=255), nullable=False, server_default='{username}'),
        sa.Column('updated_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('secure_storage_assignments', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_secure_storage_assignments_username'), ['username'], unique=True)
    op.create_table(
        'support_requests',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('username', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('display_name', sa.String(length=255), nullable=False, server_default=''),
        sa.Column('kiosk_name', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('client_ip', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('message', sa.Text(), nullable=False, server_default=''),
        sa.Column('context_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='open'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('handled_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('handled_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('support_requests', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_support_requests_status'), ['status'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('support_requests', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_support_requests_status'))
    op.drop_table('support_requests')
    with op.batch_alter_table('secure_storage_assignments', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_secure_storage_assignments_username'))
    op.drop_table('secure_storage_assignments')
    with op.batch_alter_table('org_drives', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_org_drives_serial'))
    op.drop_table('org_drives')
    with op.batch_alter_table('custom_formats', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_custom_formats_ext'))
    op.drop_table('custom_formats')
    with op.batch_alter_table('scanner_engines', schema=None) as batch_op:
        batch_op.drop_column('update_json')
    with op.batch_alter_table('role_profiles', schema=None) as batch_op:
        batch_op.drop_column('archive_action')
        batch_op.drop_column('active_content_action')
