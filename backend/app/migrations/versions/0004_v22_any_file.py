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


def downgrade() -> None:
    with op.batch_alter_table('custom_formats', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_custom_formats_ext'))
    op.drop_table('custom_formats')
    with op.batch_alter_table('scanner_engines', schema=None) as batch_op:
        batch_op.drop_column('update_json')
    with op.batch_alter_table('role_profiles', schema=None) as batch_op:
        batch_op.drop_column('archive_action')
        batch_op.drop_column('active_content_action')
