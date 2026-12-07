"""Kiosk-MAV 2.7.0: approved software (two-admin SHA-256 list) and the per-role software switch

Revision ID: 0007_v27
Revises: 0006_v253
Create Date: 2026-12-07 14:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0007_v27'
down_revision = '0006_v253'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing roles keep exactly their formats; software stays off until an administrator turns it on.
    with op.batch_alter_table('role_profiles', schema=None) as batch_op:
        batch_op.add_column(sa.Column('software_action', sa.String(length=16), nullable=False, server_default='block'))
    op.create_table(
        'approved_software',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('file_name', sa.String(length=255), nullable=False, server_default=''),
        sa.Column('size_bytes', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('note', sa.String(length=500), nullable=False, server_default=''),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='requested'),
        sa.Column('requested_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('request_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('scan_json', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('proposed_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('proposed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('approved_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('approved_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('closed_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('closed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('approved_software', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_approved_software_sha256'), ['sha256'], unique=True)
        batch_op.create_index(batch_op.f('ix_approved_software_status'), ['status'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('approved_software', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_approved_software_status'))
        batch_op.drop_index(batch_op.f('ix_approved_software_sha256'))
    op.drop_table('approved_software')
    with op.batch_alter_table('role_profiles', schema=None) as batch_op:
        batch_op.drop_column('software_action')
