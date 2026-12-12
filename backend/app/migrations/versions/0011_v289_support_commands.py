"""Kiosk-MAV 2.8.9: support requests from devices and the fast command channel on the central console

Revision ID: 0011_v289
Revises: 0010_v288
Create Date: 2026-12-13 01:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0011_v289'
down_revision = '0010_v288'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'central_support',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('device_pk', sa.Integer(), sa.ForeignKey('central_devices.id', ondelete='CASCADE'), nullable=False),
        sa.Column('uid', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('status', sa.String(16), nullable=False, server_default='open'),
        sa.Column('username', sa.String(128), nullable=False, server_default=''),
        sa.Column('display_name', sa.String(255), nullable=False, server_default=''),
        sa.Column('address', sa.String(64), nullable=False, server_default=''),
        sa.Column('message', sa.Text(), nullable=False, server_default=''),
        sa.Column('context_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('handled_by', sa.String(128), nullable=False, server_default=''),
        sa.Column('handled_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('device_pk', 'uid', name='uq_central_support_device_uid'),
    )
    op.create_index('ix_central_support_device_pk', 'central_support', ['device_pk'])
    op.create_index('ix_central_support_status', 'central_support', ['status'])
    op.create_index('ix_central_support_created_at', 'central_support', ['created_at'])
    op.create_table(
        'central_commands',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('device_pk', sa.Integer(), sa.ForeignKey('central_devices.id', ondelete='CASCADE'), nullable=False),
        sa.Column('kind', sa.String(32), nullable=False, server_default=''),
        sa.Column('args_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('status', sa.String(16), nullable=False, server_default='queued'),
        sa.Column('created_by', sa.String(128), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('sent_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('done_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('result_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('error', sa.Text(), nullable=False, server_default=''),
    )
    op.create_index('ix_central_commands_device_pk', 'central_commands', ['device_pk'])
    op.create_index('ix_central_commands_status', 'central_commands', ['status'])


def downgrade() -> None:
    op.drop_table('central_commands')
    op.drop_table('central_support')
