"""Kiosk-MAV 2.8.8: device events (power, availability) and transfer reports on the central console

Revision ID: 0010_v288
Revises: 0009_v287
Create Date: 2026-12-12 23:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0010_v288'
down_revision = '0009_v287'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('central_devices', schema=None) as batch_op:
        batch_op.add_column(sa.Column('power_json', sa.Text(), nullable=False, server_default='{}'))
    op.create_table(
        'central_events',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('device_pk', sa.Integer(), sa.ForeignKey('central_devices.id', ondelete='CASCADE'), nullable=False),
        sa.Column('uid', sa.String(40), nullable=False, server_default=''),
        sa.Column('kind', sa.String(32), nullable=False),
        sa.Column('at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('received_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('source', sa.String(16), nullable=False, server_default='device'),
        sa.Column('detail_json', sa.Text(), nullable=False, server_default='{}'),
        sa.UniqueConstraint('device_pk', 'uid', name='uq_central_events_device_uid'),
    )
    op.create_index('ix_central_events_device_pk', 'central_events', ['device_pk'])
    op.create_index('ix_central_events_kind', 'central_events', ['kind'])
    op.create_index('ix_central_events_at', 'central_events', ['at'])
    op.create_table(
        'central_transfers',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('device_pk', sa.Integer(), sa.ForeignKey('central_devices.id', ondelete='CASCADE'), nullable=False),
        sa.Column('uid', sa.String(64), nullable=False, server_default=''),
        sa.Column('status', sa.String(32), nullable=False, server_default=''),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('username', sa.String(128), nullable=False, server_default=''),
        sa.Column('project', sa.String(255), nullable=False, server_default=''),
        sa.Column('destination', sa.String(128), nullable=False, server_default=''),
        sa.Column('usb', sa.String(128), nullable=False, server_default=''),
        sa.Column('total_files', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('clean_files', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('infected_files', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('blocked_files', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('skipped_files', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('total_bytes', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('transferred_bytes', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('message', sa.Text(), nullable=False, server_default=''),
        sa.Column('level', sa.String(16), nullable=False, server_default='full'),
        sa.Column('stopped_json', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('received_at', sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint('device_pk', 'uid', name='uq_central_transfers_device_uid'),
    )
    op.create_index('ix_central_transfers_device_pk', 'central_transfers', ['device_pk'])
    op.create_index('ix_central_transfers_status', 'central_transfers', ['status'])
    op.create_index('ix_central_transfers_finished_at', 'central_transfers', ['finished_at'])
    op.create_index('ix_central_transfers_username', 'central_transfers', ['username'])


def downgrade() -> None:
    op.drop_table('central_transfers')
    op.drop_table('central_events')
    with op.batch_alter_table('central_devices', schema=None) as batch_op:
        batch_op.drop_column('power_json')
