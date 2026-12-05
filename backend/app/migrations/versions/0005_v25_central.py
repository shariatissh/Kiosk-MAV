"""Kiosk-MAV 2.5.0: central console (device groups, devices, connect codes, alerts, check-in history) + web MAV scans

Revision ID: 0005_v25
Revises: 0004_v22
Create Date: 2026-12-05 16:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0005_v25'
down_revision = '0004_v22'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'central_groups',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('description', sa.String(length=512), nullable=False, server_default=''),
        sa.Column('profile_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('lockdown', sa.String(length=16), nullable=False, server_default='off'),
        sa.Column('exception_users_json', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('auto_remediate', sa.Boolean(), nullable=False, server_default='0'),
        sa.Column('av_central_updates', sa.Boolean(), nullable=False, server_default='0'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('name'),
    )
    op.create_table(
        'central_devices',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('device_id', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('role', sa.String(length=16), nullable=False, server_default='kiosk'),
        sa.Column('group_id', sa.Integer(), nullable=True),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='active'),
        sa.Column('cert_fingerprint', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('prev_cert_fingerprint', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('cert_not_after', sa.DateTime(timezone=True), nullable=True),
        sa.Column('enrolled_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('enrolled_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_ip', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('facts_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('desired_serial', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('applied_serial', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('emergency_secret', sa.Text(), nullable=False, server_default=''),
        sa.Column('notes', sa.String(length=512), nullable=False, server_default=''),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_by', sa.String(length=128), nullable=False, server_default=''),
        sa.ForeignKeyConstraint(['group_id'], ['central_groups.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('central_devices', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_central_devices_device_id'), ['device_id'], unique=True)
        batch_op.create_index(batch_op.f('ix_central_devices_status'), ['status'], unique=False)
        batch_op.create_index(batch_op.f('ix_central_devices_cert_fingerprint'), ['cert_fingerprint'], unique=False)
    op.create_table(
        'central_connect_codes',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('code_hash', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('group_id', sa.Integer(), nullable=True),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='open'),
        sa.Column('created_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('used_by_device', sa.String(length=64), nullable=False, server_default=''),
        sa.ForeignKeyConstraint(['group_id'], ['central_groups.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('central_connect_codes', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_central_connect_codes_code_hash'), ['code_hash'], unique=True)
        batch_op.create_index(batch_op.f('ix_central_connect_codes_status'), ['status'], unique=False)
    op.create_table(
        'central_alerts',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('device_pk', sa.Integer(), nullable=True),
        sa.Column('kind', sa.String(length=32), nullable=False),
        sa.Column('severity', sa.String(length=16), nullable=False, server_default='warning'),
        sa.Column('detail_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='open'),
        sa.Column('opened_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('acknowledged_by', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('acknowledged_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['device_pk'], ['central_devices.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('central_alerts', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_central_alerts_device_pk'), ['device_pk'], unique=False)
        batch_op.create_index(batch_op.f('ix_central_alerts_kind'), ['kind'], unique=False)
        batch_op.create_index(batch_op.f('ix_central_alerts_status'), ['status'], unique=False)
    op.create_table(
        'central_checkins',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('device_pk', sa.Integer(), nullable=False),
        sa.Column('at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('ready', sa.Boolean(), nullable=False, server_default='1'),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='ok'),
        sa.Column('threats', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('transfers', sa.Integer(), nullable=False, server_default='0'),
        sa.ForeignKeyConstraint(['device_pk'], ['central_devices.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('central_checkins', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_central_checkins_device_pk'), ['device_pk'], unique=False)
        batch_op.create_index(batch_op.f('ix_central_checkins_at'), ['at'], unique=False)


    op.create_table(
        'mav_scans',
        sa.Column('id', sa.String(length=32), nullable=False),
        sa.Column('username', sa.String(length=128), nullable=False, server_default=''),
        sa.Column('filename', sa.String(length=255), nullable=False, server_default=''),
        sa.Column('size_bytes', sa.BigInteger(), nullable=False, server_default='0'),
        sa.Column('sha256', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='scanning'),
        sa.Column('verdict', sa.String(length=16), nullable=False, server_default=''),
        sa.Column('reason', sa.Text(), nullable=False, server_default=''),
        sa.Column('engines_json', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('source_ip', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('duration_ms', sa.Integer(), nullable=False, server_default='0'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('mav_scans', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_mav_scans_username'), ['username'], unique=False)
        batch_op.create_index(batch_op.f('ix_mav_scans_sha256'), ['sha256'], unique=False)
        batch_op.create_index(batch_op.f('ix_mav_scans_status'), ['status'], unique=False)
        batch_op.create_index(batch_op.f('ix_mav_scans_created_at'), ['created_at'], unique=False)


def downgrade() -> None:
    op.drop_table('mav_scans')
    op.drop_table('central_checkins')
    op.drop_table('central_alerts')
    op.drop_table('central_connect_codes')
    op.drop_table('central_devices')
    op.drop_table('central_groups')
