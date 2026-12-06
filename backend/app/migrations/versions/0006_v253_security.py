"""Kiosk-MAV 2.5.3: central console security assessment (device software inventory, vulnerability database files)

Revision ID: 0006_v253
Revises: 0005_v25
Create Date: 2026-12-06 09:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0006_v253'
down_revision = '0005_v25'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'central_inventory',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('device_pk', sa.Integer(), nullable=False),
        sa.Column('inv_hash', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('received_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('inventory_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('findings_json', sa.Text(), nullable=False, server_default='[]'),
        sa.Column('summary_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('evaluated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('index_key', sa.String(length=64), nullable=False, server_default=''),
        sa.ForeignKeyConstraint(['device_pk'], ['central_devices.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('central_inventory', schema=None) as batch_op:
        batch_op.create_index('ix_central_inventory_device_pk', ['device_pk'], unique=True)
    op.create_table(
        'central_vuln_feeds',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False, server_default=''),
        sa.Column('path', sa.String(length=1024), nullable=False, server_default=''),
        sa.Column('sha256', sa.String(length=64), nullable=False, server_default=''),
        sa.Column('size', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('records', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('families_json', sa.Text(), nullable=False, server_default='{}'),
        sa.Column('newest_modified', sa.String(length=40), nullable=False, server_default=''),
        sa.Column('source', sa.String(length=16), nullable=False, server_default='upload'),
        sa.Column('url', sa.String(length=1024), nullable=False, server_default=''),
        sa.Column('imported_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('imported_by', sa.String(length=128), nullable=False, server_default=''),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('central_vuln_feeds', schema=None) as batch_op:
        batch_op.create_index('ix_central_vuln_feeds_sha256', ['sha256'], unique=False)


def downgrade() -> None:
    op.drop_table('central_vuln_feeds')
    op.drop_table('central_inventory')
