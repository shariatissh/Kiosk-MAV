"""Kiosk-MAV 2.8.7: per-device settings on top of the group profile (inheritance)

Revision ID: 0009_v287
Revises: 0008_v286
Create Date: 2026-12-12 20:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0009_v287'
down_revision = '0008_v286'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Every existing device starts with no override: it keeps following its group exactly as before.
    with op.batch_alter_table('central_devices', schema=None) as batch_op:
        batch_op.add_column(sa.Column('overrides_json', sa.Text(), nullable=False, server_default='{}'))


def downgrade() -> None:
    with op.batch_alter_table('central_devices', schema=None) as batch_op:
        batch_op.drop_column('overrides_json')
