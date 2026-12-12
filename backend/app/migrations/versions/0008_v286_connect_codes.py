"""Kiosk-MAV 2.8.6: connect code history (who cancelled a code, refused tries after a code stopped working)

Revision ID: 0008_v286
Revises: 0007_v27
Create Date: 2026-12-12 18:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0008_v286'
down_revision = '0007_v27'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing codes keep their status; the new columns start empty (no tries recorded before 2.8.6).
    with op.batch_alter_table('central_connect_codes', schema=None) as batch_op:
        batch_op.add_column(sa.Column('closed_by', sa.String(length=128), nullable=False, server_default=''))
        batch_op.add_column(sa.Column('closed_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('late_tries', sa.Integer(), nullable=False, server_default='0'))
        batch_op.add_column(sa.Column('last_try_at', sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column('last_try_ip', sa.String(length=64), nullable=False, server_default=''))


def downgrade() -> None:
    with op.batch_alter_table('central_connect_codes', schema=None) as batch_op:
        for col in ('last_try_ip', 'last_try_at', 'late_tries', 'closed_at', 'closed_by'):
            batch_op.drop_column(col)
