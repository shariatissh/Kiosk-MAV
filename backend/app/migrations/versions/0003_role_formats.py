"""Kiosk-MAV 2.1.0: allowed file formats live only in each role (no global whitelist)

Revision ID: 0003_role_formats
Revises: 0002_v2_security
Create Date: 2026-12-01 17:00:00
"""
from __future__ import annotations

import json

import sqlalchemy as sa
from alembic import op

revision = '0003_role_formats'
down_revision = '0002_v2_security'
branch_labels = None
depends_on = None


def upgrade() -> None:
    from backend.app.config import get_config_manager
    from backend.app.roles import legacy_base_extensions, migrated_extensions

    # The pre-2.1 config.yaml may still hold policy.allowed_extensions; ConfigManager.load() keeps it aside.
    base = legacy_base_extensions(get_config_manager().legacy_allowed_extensions)
    conn = op.get_bind()
    roles = sa.table('role_profiles', sa.column('id', sa.Integer), sa.column('allowed_extensions_json', sa.Text))
    for row in conn.execute(sa.select(roles.c.id, roles.c.allowed_extensions_json)).fetchall():
        new = json.dumps(migrated_extensions(row.allowed_extensions_json, base))
        if new != (row.allowed_extensions_json or "[]"):
            conn.execute(roles.update().where(roles.c.id == row.id).values(allowed_extensions_json=new))


def downgrade() -> None:
    # Explicit per-role lists are valid for 2.0 too (2.0 narrows them by its default global list).
    pass
