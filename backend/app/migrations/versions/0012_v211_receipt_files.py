"""Kiosk-MAV 2.11.0: the signed receipt (_SCAN_MANIFEST.json + .sig) next to transferred files becomes a per-destination
choice, off for new destinations.

* ``transfer_sessions.manifest_sig_json`` keeps the exact signature document, so the receipt can always be downloaded
  from Reports › Transfers even when it is not written into the destination folder.
* No hidden change for an existing installation: every destination that already exists (including the secure org
  storage row, which covers org drives) gets ``write_manifest: true`` and keeps writing the two files exactly as before.
  The administrator turns it off per destination; the release notes say so.

Revision ID: 0012_v211
Revises: 0011_v289
Create Date: 2026-12-14 12:00:00
"""
from __future__ import annotations

import json

import sqlalchemy as sa
from alembic import op

revision = '0012_v211'
down_revision = '0011_v289'
branch_labels = None
depends_on = None

KEY = "write_manifest"


def _rewrite(value: bool | None) -> None:
    conn = op.get_bind()
    rows = conn.execute(sa.text("SELECT id, config_json FROM storage_destinations")).fetchall()
    for rid, raw in rows:
        try:
            cfg = json.loads(raw or "{}")
            if not isinstance(cfg, dict):
                cfg = {}
        except ValueError:
            cfg = {}
        if value is None:
            cfg.pop(KEY, None)
        elif KEY in cfg:
            continue
        else:
            cfg[KEY] = value
        conn.execute(sa.text("UPDATE storage_destinations SET config_json = :c WHERE id = :i"),
                     {"c": json.dumps(cfg, ensure_ascii=False), "i": rid})


def upgrade() -> None:
    with op.batch_alter_table('transfer_sessions') as batch_op:
        batch_op.add_column(sa.Column('manifest_sig_json', sa.Text(), server_default='', nullable=False))
    _rewrite(True)


def downgrade() -> None:
    _rewrite(None)
    with op.batch_alter_table('transfer_sessions') as batch_op:
        batch_op.drop_column('manifest_sig_json')
