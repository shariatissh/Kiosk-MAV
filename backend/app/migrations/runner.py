"""Programmatic Alembic runner used by init_db(), kiosk-mav-ctl and the v1 -> v2 migration script."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect
from sqlalchemy.engine import Engine

MIGRATIONS_DIR = Path(__file__).resolve().parent
V1_BASELINE = "0001_v1_baseline"


def _config(engine: Engine) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    cfg.set_main_option("sqlalchemy.url", engine.url.render_as_string(hide_password=False))
    return cfg


def current_revision(engine: Engine) -> str | None:
    from alembic.runtime.migration import MigrationContext

    with engine.connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()


def upgrade_to_head(engine: Engine) -> str | None:
    """Brings any database (empty, v1.0.0 without alembic, or v2.x) to the latest schema."""
    cfg = _config(engine)
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        if "alembic_version" not in tables and "users" in tables:
            # Kiosk-MAV 1.0.0 created its schema with create_all(): adopt it as the baseline.
            command.stamp(cfg, V1_BASELINE)
        command.upgrade(cfg, "head")
    return current_revision(engine)


def head_revision() -> str:
    from alembic.script import ScriptDirectory

    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    return ScriptDirectory.from_config(cfg).get_current_head() or ""


def downgrade_to(engine: Engine, revision: str) -> str | None:
    """Rollback support. ``revision='v1'`` restores the exact Kiosk-MAV 1.0.0 schema (no alembic table)."""
    cfg = _config(engine)
    target = V1_BASELINE if revision == "v1" else revision
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, target)
        if revision == "v1":
            conn.exec_driver_sql("DROP TABLE IF EXISTS alembic_version")
    return current_revision(engine) if revision != "v1" else None
