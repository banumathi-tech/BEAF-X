"""Alembic migration environment for BEAF-X.

Loads the database URL dynamically from app.core.config (environment variables)
so credentials are never hardcoded in alembic.ini.
"""

from logging.config import fileConfig
from pathlib import Path
import sys

from alembic import context
from sqlalchemy import create_engine, pool

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402
from app.db.base import Base, import_models  # noqa: E402

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Register all SQLAlchemy ORM models so metadata reflects the full schema.
import_models()
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Emit SQL statements without opening a live database connection."""
    db_url = settings.build_database_url()
    if db_url is None:
        raise RuntimeError(
            "Database URL is not configured. Set POSTGRES_PASSWORD or DATABASE_URL in backend/.env."
        )

    url_str = (
        db_url.render_as_string(hide_password=False)
        if hasattr(db_url, "render_as_string")
        else str(db_url)
    )
    context.configure(
        url=url_str,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations against an existing connection or the configured database."""
    provided_connection = config.attributes.get("connection")
    if provided_connection is not None:
        context.configure(
            connection=provided_connection,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()
        return

    db_url = settings.build_database_url()
    if db_url is None:
        raise RuntimeError(
            "Database URL is not configured. Set POSTGRES_PASSWORD or DATABASE_URL in backend/.env."
        )

    connectable = create_engine(db_url, poolclass=pool.NullPool)
    try:
        with connectable.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                compare_type=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
