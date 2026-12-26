"""SQLAlchemy 2.0 database setup and health-check helper for PostgreSQL."""

from collections.abc import Generator
from typing import Any, Dict, Optional

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.db.base import Base  # noqa: F401 (re-exported for backwards compatibility)


def _create_engine() -> Optional[Engine]:
    """Create the SQLAlchemy engine only when database settings are provided."""
    db_url = settings.build_database_url()
    if db_url is None:
        return None

    # Lightweight pool settings suited for a laptop with ~8 GB RAM.
    return create_engine(
        db_url,
        echo=settings.db_echo,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=5,
        connect_args={"connect_timeout": 5},
    )


engine: Optional[Engine] = _create_engine()

SessionLocal: Optional[sessionmaker[Session]] = (
    sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    if engine is not None
    else None
)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session per request."""
    if SessionLocal is None:
        raise RuntimeError(
            "Database is not configured. Set POSTGRES_PASSWORD or DATABASE_URL in backend/.env."
        )

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def check_database_connection() -> Dict[str, Any]:
    """Run a lightweight read-only probe against PostgreSQL without exposing secrets."""
    if engine is None:
        return {
            "connected": False,
            "database": None,
            "server_version": None,
            "error": (
                "Database credentials are not configured. "
                "Copy backend/.env.example to backend/.env and set POSTGRES_PASSWORD "
                "(or DATABASE_URL)."
            ),
        }

    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
            row = connection.execute(
                text("SELECT current_database(), current_setting('server_version')")
            ).one()
            return {
                "connected": True,
                "database": str(row[0]),
                "server_version": str(row[1]),
                "error": None,
            }
    except OperationalError as exc:
        # Return only the sanitized driver message (never include the connection URL).
        detail = str(getattr(exc, "orig", exc)).splitlines()[0]
        return {
            "connected": False,
            "database": None,
            "server_version": None,
            "error": f"OperationalError: {detail}",
        }
    except SQLAlchemyError as exc:
        return {
            "connected": False,
            "database": None,
            "server_version": None,
            "error": f"SQLAlchemyError: {exc.__class__.__name__}",
        }
