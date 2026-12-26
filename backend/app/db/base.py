"""Central SQLAlchemy declarative base and ORM model registration."""

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Base class inherited by all SQLAlchemy ORM models in BEAF-X."""


def import_models() -> None:
    """Import all ORM model modules so Base.metadata registers every table."""
    from app.models import case, case_assignment, custody, evidence, role, user  # noqa: F401
