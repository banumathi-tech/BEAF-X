"""Idempotent database table creation and fixed RBAC role seeding."""

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.db.base import Base, import_models
from app.db.session import engine as default_engine
from app.models.role import ROLE_DESCRIPTIONS, Role, RoleEnum


def seed_roles(db: Session) -> None:
    """Ensure the four fixed BEAF-X roles exist without creating any default users."""
    existing_names = set(db.scalars(select(Role.name)).all())

    added = False
    for role_enum in RoleEnum:
        if role_enum.value not in existing_names:
            db.add(
                Role(
                    name=role_enum.value,
                    description=ROLE_DESCRIPTIONS[role_enum],
                )
            )
            added = True

    if added:
        db.commit()


def init_db(target_engine: Engine | None = None) -> None:
    """Seed fixed RBAC roles safely without altering Alembic-managed schemas.

    Only ensures the legacy Phase 2 core tables (`roles`, `users`,
    `role_assignment_logs`) exist if starting from a blank database; Phase 3+
    tables such as `cases` are created and evolved exclusively via Alembic.
    """
    eng = target_engine or default_engine
    if eng is None:
        return

    import_models()
    phase2_tables = [
        Base.metadata.tables[name]
        for name in ("roles", "users", "role_assignment_logs")
        if name in Base.metadata.tables
    ]
    Base.metadata.create_all(bind=eng, tables=phase2_tables)

    local_session = sessionmaker(bind=eng, autoflush=False, autocommit=False)
    with local_session() as db:
        seed_roles(db)
