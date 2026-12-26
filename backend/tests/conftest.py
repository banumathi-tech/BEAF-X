"""Isolated pytest fixtures for BEAF-X Phase 2 authentication & RBAC tests.

Uses an in-memory SQLite database with foreign keys enabled so the real
PostgreSQL `beaf_x` development database is NEVER touched or modified.
"""

import base64
from collections.abc import Generator
import os
from pathlib import Path
import secrets
import sys

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402
from app.core.security import create_access_token, hash_password  # noqa: E402
from app.db.base import Base, import_models  # noqa: E402
from app.db.init_db import seed_roles  # noqa: E402
from app.db.session import get_db  # noqa: E402
import app.main as main_module  # noqa: E402
from app.models.role import Role, RoleAssignmentLog, RoleEnum  # noqa: E402
from app.models.user import User  # noqa: E402


@pytest.fixture()
def test_db_engine():
    """Create a fresh isolated in-memory SQLite engine for each test."""
    import_models()
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture()
def db_session(test_db_engine) -> Generator[Session, None, None]:
    """Yield an isolated database session with the 4 fixed RBAC roles seeded."""
    testing_session_local = sessionmaker(
        bind=test_db_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    session = testing_session_local()
    try:
        seed_roles(session)
        yield session
    finally:
        session.close()


@pytest.fixture()
def jwt_test_secret(monkeypatch) -> str:
    """Provide an ephemeral per-test JWT signing secret (never hardcoded)."""
    secret = secrets.token_urlsafe(48)
    monkeypatch.setattr(settings, "jwt_secret_key", secret)
    monkeypatch.setattr(settings, "jwt_algorithm", "HS256")
    monkeypatch.setattr(settings, "access_token_expire_minutes", 30)
    return secret


@pytest.fixture(autouse=True)
def isolated_encryption_env(tmp_path: Path, monkeypatch) -> tuple[str, Path]:
    """Provide an ephemeral per-test 256-bit KEK and isolated temp storage dir."""
    test_kek_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    storage_dir = tmp_path / "encrypted_evidence"
    monkeypatch.setattr(settings, "master_kek_base64", test_kek_b64)
    monkeypatch.setattr(settings, "master_kek_version", "v1")
    monkeypatch.setattr(settings, "encrypted_storage_dir", str(storage_dir))
    monkeypatch.setattr(settings, "ipfs_enabled", False)
    monkeypatch.setattr(settings, "ipfs_required", False)
    return test_kek_b64, storage_dir


@pytest.fixture()
def client(db_session: Session, jwt_test_secret: str, monkeypatch) -> Generator[TestClient, None, None]:
    """Return a FastAPI TestClient isolated from the real PostgreSQL database."""
    # Prevent app lifespan startup from touching PostgreSQL during tests.
    monkeypatch.setattr(main_module, "init_db", lambda: None)

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    main_module.app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(main_module.app) as test_client:
            yield test_client
    finally:
        main_module.app.dependency_overrides.clear()


@pytest.fixture()
def admin_user(db_session: Session) -> User:
    """Create a test ADMIN directly in the isolated in-memory test database."""
    from sqlalchemy import select

    admin_role = db_session.scalars(
        select(Role).where(Role.name == RoleEnum.ADMIN.value)
    ).one()
    user = User(
        username="test_admin",
        email="admin@example.com",
        password_hash=hash_password("AdminPass!123"),
        role_id=admin_role.id,
        is_active=True,
    )
    db_session.add(user)
    db_session.flush()
    db_session.add(
        RoleAssignmentLog(
            user_id=user.id,
            previous_role_id=None,
            new_role_id=admin_role.id,
            assigned_by_id=None,
            reason="Test fixture admin account",
        )
    )
    db_session.commit()
    db_session.refresh(user)
    user.role = admin_role
    return user


@pytest.fixture()
def admin_headers(admin_user: User, jwt_test_secret: str) -> dict[str, str]:
    """Return Authorization headers containing a valid ADMIN JWT."""
    token, _ = create_access_token(
        user_id=admin_user.id,
        username=admin_user.username,
        role=admin_user.role.name,
    )
    return {"Authorization": f"Bearer {token}"}
