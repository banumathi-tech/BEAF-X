"""Automated tests for BEAF-X Phase 3 - Module 3.1: Case Management."""

from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.security import create_access_token, hash_password
from app.db.base import Base
from app.models.case import CaseStatus
from app.models.role import Role, RoleEnum
from app.models.user import User

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _create_user_with_role(
    db_session: Session, username: str, email: str, role_enum: RoleEnum
) -> tuple[User, dict[str, str]]:
    role = db_session.scalars(select(Role).where(Role.name == role_enum.value)).one()
    user = User(
        username=username,
        email=email,
        password_hash=hash_password("StrongPass!123"),
        role_id=role.id,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    user.role = role

    token, _ = create_access_token(
        user_id=user.id,
        username=user.username,
        role=role.name,
    )
    return user, {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def role_actors(db_session: Session, jwt_test_secret: str):
    """Create isolated users for each role to test RBAC and ownership."""
    inv1, inv1_headers = _create_user_with_role(
        db_session, "inv_one", "inv1@example.com", RoleEnum.INVESTIGATOR
    )
    inv2, inv2_headers = _create_user_with_role(
        db_session, "inv_two", "inv2@example.com", RoleEnum.INVESTIGATOR
    )
    custodian, custodian_headers = _create_user_with_role(
        db_session, "custodian_one", "custodian@example.com", RoleEnum.KEY_CUSTODIAN
    )
    auditor, auditor_headers = _create_user_with_role(
        db_session, "auditor_one", "auditor@example.com", RoleEnum.AUDITOR
    )
    return {
        "inv1": (inv1, inv1_headers),
        "inv2": (inv2, inv2_headers),
        "custodian": (custodian, custodian_headers),
        "auditor": (auditor, auditor_headers),
    }


def _create_case(client, headers, case_number="CASE-2026-001", title="Phishing Probe", **extra):
    payload = {
        "case_number": case_number,
        "title": title,
        **extra,
    }
    return client.post("/api/v1/cases", headers=headers, json=payload)


def test_case_creation_and_server_derived_owner(client, role_actors):
    """INVESTIGATOR creates a case; created_by is derived from JWT, not client input."""
    inv1, inv1_headers = role_actors["inv1"]

    res = _create_case(
        client,
        inv1_headers,
        case_number="CASE-2026-001",
        title="Ransomware Incident",
        description="Initial forensic triage",
    )
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["case_number"] == "CASE-2026-001"
    assert body["title"] == "Ransomware Incident"
    assert body["description"] == "Initial forensic triage"
    assert body["status"] == "OPEN"
    assert body["created_by"] == inv1.id
    assert body["created_by_username"] == inv1.username
    assert body["created_at"] is not None
    assert body["updated_at"] is not None

    # Client-supplied created_by must be rejected (422 extra='forbid').
    spoof = client.post(
        "/api/v1/cases",
        headers=inv1_headers,
        json={
            "case_number": "CASE-2026-SPOOF",
            "title": "Spoofed Owner Attempt",
            "created_by": 9999,
        },
    )
    assert spoof.status_code == 422


def test_duplicate_case_number_rejected(client, role_actors):
    """Duplicate case_number (case-insensitive) returns 409 Conflict."""
    _, inv1_headers = role_actors["inv1"]
    assert _create_case(client, inv1_headers, case_number="CASE-DUP-01").status_code == 201

    dup = _create_case(client, inv1_headers, case_number="case-dup-01")
    assert dup.status_code == 409
    assert "case_number" in dup.json()["detail"].lower()


def test_case_listing_and_status_filter(client, role_actors, admin_headers):
    """Listing supports status filtering and obeys role visibility."""
    _, inv1_headers = role_actors["inv1"]
    _, inv2_headers = role_actors["inv2"]

    assert (
        _create_case(client, inv1_headers, case_number="CASE-A", status="OPEN").status_code
        == 201
    )
    assert (
        _create_case(client, inv1_headers, case_number="CASE-B", status="CLOSED").status_code
        == 201
    )
    assert (
        _create_case(client, inv2_headers, case_number="CASE-C", status="ARCHIVED").status_code
        == 201
    )

    # INVESTIGATOR 1 sees only CASE-A and CASE-B.
    inv1_list = client.get("/api/v1/cases", headers=inv1_headers)
    assert inv1_list.status_code == 200
    assert {c["case_number"] for c in inv1_list.json()} == {"CASE-A", "CASE-B"}

    # Status filter works cleanly.
    inv1_closed = client.get("/api/v1/cases?status=CLOSED", headers=inv1_headers)
    assert inv1_closed.status_code == 200
    assert [c["case_number"] for c in inv1_closed.json()] == ["CASE-B"]

    # ADMIN sees all 3 cases.
    admin_list = client.get("/api/v1/cases", headers=admin_headers)
    assert admin_list.status_code == 200
    assert {c["case_number"] for c in admin_list.json()} == {"CASE-A", "CASE-B", "CASE-C"}


def test_case_retrieval_and_updates(client, role_actors):
    """Owner can retrieve and partially update their own case."""
    _, inv1_headers = role_actors["inv1"]
    created = _create_case(
        client,
        inv1_headers,
        case_number="CASE-UPD-01",
        title="Original Title",
        description="Original Description",
    ).json()

    get_res = client.get(f"/api/v1/cases/{created['id']}", headers=inv1_headers)
    assert get_res.status_code == 200
    assert get_res.json()["title"] == "Original Title"

    patch_res = client.patch(
        f"/api/v1/cases/{created['id']}",
        headers=inv1_headers,
        json={"title": "Updated Title", "status": "CLOSED"},
    )
    assert patch_res.status_code == 200
    updated = patch_res.json()
    assert updated["title"] == "Updated Title"
    assert updated["status"] == "CLOSED"
    # Omitted field must remain preserved.
    assert updated["description"] == "Original Description"

    # Empty patch payload is rejected.
    empty_patch = client.patch(
        f"/api/v1/cases/{created['id']}",
        headers=inv1_headers,
        json={},
    )
    assert empty_patch.status_code == 422

    # Attempting to overwrite created_by via PATCH is rejected.
    spoof_patch = client.patch(
        f"/api/v1/cases/{created['id']}",
        headers=inv1_headers,
        json={"created_by": 1},
    )
    assert spoof_patch.status_code == 422


def test_invalid_case_ids(client, admin_headers):
    """Zero, negative, and non-numeric IDs return 422; missing IDs return 404."""
    assert client.get("/api/v1/cases/0", headers=admin_headers).status_code == 422
    assert client.get("/api/v1/cases/-5", headers=admin_headers).status_code == 422
    assert client.get("/api/v1/cases/abc", headers=admin_headers).status_code == 422
    assert client.get("/api/v1/cases/99999", headers=admin_headers).status_code == 404
    assert (
        client.patch(
            "/api/v1/cases/99999",
            headers=admin_headers,
            json={"status": "ARCHIVED"},
        ).status_code
        == 404
    )


def test_admin_can_view_and_manage_all_cases(client, role_actors, admin_user, admin_headers):
    """ADMIN can create cases and view/update cases created by any investigator."""
    _, inv1_headers = role_actors["inv1"]
    inv_case = _create_case(client, inv1_headers, case_number="CASE-INV-100").json()

    # ADMIN reads investigator's case.
    assert client.get(f"/api/v1/cases/{inv_case['id']}", headers=admin_headers).status_code == 200

    # ADMIN updates investigator's case without altering created_by ownership.
    upd = client.patch(
        f"/api/v1/cases/{inv_case['id']}",
        headers=admin_headers,
        json={"status": "ARCHIVED"},
    )
    assert upd.status_code == 200
    assert upd.json()["status"] == "ARCHIVED"
    assert upd.json()["created_by"] == inv_case["created_by"]

    # ADMIN creates a case owned by ADMIN.
    adm_case = _create_case(client, admin_headers, case_number="CASE-ADM-001")
    assert adm_case.status_code == 201
    assert adm_case.json()["created_by"] == admin_user.id


def test_investigator_ownership_restrictions(client, role_actors):
    """INVESTIGATOR cannot view or update another investigator's case."""
    _, inv1_headers = role_actors["inv1"]
    _, inv2_headers = role_actors["inv2"]

    case1 = _create_case(client, inv1_headers, case_number="CASE-OWN-01").json()

    assert client.get(f"/api/v1/cases/{case1['id']}", headers=inv2_headers).status_code == 403
    assert (
        client.patch(
            f"/api/v1/cases/{case1['id']}",
            headers=inv2_headers,
            json={"title": "Unauthorized Edit"},
        ).status_code
        == 403
    )

    # Duplicate case_number collision across investigators still returns 409.
    assert _create_case(client, inv2_headers, case_number="CASE-OWN-01").status_code == 409


def test_key_custodian_and_auditor_forbidden(client, role_actors):
    """KEY_CUSTODIAN and AUDITOR receive 403 for all Module 3.1 case endpoints."""
    _, inv1_headers = role_actors["inv1"]
    case = _create_case(client, inv1_headers, case_number="CASE-RBAC-01").json()

    for role_key in ("custodian", "auditor"):
        _, headers = role_actors[role_key]
        assert _create_case(client, headers, case_number=f"CASE-{role_key}").status_code == 403
        assert client.get("/api/v1/cases", headers=headers).status_code == 403
        assert client.get(f"/api/v1/cases/{case['id']}", headers=headers).status_code == 403
        assert (
            client.patch(
                f"/api/v1/cases/{case['id']}",
                headers=headers,
                json={"status": "CLOSED"},
            ).status_code
            == 403
        )


def test_unauthenticated_requests_rejected(client):
    """Unauthenticated callers receive 401 on all case endpoints."""
    assert client.post("/api/v1/cases", json={"case_number": "CASE-U1", "title": "Unauth"}).status_code == 401
    assert client.get("/api/v1/cases").status_code == 401
    assert client.get("/api/v1/cases/1").status_code == 401
    assert client.patch("/api/v1/cases/1", json={"status": "CLOSED"}).status_code == 401


def test_case_status_enum_values():
    """Confirm exactly OPEN, CLOSED, and ARCHIVED statuses exist."""
    assert {s.value for s in CaseStatus} == {"OPEN", "CLOSED", "ARCHIVED"}


def test_alembic_migration_creates_only_cases_table():
    """Verify Alembic migration `20261226_0001` cleanly adds `cases` alongside Phase 2 tables."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    try:
        # Simulate existing Phase 2 schema (roles, users, role_assignment_logs only).
        phase2_tables = [
            Base.metadata.tables[name]
            for name in ("roles", "users", "role_assignment_logs")
        ]
        Base.metadata.create_all(bind=engine, tables=phase2_tables)
        assert "cases" not in inspect(engine).get_table_names()

        alembic_cfg = Config(str(BACKEND_DIR / "alembic.ini"))
        alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))

        with engine.connect() as connection:
            alembic_cfg.attributes["connection"] = connection
            command.upgrade(alembic_cfg, "head")
            connection.commit()

        tables_after = set(inspect(engine).get_table_names())
        assert {"roles", "users", "role_assignment_logs", "cases"}.issubset(tables_after)
        columns = {col["name"] for col in inspect(engine).get_columns("cases")}
        assert columns == {
            "id",
            "case_number",
            "title",
            "description",
            "status",
            "created_by",
            "created_at",
            "updated_at",
        }
    finally:
        engine.dispose()
