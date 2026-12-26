"""Automated tests for BEAF-X Phase 3 - Module 3.2: Investigator Assignment."""

from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.security import create_access_token, hash_password
from app.db.base import Base
from app.models.case import Case
from app.models.case_assignment import AssignmentStatus, CaseAssignment
from app.models.role import Role, RoleEnum
from app.models.user import User

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _make_user(
    db_session: Session,
    username: str,
    email: str,
    role_enum: RoleEnum,
    is_active: bool = True,
) -> tuple[User, dict[str, str]]:
    role = db_session.scalars(select(Role).where(Role.name == role_enum.value)).one()
    user = User(
        username=username,
        email=email,
        password_hash=hash_password("StrongPass!123"),
        role_id=role.id,
        is_active=is_active,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    user.role = role
    token, _ = create_access_token(user_id=user.id, username=user.username, role=role.name)
    return user, {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def actors(db_session: Session, jwt_test_secret: str):
    inv1, inv1_h = _make_user(db_session, "inv_alpha", "inv_a@example.com", RoleEnum.INVESTIGATOR)
    inv2, inv2_h = _make_user(db_session, "inv_beta", "inv_b@example.com", RoleEnum.INVESTIGATOR)
    inv3, inv3_h = _make_user(db_session, "inv_gamma", "inv_g@example.com", RoleEnum.INVESTIGATOR)
    inactive_inv, inactive_h = _make_user(
        db_session, "inv_inactive", "inv_off@example.com", RoleEnum.INVESTIGATOR, is_active=False
    )
    custodian, custodian_h = _make_user(
        db_session, "cust_one", "cust@example.com", RoleEnum.KEY_CUSTODIAN
    )
    auditor, auditor_h = _make_user(db_session, "aud_one", "aud@example.com", RoleEnum.AUDITOR)
    return {
        "inv1": (inv1, inv1_h),
        "inv2": (inv2, inv2_h),
        "inv3": (inv3, inv3_h),
        "inactive_inv": (inactive_inv, inactive_h),
        "custodian": (custodian, custodian_h),
        "auditor": (auditor, auditor_h),
    }


def _create_case(client, headers, case_number="CASE-M32-001", title="Disk Image Analysis"):
    res = client.post(
        "/api/v1/cases",
        headers=headers,
        json={"case_number": case_number, "title": title},
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_1_admin_assigns_investigator(client, actors, admin_user, admin_headers):
    """ADMIN assigns an active INVESTIGATOR; assigned_by is derived from JWT."""
    inv1, inv1_h = actors["inv1"]
    inv2, _ = actors["inv2"]
    case = _create_case(client, inv1_h)

    res = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv2.id},
    )
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["case_id"] == case["id"]
    assert body["investigator_id"] == inv2.id
    assert body["assigned_by"] == admin_user.id
    assert body["status"] == "ACTIVE"
    assert body["revoked_at"] is None
    assert body["revoked_by"] is None

    # Client-supplied assigned_by must be rejected (extra='forbid').
    spoof = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv2.id, "assigned_by": 999},
    )
    assert spoof.status_code == 422


def test_2_admin_views_assignment_history(client, actors, admin_headers):
    """ADMIN can view both active and historical revoked assignments."""
    inv1, inv1_h = actors["inv1"]
    inv2, _ = actors["inv2"]
    case = _create_case(client, inv1_h)

    a1 = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv1.id},
    ).json()
    a2 = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv2.id},
    ).json()

    hist = client.get(f"/api/v1/cases/{case['id']}/assignments", headers=admin_headers)
    assert hist.status_code == 200
    rows = hist.json()
    assert len(rows) == 2
    by_id = {r["id"]: r for r in rows}
    assert by_id[a1["id"]]["status"] == "REVOKED"
    assert by_id[a1["id"]]["revoked_at"] is not None
    assert by_id[a2["id"]]["status"] == "ACTIVE"


def test_3_non_admin_cannot_assign_or_revoke(client, actors, admin_headers):
    """INVESTIGATOR, KEY_CUSTODIAN, and AUDITOR cannot assign, view history, or revoke."""
    inv1, inv1_h = actors["inv1"]
    inv2, inv2_h = actors["inv2"]
    case = _create_case(client, inv1_h)

    created = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv2.id},
    ).json()

    for key in ("inv1", "inv2", "custodian", "auditor"):
        _, headers = actors[key]
        assert (
            client.post(
                f"/api/v1/cases/{case['id']}/assignments",
                headers=headers,
                json={"investigator_id": inv2.id},
            ).status_code
            == 403
        )
        assert (
            client.get(f"/api/v1/cases/{case['id']}/assignments", headers=headers).status_code
            == 403
        )
        assert (
            client.patch(
                f"/api/v1/assignments/{created['id']}/revoke", headers=headers
            ).status_code
            == 403
        )


def test_4_only_active_investigator_can_be_assigned(client, actors, admin_user, admin_headers):
    """Reject assigning ADMIN, KEY_CUSTODIAN, AUDITOR, or inactive INVESTIGATOR."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    for target_id in (
        admin_user.id,
        actors["custodian"][0].id,
        actors["auditor"][0].id,
        actors["inactive_inv"][0].id,
    ):
        res = client.post(
            f"/api/v1/cases/{case['id']}/assignments",
            headers=admin_headers,
            json={"investigator_id": target_id},
        )
        assert res.status_code == 400


def test_5_and_6_invalid_case_or_investigator_id(client, actors, admin_headers):
    """Invalid or missing case/investigator IDs return 404 or 422."""
    inv1, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    assert (
        client.post(
            "/api/v1/cases/99999/assignments",
            headers=admin_headers,
            json={"investigator_id": inv1.id},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/v1/cases/{case['id']}/assignments",
            headers=admin_headers,
            json={"investigator_id": 99999},
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/v1/cases/0/assignments",
            headers=admin_headers,
            json={"investigator_id": inv1.id},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/v1/cases/{case['id']}/assignments",
            headers=admin_headers,
            json={"investigator_id": 0},
        ).status_code
        == 422
    )


def test_7_duplicate_active_assignment_rejected(client, actors, admin_headers, db_session, admin_user):
    """Duplicate active assignment returns 409; DB partial unique index also enforces it."""
    inv1, inv1_h = actors["inv1"]
    inv2, _ = actors["inv2"]
    case = _create_case(client, inv1_h)

    assert (
        client.post(
            f"/api/v1/cases/{case['id']}/assignments",
            headers=admin_headers,
            json={"investigator_id": inv2.id},
        ).status_code
        == 201
    )

    dup = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv2.id},
    )
    assert dup.status_code == 409

    # Direct DB check: partial unique index blocks two ACTIVE rows for the same case.
    db_session.add(
        CaseAssignment(
            case_id=case["id"],
            investigator_id=inv1.id,
            assigned_by=admin_user.id,
            status=AssignmentStatus.ACTIVE.value,
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_8_and_9_reassignment_and_revocation_access_rules(client, actors, admin_user, admin_headers):
    """Reassignment revokes prior active record atomically; revoked user loses access."""
    inv1, inv1_h = actors["inv1"]
    inv2, inv2_h = actors["inv2"]
    inv3, inv3_h = actors["inv3"]
    case = _create_case(client, inv1_h)

    # Assign inv2
    a1 = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv2.id},
    ).json()
    assert client.get(f"/api/v1/cases/{case['id']}", headers=inv2_h).status_code == 200

    # Reassign to inv3 -> revokes inv2
    a2 = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv3.id},
    ).json()
    assert a2["status"] == "ACTIVE"
    assert a2["investigator_id"] == inv3.id

    # inv2 immediately loses access; inv3 has access; history keeps both rows.
    assert client.get(f"/api/v1/cases/{case['id']}", headers=inv2_h).status_code == 403
    assert client.get(f"/api/v1/cases/{case['id']}", headers=inv3_h).status_code == 200

    # Revoke inv3 explicitly
    rev = client.patch(f"/api/v1/assignments/{a2['id']}/revoke", headers=admin_headers)
    assert rev.status_code == 200
    assert rev.json()["status"] == "REVOKED"
    assert rev.json()["revoked_by"] == admin_user.id
    assert rev.json()["revoked_at"] is not None

    # Double revoke returns 409; inv3 immediately loses access.
    assert (
        client.patch(f"/api/v1/assignments/{a2['id']}/revoke", headers=admin_headers).status_code
        == 409
    )
    assert client.get(f"/api/v1/cases/{case['id']}", headers=inv3_h).status_code == 403

    # History still has both records intact.
    hist = client.get(f"/api/v1/cases/{case['id']}/assignments", headers=admin_headers).json()
    assert {h["id"] for h in hist} == {a1["id"], a2["id"]}
    assert all(h["status"] == "REVOKED" for h in hist)


def test_10_to_14_case_access_and_listings(client, actors, admin_headers):
    """Verify retrieve, update, 403 unassigned, creator retention, listing, and my-assignments."""
    inv1, inv1_h = actors["inv1"]
    inv2, inv2_h = actors["inv2"]
    inv3, inv3_h = actors["inv3"]

    case_by_inv1 = _create_case(client, inv1_h, case_number="CASE-1")
    case_by_inv2 = _create_case(client, inv2_h, case_number="CASE-2")

    # Assign inv2 to case_by_inv1; created_by must stay inv1.id.
    client.post(
        f"/api/v1/cases/{case_by_inv1['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv2.id},
    )

    # Assigned inv2 can retrieve and update case_by_inv1; created_by unchanged.
    assert client.get(f"/api/v1/cases/{case_by_inv1['id']}", headers=inv2_h).status_code == 200
    upd = client.patch(
        f"/api/v1/cases/{case_by_inv1['id']}",
        headers=inv2_h,
        json={"title": "Updated by Assigned Inv2"},
    )
    assert upd.status_code == 200
    assert upd.json()["created_by"] == inv1.id

    # Creator inv1 retains access to case_by_inv1.
    assert client.get(f"/api/v1/cases/{case_by_inv1['id']}", headers=inv1_h).status_code == 200

    # Unassigned inv3 receives 403 on retrieve and update.
    assert client.get(f"/api/v1/cases/{case_by_inv1['id']}", headers=inv3_h).status_code == 403
    assert (
        client.patch(
            f"/api/v1/cases/{case_by_inv1['id']}",
            headers=inv3_h,
            json={"status": "CLOSED"},
        ).status_code
        == 403
    )

    # Listing for inv2 includes both created (CASE-2) and actively assigned (CASE-1).
    inv2_list = client.get("/api/v1/cases", headers=inv2_h).json()
    assert {c["case_number"] for c in inv2_list} == {"CASE-1", "CASE-2"}

    # Listing for inv3 is empty.
    assert client.get("/api/v1/cases", headers=inv3_h).json() == []

    # /my-assignments for inv2 returns ONLY actively assigned cases (CASE-1).
    my_res = client.get("/api/v1/my-assignments", headers=inv2_h)
    assert my_res.status_code == 200
    assert [a["case_number"] for a in my_res.json()] == ["CASE-1"]

    # ADMIN, KEY_CUSTODIAN, AUDITOR receive 403 on /my-assignments (INVESTIGATOR only).
    assert client.get("/api/v1/my-assignments", headers=admin_headers).status_code == 403
    assert client.get("/api/v1/my-assignments", headers=actors["custodian"][1]).status_code == 403
    assert client.get("/api/v1/my-assignments", headers=actors["auditor"][1]).status_code == 403


def test_16_unauthenticated_assignment_requests(client):
    """Unauthenticated requests receive 401 on all Module 3.2 endpoints."""
    assert client.post("/api/v1/cases/1/assignments", json={"investigator_id": 1}).status_code == 401
    assert client.get("/api/v1/cases/1/assignments").status_code == 401
    assert client.get("/api/v1/my-assignments").status_code == 401
    assert client.patch("/api/v1/assignments/1/revoke").status_code == 401


def test_alembic_migration_chain_to_head():
    """Verify Alembic cleanly migrates Phase 2 -> Module 3.1 -> Module 3.2."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    try:
        phase2_tables = [
            Base.metadata.tables[name]
            for name in ("roles", "users", "role_assignment_logs")
        ]
        Base.metadata.create_all(bind=engine, tables=phase2_tables)

        alembic_cfg = Config(str(BACKEND_DIR / "alembic.ini"))
        alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))

        with engine.connect() as connection:
            alembic_cfg.attributes["connection"] = connection
            command.upgrade(alembic_cfg, "head")
            connection.commit()

        insp = inspect(engine)
        assert {"roles", "users", "role_assignment_logs", "cases", "case_assignments"}.issubset(
            set(insp.get_table_names())
        )
        cols = {col["name"] for col in insp.get_columns("case_assignments")}
        assert cols == {
            "id",
            "case_id",
            "investigator_id",
            "assigned_by",
            "assigned_at",
            "status",
            "revoked_at",
            "revoked_by",
        }
        indexes = {idx["name"] for idx in insp.get_indexes("case_assignments")}
        assert "uq_case_assignments_one_active_per_case" in indexes
    finally:
        engine.dispose()
