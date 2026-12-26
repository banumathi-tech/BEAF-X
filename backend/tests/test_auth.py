"""Automated tests for BEAF-X Phase 2 authentication, JWT, and RBAC."""

from datetime import timedelta

import jwt
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.models.role import RoleAssignmentLog, RoleEnum
from app.models.user import User

VALID_USER = {
    "username": "alice_forensics",
    "email": "Alice.Forensics@Example.COM",
    "password": "StrongPassword!1",
}


def _register_user(client, payload=None):
    return client.post("/api/v1/auth/register", json=payload or VALID_USER)


def _login(client, identifier: str, password: str):
    return client.post(
        "/api/v1/auth/login",
        json={"username_or_email": identifier, "password": password},
    )


def test_phase1_endpoints_preserved(client):
    """Existing Phase 1 root and liveness endpoints still return 200 OK."""
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert root_res.json()["health_url"] == "/api/v1/health"

    health_res = client.get("/api/v1/health")
    assert health_res.status_code == 200
    assert health_res.json()["status"] == "ok"


def test_1_successful_user_registration(client, db_session: Session):
    """Public registration creates a user with default least-privilege AUDITOR role."""
    res = _register_user(client)
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["username"] == "alice_forensics"
    assert body["email"] == "alice.forensics@example.com"
    assert body["role"] == "AUDITOR"
    assert body["is_active"] is True
    assert "password" not in body
    assert "password_hash" not in body

    # Initial role assignment must also be logged.
    log_entry = db_session.scalars(
        select(RoleAssignmentLog).where(RoleAssignmentLog.user_id == body["id"])
    ).first()
    assert log_entry is not None
    assert log_entry.previous_role_id is None
    assert log_entry.assigned_by_id is None
    assert log_entry.created_at is not None


def test_2_duplicate_email_rejection(client):
    """Registering a second account with an existing email (any casing) fails with 409."""
    assert _register_user(client).status_code == 201
    dup = client.post(
        "/api/v1/auth/register",
        json={
            "username": "bob_other",
            "email": "alice.forensics@example.com",
            "password": "AnotherPassword!2",
        },
    )
    assert dup.status_code == 409
    assert "email" in dup.json()["detail"].lower()


def test_3_duplicate_username_rejection(client):
    """Registering a second account with an existing username fails with 409."""
    assert _register_user(client).status_code == 201
    dup = client.post(
        "/api/v1/auth/register",
        json={
            "username": "alice_forensics",
            "email": "bob.other@example.com",
            "password": "AnotherPassword!2",
        },
    )
    assert dup.status_code == 409
    assert "username" in dup.json()["detail"].lower()


def test_4_password_hashing_verification(client, db_session: Session):
    """Passwords are stored as Argon2id hashes, never plaintext."""
    res = _register_user(client)
    assert res.status_code == 201

    stored_user = db_session.scalars(
        select(User).where(User.username == "alice_forensics")
    ).one()
    assert stored_user.password_hash != VALID_USER["password"]
    assert stored_user.password_hash.startswith("$argon2id$")
    assert verify_password(VALID_USER["password"], stored_user.password_hash) is True
    assert verify_password("WrongPassword!1", stored_user.password_hash) is False

    # Confirm unique salts produce different hashes for the same input.
    h1 = hash_password("SamePass!99")
    h2 = hash_password("SamePass!99")
    assert h1 != h2


def test_5_successful_login(client):
    """Users can log in with either username or email and receive a JWT."""
    assert _register_user(client).status_code == 201

    res_user = _login(client, "alice_forensics", VALID_USER["password"])
    assert res_user.status_code == 200
    body = res_user.json()
    assert body["token_type"] == "bearer"
    assert isinstance(body["access_token"], str) and len(body["access_token"]) > 20
    assert body["expires_in"] == 30 * 60
    assert body["user"]["role"] == "AUDITOR"
    assert "password_hash" not in body["user"]

    res_email = _login(client, "alice.forensics@example.com", VALID_USER["password"])
    assert res_email.status_code == 200


def test_6_invalid_login_rejection(client):
    """Wrong password and unknown user return the exact same generic 401 message."""
    assert _register_user(client).status_code == 201

    wrong_pw = _login(client, "alice_forensics", "WrongPassword!9")
    unknown = _login(client, "nonexistent_user", "WrongPassword!9")

    assert wrong_pw.status_code == 401
    assert unknown.status_code == 401
    assert wrong_pw.json()["detail"] == unknown.json()["detail"]


def test_7_jwt_token_validation(client, jwt_test_secret: str):
    """Signed JWT decodes cleanly; tampered tokens are rejected."""
    assert _register_user(client).status_code == 201
    token = _login(client, "alice_forensics", VALID_USER["password"]).json()["access_token"]

    claims = decode_access_token(token)
    assert claims["username"] == "alice_forensics"
    assert claims["role"] == "AUDITOR"
    assert claims["type"] == "access"

    # Tamper with the token signature and ensure /me rejects it.
    tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
    res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tampered}"})
    assert res.status_code == 401


def test_8_expired_token_rejection(client, db_session: Session, jwt_test_secret: str):
    """Expired JWT access tokens are rejected with 401."""
    reg = _register_user(client).json()
    expired_token, _ = create_access_token(
        user_id=reg["id"],
        username=reg["username"],
        role=reg["role"],
        expires_delta=timedelta(seconds=-5),
    )

    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(expired_token)

    res = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert res.status_code == 401
    assert "expired" in res.json()["detail"].lower()


def test_9_authenticated_user_profile(client):
    """GET /api/v1/auth/me returns ID, username, email, and role without secrets."""
    reg = _register_user(client).json()
    token = _login(client, "alice_forensics", VALID_USER["password"]).json()["access_token"]

    res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    profile = res.json()
    assert profile["id"] == reg["id"]
    assert profile["username"] == "alice_forensics"
    assert profile["email"] == "alice.forensics@example.com"
    assert profile["role"] == "AUDITOR"
    assert "password_hash" not in profile


def test_10_unauthenticated_access_rejection(client):
    """Protected endpoints reject requests without a valid Bearer JWT."""
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/admin/users").status_code == 401
    assert (
        client.patch(
            "/api/v1/admin/users/1/role",
            json={"role": "INVESTIGATOR"},
        ).status_code
        == 401
    )


def test_11_role_assignment_restrictions(client):
    """Public registration rejects self-selected roles including ADMIN and INVESTIGATOR."""
    for attempted_role in ("ADMIN", "INVESTIGATOR", "KEY_CUSTODIAN", "AUDITOR"):
        res = client.post(
            "/api/v1/auth/register",
            json={
                "username": f"user_{attempted_role.lower()}",
                "email": f"{attempted_role.lower()}@example.com",
                "password": "StrongPassword!1",
                "role": attempted_role,
            },
        )
        assert res.status_code == 422, f"Expected 422 when sending role={attempted_role}"


def test_12_administrator_only_operations(client, admin_user: User, admin_headers: dict[str, str]):
    """Only ADMIN can list users, promote roles, and view role-change audit logs."""
    reg = _register_user(client).json()
    auditor_token = _login(client, "alice_forensics", VALID_USER["password"]).json()[
        "access_token"
    ]
    auditor_headers = {"Authorization": f"Bearer {auditor_token}"}

    # AUDITOR is blocked from admin endpoints (403 Forbidden).
    assert client.get("/api/v1/admin/users", headers=auditor_headers).status_code == 403
    assert (
        client.patch(
            f"/api/v1/admin/users/{reg['id']}/role",
            headers=auditor_headers,
            json={"role": "INVESTIGATOR"},
        ).status_code
        == 403
    )
    assert (
        client.get("/api/v1/admin/role-assignments", headers=auditor_headers).status_code
        == 403
    )

    # ADMIN can list users (no password hashes leaked).
    list_res = client.get("/api/v1/admin/users", headers=admin_headers)
    assert list_res.status_code == 200
    assert len(list_res.json()) == 2
    for u in list_res.json():
        assert "password_hash" not in u

    # ADMIN promotes AUDITOR -> INVESTIGATOR with an audit reason.
    promote_res = client.patch(
        f"/api/v1/admin/users/{reg['id']}/role",
        headers=admin_headers,
        json={"role": "INVESTIGATOR", "reason": "Assigned to Case #001"},
    )
    assert promote_res.status_code == 200
    assert promote_res.json()["role"] == "INVESTIGATOR"

    # Verify /me reflects the updated live DB role immediately.
    me_res = client.get("/api/v1/auth/me", headers=auditor_headers)
    assert me_res.status_code == 200
    assert me_res.json()["role"] == "INVESTIGATOR"

    # Verify audit trail recorded admin ID, username, previous/new roles, and timestamp.
    logs_res = client.get("/api/v1/admin/role-assignments", headers=admin_headers)
    assert logs_res.status_code == 200
    logs = logs_res.json()
    latest = logs[0]
    assert latest["user_id"] == reg["id"]
    assert latest["previous_role"] == "AUDITOR"
    assert latest["new_role"] == "INVESTIGATOR"
    assert latest["assigned_by_id"] == admin_user.id
    assert latest["assigned_by_username"] == admin_user.username
    assert latest["reason"] == "Assigned to Case #001"
    assert latest["created_at"] is not None

    # Last active ADMIN cannot accidentally demote themselves.
    self_demote = client.patch(
        f"/api/v1/admin/users/{admin_user.id}/role",
        headers=admin_headers,
        json={"role": "AUDITOR"},
    )
    assert self_demote.status_code == 400


def test_weak_password_rejected(client):
    """Weak passwords fail Pydantic validation cleanly."""
    res = client.post(
        "/api/v1/auth/register",
        json={
            "username": "weak_user",
            "email": "weak@example.com",
            "password": "password",
        },
    )
    assert res.status_code == 422


def test_enum_contains_four_required_roles():
    """Verify exactly the four specified BEAF-X RBAC roles exist."""
    assert {role.value for role in RoleEnum} == {
        "ADMIN",
        "INVESTIGATOR",
        "KEY_CUSTODIAN",
        "AUDITOR",
    }
