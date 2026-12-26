"""Automated tests for BEAF-X Phase 3 - Module 3.3: Digital Evidence Registration."""

import hashlib
from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.core.security import create_access_token, hash_password
from app.db.base import Base
from app.models.evidence import Evidence
from app.models.role import Role, RoleEnum
from app.models.user import User

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _make_user(db_session: Session, username: str, email: str, role_enum: RoleEnum):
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
    token, _ = create_access_token(user_id=user.id, username=user.username, role=role.name)
    return user, {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def actors(db_session: Session, jwt_test_secret: str):
    inv1, inv1_h = _make_user(db_session, "ev_inv1", "ev_inv1@example.com", RoleEnum.INVESTIGATOR)
    inv2, inv2_h = _make_user(db_session, "ev_inv2", "ev_inv2@example.com", RoleEnum.INVESTIGATOR)
    inv3, inv3_h = _make_user(db_session, "ev_inv3", "ev_inv3@example.com", RoleEnum.INVESTIGATOR)
    cust, cust_h = _make_user(db_session, "ev_cust", "ev_cust@example.com", RoleEnum.KEY_CUSTODIAN)
    aud, aud_h = _make_user(db_session, "ev_aud", "ev_aud@example.com", RoleEnum.AUDITOR)
    return {
        "inv1": (inv1, inv1_h),
        "inv2": (inv2, inv2_h),
        "inv3": (inv3, inv3_h),
        "custodian": (cust, cust_h),
        "auditor": (aud, aud_h),
    }


def _create_case(client, headers, case_number="CASE-EV-001", title="Evidence Test Case"):
    res = client.post(
        "/api/v1/cases",
        headers=headers,
        json={"case_number": case_number, "title": title},
    )
    assert res.status_code == 201, res.text
    return res.json()


def _upload(client, headers, case_id: int, filename: str, content: bytes, mime: str, data=None):
    return client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers,
        files={"file": (filename, content, mime)},
        data=data or {},
    )


def test_1_2_3_successful_registration_sha256_and_unique_id(client, actors):
    """Authorized creator registers evidence; SHA-256 and evidence_number are server-generated."""
    inv1, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    payload_bytes = b"Forensic browser history export line 1\nline 2\n"
    expected_sha256 = hashlib.sha256(payload_bytes).hexdigest()

    r1 = _upload(client, inv1_h, case["id"], "history.txt", payload_bytes, "text/plain")
    r2 = _upload(client, inv1_h, case["id"], "history_copy.txt", payload_bytes, "text/plain")
    assert r1.status_code == 201, r1.text
    assert r2.status_code == 201, r2.text

    b1, b2 = r1.json(), r2.json()
    assert b1["sha256_hash"] == expected_sha256
    assert b1["file_size"] == len(payload_bytes)
    assert b1["original_filename"] == "history.txt"
    assert b1["file_extension"] == ".txt"
    assert b1["mime_type"] == "text/plain"
    assert b1["registered_by"] == inv1.id
    assert b1["registered_by_username"] == inv1.username
    assert b1["status"] == "REGISTERED"
    assert b1["evidence_number"].startswith("EVD-")
    assert b1["evidence_number"] != b2["evidence_number"]
    assert "path" not in b1 and "content" not in b1


def test_4_empty_file_rejected(client, actors):
    """Zero-byte file upload is rejected with 400 Bad Request."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    res = _upload(client, inv1_h, case["id"], "empty.txt", b"", "text/plain")
    assert res.status_code == 400


def test_5_unsupported_extension_and_mime_mismatch_rejected(client, actors):
    """Disallowed extensions (.exe, .py) and spoofed MIME mismatches are rejected with 415."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    exe = _upload(client, inv1_h, case["id"], "malware.exe", b"MZfake", "application/x-msdownload")
    assert exe.status_code == 415

    py_script = _upload(client, inv1_h, case["id"], "script.py", b"print(1)", "text/plain")
    assert py_script.status_code == 415

    mismatch = _upload(client, inv1_h, case["id"], "notes.txt", b"hello", "image/png")
    assert mismatch.status_code == 415


def test_6_oversized_file_rejected(client, actors, monkeypatch):
    """Uploads exceeding MAX_UPLOAD_SIZE_BYTES fail with 413 during streaming read."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    monkeypatch.setattr(settings, "max_upload_size_bytes", 1024)
    oversized = b"A" * 2048
    res = _upload(client, inv1_h, case["id"], "big.log", oversized, "text/plain")
    assert res.status_code == 413


def test_7_unauthenticated_returns_401(client):
    """Unauthenticated requests receive 401 on all evidence endpoints."""
    assert (
        client.post(
            "/api/v1/cases/1/evidence",
            files={"file": ("a.txt", b"hi", "text/plain")},
        ).status_code
        == 401
    )
    assert client.get("/api/v1/cases/1/evidence").status_code == 401
    assert client.get("/api/v1/evidence/1").status_code == 401


def test_8_9_10_11_14_16_access_matrix_and_metadata_retrieval(
    client, actors, admin_headers
):
    """Verify creator, assigned investigator, unassigned investigator, and ADMIN access rules."""
    inv1, inv1_h = actors["inv1"]
    inv2, inv2_h = actors["inv2"]
    _, inv3_h = actors["inv3"]

    case = _create_case(client, inv1_h, case_number="CASE-EV-MATRIX")

    # Assign inv2 to inv1's case.
    assign = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv2.id},
    )
    assert assign.status_code == 201

    # 9. Creator registers evidence.
    e1 = _upload(client, inv1_h, case["id"], "creator.log", b"log-1", "text/plain")
    assert e1.status_code == 201
    e1_id = e1.json()["id"]

    # 10. Assigned investigator registers evidence.
    e2 = _upload(client, inv2_h, case["id"], "assigned.json", b'{"k":"v"}', "application/json")
    assert e2.status_code == 201
    assert e2.json()["registered_by"] == inv2.id

    # 11 & 14. Unassigned inv3 receives 403 on register, list, and detail.
    assert _upload(client, inv3_h, case["id"], "unauth.txt", b"nope", "text/plain").status_code == 403
    assert client.get(f"/api/v1/cases/{case['id']}/evidence", headers=inv3_h).status_code == 403
    assert client.get(f"/api/v1/evidence/{e1_id}", headers=inv3_h).status_code == 403

    # 8. ADMIN can view evidence list and single metadata record across cases,
    #    but does not register evidence under separation of duties.
    admin_list = client.get(f"/api/v1/cases/{case['id']}/evidence", headers=admin_headers)
    assert admin_list.status_code == 200
    assert len(admin_list.json()) == 2
    assert client.get(f"/api/v1/evidence/{e1_id}", headers=admin_headers).status_code == 200
    assert _upload(client, admin_headers, case["id"], "adm.txt", b"x", "text/plain").status_code == 403

    # 16. Creator and assigned inv2 can list and fetch individual evidence metadata.
    assert len(client.get(f"/api/v1/cases/{case['id']}/evidence", headers=inv1_h).json()) == 2
    assert client.get(f"/api/v1/evidence/{e1_id}", headers=inv2_h).status_code == 200
    assert client.get("/api/v1/evidence/99999", headers=admin_headers).status_code == 404


def test_12_13_custodian_and_auditor_cannot_register_or_read(client, actors):
    """KEY_CUSTODIAN and AUDITOR receive 403 on evidence registration and reads."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    ev = _upload(client, inv1_h, case["id"], "note.txt", b"evidence", "text/plain").json()

    for key in ("custodian", "auditor"):
        _, headers = actors[key]
        assert _upload(client, headers, case["id"], "x.txt", b"bad", "text/plain").status_code == 403
        assert client.get(f"/api/v1/cases/{case['id']}/evidence", headers=headers).status_code == 403
        assert client.get(f"/api/v1/evidence/{ev['id']}", headers=headers).status_code == 403


def test_15_server_controlled_fields_rejected(client, actors):
    """Client attempts to supply registered_by, sha256_hash, or evidence_number fail with 422."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    for extra_key, extra_val in (
        ("registered_by", "999"),
        ("sha256_hash", "0" * 64),
        ("evidence_number", "EVD-FAKE-0001"),
        ("status", "TAMPERED"),
    ):
        res = _upload(
            client,
            inv1_h,
            case["id"],
            "file.txt",
            b"legit bytes",
            "text/plain",
            data={extra_key: extra_val},
        )
        assert res.status_code == 422, f"Expected 422 when sending {extra_key}"


def test_filename_path_traversal_sanitized(client, actors):
    """Directory components are stripped from client filenames before storage."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    res = _upload(
        client,
        inv1_h,
        case["id"],
        r"..\..\Windows\System32\evil_note.txt",
        b"safe test content",
        "text/plain",
    )
    assert res.status_code == 201
    assert res.json()["original_filename"] == "evil_note.txt"
    assert "\\" not in res.json()["original_filename"]
    assert ".." not in res.json()["original_filename"]


def test_17_no_plaintext_file_permanently_retained(client, actors, db_session: Session):
    """Verify uploaded bytes are not stored in the DB or written into the backend folder."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    sentinel = b"UNIQUE_SENTINEL_PLAINTEXT_TOKEN_BEAFX_9f8e7d6c"
    res = _upload(client, inv1_h, case["id"], "secret_notes.txt", sentinel, "text/plain")
    assert res.status_code == 201
    ev_id = res.json()["id"]

    # DB record stores hash/metadata only, never the sentinel bytes.
    record = db_session.scalars(select(Evidence).where(Evidence.id == ev_id)).one()
    assert record.sha256_hash == hashlib.sha256(sentinel).hexdigest()
    assert not hasattr(record, "file_content")
    assert not hasattr(record, "storage_path")

    # Confirm no uploaded file matching the filename was created in backend/.
    matches = list(BACKEND_DIR.rglob("secret_notes.txt"))
    assert matches == []


def test_alembic_migration_chain_to_0003():
    """Verify Alembic migrates cleanly across 0001 -> 0002 -> 0003."""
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
            command.upgrade(alembic_cfg, "20261226_0003")
            connection.commit()

        insp = inspect(engine)
        assert {
            "roles",
            "users",
            "role_assignment_logs",
            "cases",
            "case_assignments",
            "evidence",
        }.issubset(set(insp.get_table_names()))
        cols = {col["name"] for col in insp.get_columns("evidence")}
        assert cols == {
            "id",
            "evidence_number",
            "case_id",
            "original_filename",
            "file_extension",
            "mime_type",
            "file_size",
            "sha256_hash",
            "registered_by",
            "registered_at",
            "status",
        }
    finally:
        engine.dispose()
