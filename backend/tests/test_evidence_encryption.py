"""Automated tests for BEAF-X Phase 3.4: AES-256-GCM Encryption & Secure Storage."""

import base64
import hashlib
import os
from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.core.crypto import (
    DecryptionError,
    IntegrityVerificationError,
    b64_decode,
    b64_encode,
    decrypt_evidence_to_tempfile,
    generate_dek,
    unwrap_dek,
    wrap_dek,
)
from app.core.security import create_access_token, hash_password
from app.db.base import Base
from app.models.evidence import Evidence
from app.models.role import Role, RoleEnum
from app.models.user import User

BACKEND_DIR = Path(__file__).resolve().parents[1]
SYNTHETIC_PDF = b"%PDF-1.7\nBEAF-X forensic encryption round-trip payload\n%%EOF\n"
SYNTHETIC_MP4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2mp41" + (b"FRAME!" * 20000)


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
    inv1, inv1_h = _make_user(db_session, "enc_inv1", "enc_inv1@example.com", RoleEnum.INVESTIGATOR)
    inv2, inv2_h = _make_user(db_session, "enc_inv2", "enc_inv2@example.com", RoleEnum.INVESTIGATOR)
    inv3, inv3_h = _make_user(db_session, "enc_inv3", "enc_inv3@example.com", RoleEnum.INVESTIGATOR)
    cust, cust_h = _make_user(db_session, "enc_cust", "enc_cust@example.com", RoleEnum.KEY_CUSTODIAN)
    aud, aud_h = _make_user(db_session, "enc_aud", "enc_aud@example.com", RoleEnum.AUDITOR)
    return {
        "inv1": (inv1, inv1_h),
        "inv2": (inv2, inv2_h),
        "inv3": (inv3, inv3_h),
        "custodian": (cust, cust_h),
        "auditor": (aud, aud_h),
    }


def _create_case(client, headers, case_number="CASE-ENC-001", title="Encryption Case"):
    res = client.post(
        "/api/v1/cases",
        headers=headers,
        json={"case_number": case_number, "title": title},
    )
    assert res.status_code == 201, res.text
    return res.json()


def _upload(client, headers, case_id: int, filename: str, content: bytes, mime: str):
    return client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers,
        files={"file": (filename, content, mime)},
    )


def test_1_and_7_encryption_decryption_round_trip_and_sha256(
    client, actors, db_session: Session, isolated_encryption_env
):
    """Upload encrypts bytes; download decrypts, verifies SHA-256, and returns exact bytes."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    res = _upload(client, inv1_h, case["id"], "report.pdf", SYNTHETIC_PDF, "application/pdf")
    assert res.status_code == 201, res.text
    body = res.json()
    ev_id = body["id"]

    # Safe metadata returned; secrets & paths never exposed in API response.
    assert body["is_encrypted"] is True
    assert body["encryption_algorithm"] == "AES-256-GCM"
    assert body["key_version"] == "v1"
    assert body["ciphertext_size"] == len(SYNTHETIC_PDF)
    for forbidden in (
        "encrypted_storage_path",
        "wrapped_dek",
        "dek_wrapping_nonce",
        "encryption_nonce",
        "authentication_tag",
    ):
        assert forbidden not in body

    # Authorized download returns exact original bytes + headers.
    dl = client.get(f"/api/v1/evidence/{ev_id}/download", headers=inv1_h)
    assert dl.status_code == 200
    assert dl.content == SYNTHETIC_PDF
    assert hashlib.sha256(dl.content).hexdigest() == body["sha256_hash"]
    assert dl.headers["content-type"].startswith("application/pdf")
    assert "report.pdf" in dl.headers.get("content-disposition", "")
    assert dl.headers.get("x-content-type-options") == "nosniff"
    assert dl.headers.get("cache-control") == "no-store"

    # Ciphertext file exists with unpredictable filename inside private storage.
    record = db_session.scalars(select(Evidence).where(Evidence.id == ev_id)).one()
    enc_path = storage_dir / record.encrypted_storage_path
    assert enc_path.is_file()
    assert "report.pdf" not in record.encrypted_storage_path


def test_2_and_3_unique_deks_and_ciphertext_differs_from_plaintext(
    client, actors, db_session: Session, isolated_encryption_env
):
    """Identical uploads get different DEKs, nonces, wrapped DEKs, and ciphertext bytes."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    r1 = _upload(client, inv1_h, case["id"], "copy1.pdf", SYNTHETIC_PDF, "application/pdf").json()
    r2 = _upload(client, inv1_h, case["id"], "copy2.pdf", SYNTHETIC_PDF, "application/pdf").json()

    rec1 = db_session.scalars(select(Evidence).where(Evidence.id == r1["id"])).one()
    rec2 = db_session.scalars(select(Evidence).where(Evidence.id == r2["id"])).one()

    assert rec1.wrapped_dek != rec2.wrapped_dek
    assert rec1.encryption_nonce != rec2.encryption_nonce
    assert rec1.dek_wrapping_nonce != rec2.dek_wrapping_nonce
    assert rec1.encrypted_storage_path != rec2.encrypted_storage_path

    ct1 = (storage_dir / rec1.encrypted_storage_path).read_bytes()
    ct2 = (storage_dir / rec2.encrypted_storage_path).read_bytes()
    assert ct1 != SYNTHETIC_PDF
    assert ct1 != ct2
    assert b"BEAF-X forensic encryption" not in ct1


def test_large_multimedia_streaming_encryption_round_trip(client, actors):
    """Multi-chunk MP4 (> 64 KiB) encrypts and decrypts cleanly with identical SHA-256."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h, case_number="CASE-ENC-MP4")

    res = _upload(client, inv1_h, case["id"], "clip.mp4", SYNTHETIC_MP4, "video/mp4")
    assert res.status_code == 201, res.text
    ev_id = res.json()["id"]

    dl = client.get(f"/api/v1/evidence/{ev_id}/download", headers=inv1_h)
    assert dl.status_code == 200
    assert dl.content == SYNTHETIC_MP4
    assert hashlib.sha256(dl.content).hexdigest() == res.json()["sha256_hash"]


def test_4_incorrect_authentication_tag_rejected(
    client, actors, db_session: Session, isolated_encryption_env
):
    """Corrupting the stored GCM authentication tag blocks decryption and download."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    ev_id = _upload(client, inv1_h, case["id"], "a.pdf", SYNTHETIC_PDF, "application/pdf").json()["id"]

    rec = db_session.scalars(select(Evidence).where(Evidence.id == ev_id)).one()
    tag_bytes = bytearray(b64_decode(rec.authentication_tag))
    tag_bytes[0] ^= 0xFF
    rec.authentication_tag = b64_encode(bytes(tag_bytes))
    db_session.commit()

    dl = client.get(f"/api/v1/evidence/{ev_id}/download", headers=inv1_h)
    assert dl.status_code == 500
    assert b"BEAF-X forensic encryption" not in dl.content


def test_5_incorrect_kek_cannot_unwrap_dek(client, actors, db_session: Session, monkeypatch):
    """A different 256-bit KEK fails to unwrap the DEK and blocks download."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    ev_id = _upload(client, inv1_h, case["id"], "a.pdf", SYNTHETIC_PDF, "application/pdf").json()["id"]

    rec = db_session.scalars(select(Evidence).where(Evidence.id == ev_id)).one()
    wrong_kek = os.urandom(32)
    with pytest.raises(DecryptionError):
        unwrap_dek(rec.wrapped_dek, rec.dek_wrapping_nonce, wrong_kek, key_version=rec.key_version)

    # Also verify via HTTP endpoint
    monkeypatch.setattr(settings, "master_kek_base64", base64.b64encode(wrong_kek).decode("ascii"))
    dl = client.get(f"/api/v1/evidence/{ev_id}/download", headers=inv1_h)
    assert dl.status_code == 500
    assert b"BEAF-X forensic encryption" not in dl.content


def test_6_modified_ciphertext_fails_authentication(
    client, actors, db_session: Session, isolated_encryption_env
):
    """Flipping a single byte in the ciphertext file fails AES-256-GCM authentication."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    ev_id = _upload(client, inv1_h, case["id"], "a.pdf", SYNTHETIC_PDF, "application/pdf").json()["id"]

    rec = db_session.scalars(select(Evidence).where(Evidence.id == ev_id)).one()
    enc_path = storage_dir / rec.encrypted_storage_path
    data = bytearray(enc_path.read_bytes())
    data[0] ^= 0x01
    enc_path.write_bytes(bytes(data))

    dl = client.get(f"/api/v1/evidence/{ev_id}/download", headers=inv1_h)
    assert dl.status_code == 500
    assert b"BEAF-X forensic encryption" not in dl.content


def test_8_hash_mismatch_prevents_file_delivery(
    client, actors, db_session: Session, isolated_encryption_env
):
    """Even if ciphertext and GCM tag are valid, a SHA-256 mismatch blocks delivery."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    ev_id = _upload(client, inv1_h, case["id"], "a.pdf", SYNTHETIC_PDF, "application/pdf").json()["id"]

    rec = db_session.scalars(select(Evidence).where(Evidence.id == ev_id)).one()
    rec.sha256_hash = "0" * 64
    db_session.commit()

    kek = settings.get_master_kek_bytes()
    with pytest.raises(IntegrityVerificationError):
        decrypt_evidence_to_tempfile(
            storage_dir=storage_dir,
            relative_filename=rec.encrypted_storage_path,
            encryption_nonce_b64=rec.encryption_nonce,
            authentication_tag_b64=rec.authentication_tag,
            wrapped_dek_b64=rec.wrapped_dek,
            dek_wrapping_nonce_b64=rec.dek_wrapping_nonce,
            key_version=rec.key_version,
            expected_sha256=rec.sha256_hash,
            kek=kek,
        )

    dl = client.get(f"/api/v1/evidence/{ev_id}/download", headers=inv1_h)
    assert dl.status_code == 500
    assert "integrity" in dl.json()["detail"].lower()
    assert b"BEAF-X forensic encryption" not in dl.content


def test_9_10_11_download_authorization_and_revocation(client, actors, admin_headers):
    """Verify download RBAC: ADMIN/creator/active assignee allowed; others & revoked denied."""
    _, inv1_h = actors["inv1"]
    inv2, inv2_h = actors["inv2"]
    _, inv3_h = actors["inv3"]
    case = _create_case(client, inv1_h, case_number="CASE-ENC-RBAC")
    ev_id = _upload(client, inv1_h, case["id"], "doc.pdf", SYNTHETIC_PDF, "application/pdf").json()["id"]

    # Unauthenticated -> 401
    assert client.get(f"/api/v1/evidence/{ev_id}/download").status_code == 401

    # KEY_CUSTODIAN, AUDITOR, and unassigned INVESTIGATOR -> 403
    for key in ("custodian", "auditor", "inv3"):
        _, headers = actors[key]
        assert client.get(f"/api/v1/evidence/{ev_id}/download", headers=headers).status_code == 403

    # ADMIN can download verified plaintext
    adm_dl = client.get(f"/api/v1/evidence/{ev_id}/download", headers=admin_headers)
    assert adm_dl.status_code == 200
    assert adm_dl.content == SYNTHETIC_PDF

    # Assign inv2 -> allowed to download
    assignment = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv2.id},
    ).json()
    assert client.get(f"/api/v1/evidence/{ev_id}/download", headers=inv2_h).status_code == 200

    # Revoke inv2 -> immediately loses download access (403)
    assert (
        client.patch(
            f"/api/v1/assignments/{assignment['id']}/revoke", headers=admin_headers
        ).status_code
        == 200
    )
    assert client.get(f"/api/v1/evidence/{ev_id}/download", headers=inv2_h).status_code == 403


def test_13_missing_or_invalid_kek_returns_safe_503(
    client, actors, monkeypatch, isolated_encryption_env
):
    """Missing or invalid KEK fails safely with 503 and leaks no secret material."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    monkeypatch.setattr(settings, "master_kek_base64", None)
    r_missing = _upload(client, inv1_h, case["id"], "a.pdf", SYNTHETIC_PDF, "application/pdf")
    assert r_missing.status_code == 503

    bad_value = "NOT_VALID_BASE64_KEY_12345"
    monkeypatch.setattr(settings, "master_kek_base64", bad_value)
    r_invalid = _upload(client, inv1_h, case["id"], "a.pdf", SYNTHETIC_PDF, "application/pdf")
    assert r_invalid.status_code == 503
    assert bad_value not in r_invalid.text

    # No ciphertext file created when KEK validation fails.
    assert not storage_dir.exists() or list(storage_dir.iterdir()) == []


def test_14_failed_upload_leaves_no_orphan_file_or_db_record(
    client, actors, db_session: Session, isolated_encryption_env, monkeypatch
):
    """Validation failures and DB commit failures clean up ciphertext and roll back DB."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    # 1. Header/signature failure cleans up partial ciphertext.
    bad = _upload(client, inv1_h, case["id"], "fake.pdf", b"not a pdf at all", "application/pdf")
    assert bad.status_code == 415
    assert list(storage_dir.glob("*.enc")) == []
    assert db_session.scalars(select(Evidence)).all() == []

    # 2. Oversized failure mid-stream cleans up partial ciphertext.
    monkeypatch.setattr(settings, "max_document_size_bytes", 1024)
    big_pdf = SYNTHETIC_PDF + (b"X" * 4096)
    too_big = _upload(client, inv1_h, case["id"], "big.pdf", big_pdf, "application/pdf")
    assert too_big.status_code == 413
    assert list(storage_dir.glob("*.enc")) == []
    assert db_session.scalars(select(Evidence)).all() == []

    # 3. DB commit failure rolls back and deletes finalized ciphertext.
    monkeypatch.setattr(settings, "max_document_size_bytes", 25 * 1024 * 1024)

    def _boom():
        raise SQLAlchemyError("simulated commit failure")

    monkeypatch.setattr(db_session, "commit", _boom)
    fail_db = _upload(client, inv1_h, case["id"], "ok.pdf", SYNTHETIC_PDF, "application/pdf")
    assert fail_db.status_code == 500
    assert list(storage_dir.glob("*.enc")) == []


def test_dek_wrapping_binds_key_version_aad():
    """Wrapped DEK cannot be unwrapped if key_version AAD is changed."""
    kek = os.urandom(32)
    dek = generate_dek()
    wrapped, nonce = wrap_dek(dek, kek, key_version="v1")
    assert unwrap_dek(wrapped, nonce, kek, key_version="v1") == dek
    with pytest.raises(DecryptionError):
        unwrap_dek(wrapped, nonce, kek, key_version="v2")


def test_alembic_migration_chain_to_0005():
    """Verify Alembic cleanly migrates 0001 -> 0002 -> 0003 -> 0004 -> 0005."""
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
        cols = {col["name"] for col in insp.get_columns("evidence")}
        assert {
            "encryption_algorithm",
            "encryption_nonce",
            "authentication_tag",
            "wrapped_dek",
            "dek_wrapping_nonce",
            "key_version",
            "encrypted_storage_path",
            "ciphertext_size",
        }.issubset(cols)
        indexes = {idx["name"] for idx in insp.get_indexes("evidence")}
        assert "uq_evidence_encrypted_storage_path" in indexes
    finally:
        engine.dispose()
