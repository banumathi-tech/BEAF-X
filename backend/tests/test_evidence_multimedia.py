"""Automated tests for BEAF-X Module 3.3 Multimedia Evidence Support Enhancement.

Uses small synthetic byte payloads with valid format headers only — never uses
real personal or sensitive evidence, and runs strictly against the isolated
in-memory SQLite test database.
"""

import hashlib
from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.config import settings
from app.core.evidence_validation import (
    EVIDENCE_FORMAT_SPECS,
    EvidenceCategory,
    ValidationStatus,
)
from app.core.security import create_access_token, hash_password
from app.db.base import Base
from app.models.role import Role, RoleEnum
from app.models.user import User

BACKEND_DIR = Path(__file__).resolve().parents[1]

# Synthetic header-valid payloads for each evidence category.
SYNTHETIC_PDF = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
SYNTHETIC_TXT = b"Synthetic forensic investigator field notes.\n"
SYNTHETIC_JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
SYNTHETIC_PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00"
SYNTHETIC_MP4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2mp41"
SYNTHETIC_WAV = b"RIFF$\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00data\x00\x00\x00\x00"
SYNTHETIC_ZIP = b"PK\x05\x06" + (b"\x00" * 18)  # Empty EOCD zip header (never extracted)
SYNTHETIC_E01 = b"EVF\x09\x0d\x0a\xff\x00\x01\x00\x00\x00\x00header-synthetic-e01"
SYNTHETIC_DD = b"\x55\xaa" + (b"\x11" * 126)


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
    inv1, inv1_h = _make_user(db_session, "mm_inv1", "mm_inv1@example.com", RoleEnum.INVESTIGATOR)
    inv2, inv2_h = _make_user(db_session, "mm_inv2", "mm_inv2@example.com", RoleEnum.INVESTIGATOR)
    inv3, inv3_h = _make_user(db_session, "mm_inv3", "mm_inv3@example.com", RoleEnum.INVESTIGATOR)
    cust, cust_h = _make_user(db_session, "mm_cust", "mm_cust@example.com", RoleEnum.KEY_CUSTODIAN)
    aud, aud_h = _make_user(db_session, "mm_aud", "mm_aud@example.com", RoleEnum.AUDITOR)
    return {
        "inv1": (inv1, inv1_h),
        "inv2": (inv2, inv2_h),
        "inv3": (inv3, inv3_h),
        "custodian": (cust, cust_h),
        "auditor": (aud, aud_h),
    }


def _create_case(client, headers, case_number="CASE-MM-001", title="Multimedia Case"):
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


@pytest.mark.parametrize(
    "filename,content,mime,expected_category,expected_format,expected_validation",
    [
        ("report.pdf", SYNTHETIC_PDF, "application/pdf", EvidenceCategory.DOCUMENTS.value, "PDF", ValidationStatus.SIGNATURE_VERIFIED.value),
        ("notes.txt", SYNTHETIC_TXT, "text/plain", EvidenceCategory.DOCUMENTS.value, "PLAIN_TEXT", ValidationStatus.TEXT_POLICY_VERIFIED.value),
        ("photo.jpg", SYNTHETIC_JPEG, "image/jpeg", EvidenceCategory.IMAGES.value, "JPEG", ValidationStatus.SIGNATURE_VERIFIED.value),
        ("screenshot.png", SYNTHETIC_PNG, "image/png", EvidenceCategory.IMAGES.value, "PNG", ValidationStatus.SIGNATURE_VERIFIED.value),
        ("cctv_clip.mp4", SYNTHETIC_MP4, "video/mp4", EvidenceCategory.VIDEOS.value, "MP4_ISOBMFF", ValidationStatus.SIGNATURE_VERIFIED.value),
        ("call_recording.wav", SYNTHETIC_WAV, "audio/wav", EvidenceCategory.AUDIO.value, "WAV", ValidationStatus.SIGNATURE_VERIFIED.value),
        ("bundle.zip", SYNTHETIC_ZIP, "application/zip", EvidenceCategory.ARCHIVES.value, "ZIP_ARCHIVE", ValidationStatus.SIGNATURE_VERIFIED.value),
        ("disk_image.e01", SYNTHETIC_E01, "application/octet-stream", EvidenceCategory.FORENSIC_SYSTEM.value, "EWF_E01", ValidationStatus.SIGNATURE_VERIFIED.value),
        ("raw_disk.dd", SYNTHETIC_DD, "application/octet-stream", EvidenceCategory.FORENSIC_SYSTEM.value, "RAW_DISK_IMAGE", ValidationStatus.NO_RELIABLE_SIGNATURE_POLICY.value),
    ],
)
def test_multimedia_categories_and_sha256(
    client,
    actors,
    filename,
    content,
    mime,
    expected_category,
    expected_format,
    expected_validation,
):
    """Tests 1-8 & 14: Register each category and verify metadata + exact SHA-256."""
    inv1, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h, case_number=f"CASE-{filename.replace('.', '-')}")

    res = _upload(client, inv1_h, case["id"], filename, content, mime)
    assert res.status_code == 201, res.text
    body = res.json()

    assert body["sha256_hash"] == hashlib.sha256(content).hexdigest()
    assert body["file_size"] == len(content)
    assert body["evidence_category"] == expected_category
    assert body["detected_format"] == expected_format
    assert body["validation_status"] == expected_validation
    assert body["registered_by"] == inv1.id
    assert body["status"] == "REGISTERED"


def test_required_extensions_are_configured():
    """Confirm every requested document, image, video, audio, archive, and forensic extension is registered."""
    required = {
        ".pdf", ".doc", ".docx", ".txt", ".xls", ".xlsx", ".csv", ".xml", ".json",
        ".jpg", ".jpeg", ".png", ".tiff", ".tif", ".bmp", ".webp",
        ".mp4", ".mov", ".avi", ".mkv", ".webm",
        ".mp3", ".wav", ".m4a", ".aac", ".flac",
        ".zip",
        ".e01", ".dd", ".raw", ".bin", ".dat", ".log",
    }
    assert required.issubset(set(EVIDENCE_FORMAT_SPECS.keys()))


def test_9_unsupported_extension_rejected(client, actors):
    """Unsupported extensions (.exe, .sh, .ps1) are rejected with 415."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    for fname, content, mime in (
        ("payload.exe", b"MZ\x90\x00", "application/octet-stream"),
        ("run.sh", b"#!/bin/sh\necho hi", "text/plain"),
        ("run.ps1", b"Write-Host 'hi'", "text/plain"),
    ):
        assert _upload(client, inv1_h, case["id"], fname, content, mime).status_code == 415


def test_10_mime_mismatch_and_magic_byte_spoofing_rejected(client, actors):
    """Reject extension/MIME mismatches, renamed EXE files, and spoofed magic bytes."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    # MIME mismatch
    assert _upload(client, inv1_h, case["id"], "clip.mp4", SYNTHETIC_MP4, "image/png").status_code == 415
    assert _upload(client, inv1_h, case["id"], "doc.pdf", SYNTHETIC_PDF, "audio/wav").status_code == 415

    # Renamed Windows PE executable disguised as allowed formats
    disguised_exe = b"MZ\x90\x00\x03\x00\x00\x00" + (b"\x00" * 64)
    assert _upload(client, inv1_h, case["id"], "fake.pdf", disguised_exe, "application/pdf").status_code == 415
    assert _upload(client, inv1_h, case["id"], "fake.png", disguised_exe, "image/png").status_code == 415
    assert _upload(client, inv1_h, case["id"], "fake.dd", disguised_exe, "application/octet-stream").status_code == 415
    assert _upload(client, inv1_h, case["id"], "fake.txt", disguised_exe, "text/plain").status_code == 415

    # Plain text falsely renamed as .mp4 or .jpg
    assert _upload(client, inv1_h, case["id"], "not_video.mp4", b"just text", "video/mp4").status_code == 415
    assert _upload(client, inv1_h, case["id"], "not_image.jpg", b"just text", "image/jpeg").status_code == 415


def test_11_12_13_empty_oversized_and_path_traversal(client, actors, monkeypatch):
    """Reject empty files (400), category-oversized files (413), and sanitize traversal names."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    # Empty file
    assert _upload(client, inv1_h, case["id"], "empty.wav", b"", "audio/wav").status_code == 400

    # Per-category limit: tighten IMAGES limit while keeping VIDEOS larger.
    monkeypatch.setattr(settings, "max_image_size_bytes", 512)
    monkeypatch.setattr(settings, "max_video_size_bytes", 4096)

    big_png = SYNTHETIC_PNG + (b"\x00" * 1024)
    assert _upload(client, inv1_h, case["id"], "big.png", big_png, "image/png").status_code == 413

    ok_mp4 = SYNTHETIC_MP4 + (b"\x00" * 1024)
    assert _upload(client, inv1_h, case["id"], "ok.mp4", ok_mp4, "video/mp4").status_code == 201

    # Path traversal sanitized to safe basename
    trav = _upload(
        client,
        inv1_h,
        case["id"],
        "../../etc/shadow_note.png",
        SYNTHETIC_PNG,
        "image/png",
    )
    assert trav.status_code == 201
    assert trav.json()["original_filename"] == "shadow_note.png"


def test_15_large_file_chunked_streaming(client, actors):
    """Verify multi-chunk upload (> 64 KiB chunk size) hashes identically across chunk boundaries."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h, case_number="CASE-STREAM-01")

    # ~320 KiB synthetic MP4 spanning 5+ 64 KiB streaming chunks.
    body_bytes = SYNTHETIC_MP4 + (b"BEAFX0123456789\n" * 20480)
    assert len(body_bytes) > 5 * 64 * 1024

    res = _upload(client, inv1_h, case["id"], "surveillance.mp4", body_bytes, "video/mp4")
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["file_size"] == len(body_bytes)
    assert body["sha256_hash"] == hashlib.sha256(body_bytes).hexdigest()
    assert body["evidence_category"] == EvidenceCategory.VIDEOS.value
    assert body["validation_status"] == ValidationStatus.SIGNATURE_VERIFIED.value


def test_16_17_18_auth_rbac_ownership_and_metadata_retrieval(client, actors, admin_headers):
    """Confirm RBAC, case assignment permissions, and metadata retrieval stay intact."""
    _, inv1_h = actors["inv1"]
    inv2, inv2_h = actors["inv2"]
    _, inv3_h = actors["inv3"]
    case = _create_case(client, inv1_h, case_number="CASE-MM-RBAC")

    # Unauthenticated -> 401
    assert (
        client.post(
            f"/api/v1/cases/{case['id']}/evidence",
            files={"file": ("a.pdf", SYNTHETIC_PDF, "application/pdf")},
        ).status_code
        == 401
    )

    # Creator registers PDF evidence
    created = _upload(client, inv1_h, case["id"], "affidavit.pdf", SYNTHETIC_PDF, "application/pdf")
    assert created.status_code == 201
    ev_id = created.json()["id"]

    # Assign inv2 -> allowed to upload and read
    assert (
        client.post(
            f"/api/v1/cases/{case['id']}/assignments",
            headers=admin_headers,
            json={"investigator_id": inv2.id},
        ).status_code
        == 201
    )
    assert _upload(client, inv2_h, case["id"], "photo.jpg", SYNTHETIC_JPEG, "image/jpeg").status_code == 201
    assert client.get(f"/api/v1/evidence/{ev_id}", headers=inv2_h).status_code == 200

    # Unassigned inv3, KEY_CUSTODIAN, AUDITOR -> 403
    for key in ("inv3", "custodian", "auditor"):
        _, headers = actors[key]
        assert _upload(client, headers, case["id"], "x.png", SYNTHETIC_PNG, "image/png").status_code == 403
        assert client.get(f"/api/v1/cases/{case['id']}/evidence", headers=headers).status_code == 403
        assert client.get(f"/api/v1/evidence/{ev_id}", headers=headers).status_code == 403

    # ADMIN reads metadata with new fields intact
    admin_detail = client.get(f"/api/v1/evidence/{ev_id}", headers=admin_headers)
    assert admin_detail.status_code == 200
    assert admin_detail.json()["evidence_category"] == "DOCUMENTS"
    assert admin_detail.json()["detected_format"] == "PDF"
    assert admin_detail.json()["validation_status"] == "SIGNATURE_VERIFIED"


def test_alembic_migration_chain_to_0004():
    """Verify Alembic migrates cleanly across 0001 -> 0002 -> 0003 -> 0004."""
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
            "evidence_category",
            "detected_format",
            "validation_status",
        }.issubset(cols)
        indexes = {idx["name"] for idx in insp.get_indexes("evidence")}
        assert "ix_evidence_evidence_category" in indexes
    finally:
        engine.dispose()
