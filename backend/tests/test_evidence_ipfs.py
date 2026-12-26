"""Automated tests for BEAF-X Phase 3.5: IPFS Integration (mocked provider).

All tests use a fake in-memory `IPFSStorageProvider` so no Kubo daemon or
external network is required, and run against isolated in-memory SQLite +
temporary storage directories.
"""

import hashlib
from pathlib import Path
import tempfile

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

import app.api.v1.routes.evidence as evidence_route_module
from app.core.config import settings
from app.core.ipfs import (
    DisabledIPFSProvider,
    IPFSNotFoundError,
    IPFSSizeLimitError,
    IPFSStorageProvider,
    IPFSUnavailableError,
    IPFSUploadError,
    IPFSUploadResult,
    StorageStatus,
    get_ipfs_provider,
)
from app.core.security import create_access_token, hash_password
from app.db.base import Base
from app.models.evidence import Evidence
from app.models.role import Role, RoleEnum
from app.models.user import User

BACKEND_DIR = Path(__file__).resolve().parents[1]
SYNTHETIC_PDF = b"%PDF-1.7\nBEAF-X Phase 3.5 IPFS ciphertext test payload\n%%EOF\n"


class FakeIPFSProvider(IPFSStorageProvider):
    """In-memory fake provider simulating Kubo RPC behavior deterministically."""

    provider_name = "kubo"

    def __init__(self) -> None:
        self.store: dict[str, bytes] = {}
        self.pinned: set[str] = set()
        self.unpinned_calls: list[str] = []
        self.uploaded_filenames: list[str] = []
        self.available = True
        self.fail_upload: Exception | None = None
        self.fail_fetch: Exception | None = None
        self.fetch_calls = 0

    def is_available(self) -> bool:
        return self.available

    def add_ciphertext(self, file_path: Path, *, filename: str) -> IPFSUploadResult:
        if self.fail_upload is not None:
            raise self.fail_upload
        raw = file_path.read_bytes()
        cid = "bafybeig" + hashlib.sha256(raw).hexdigest()[:46]
        self.store[cid] = raw
        self.pinned.add(cid)
        self.uploaded_filenames.append(filename)
        return IPFSUploadResult(
            cid=cid,
            provider=self.provider_name,
            pinned=True,
            size=len(raw),
        )

    def fetch_ciphertext_to_path(
        self, cid: str, dest_path: Path, *, max_bytes: int
    ) -> int:
        self.fetch_calls += 1
        if self.fail_fetch is not None:
            raise self.fail_fetch
        if not self.available:
            raise IPFSUnavailableError("IPFS daemon unreachable.")
        if cid not in self.store:
            raise IPFSNotFoundError("CID not found.")
        data = self.store[cid]
        if len(data) > max_bytes:
            raise IPFSSizeLimitError("Retrieved ciphertext exceeds limit.")
        dest_path.write_bytes(data)
        return len(data)

    def pin(self, cid: str) -> bool:
        if cid in self.store:
            self.pinned.add(cid)
            return True
        return False

    def unpin(self, cid: str) -> bool:
        self.unpinned_calls.append(cid)
        self.pinned.discard(cid)
        return True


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
    inv1, inv1_h = _make_user(db_session, "ip_inv1", "ip_inv1@example.com", RoleEnum.INVESTIGATOR)
    inv2, inv2_h = _make_user(db_session, "ip_inv2", "ip_inv2@example.com", RoleEnum.INVESTIGATOR)
    inv3, inv3_h = _make_user(db_session, "ip_inv3", "ip_inv3@example.com", RoleEnum.INVESTIGATOR)
    cust, cust_h = _make_user(db_session, "ip_cust", "ip_cust@example.com", RoleEnum.KEY_CUSTODIAN)
    aud, aud_h = _make_user(db_session, "ip_aud", "ip_aud@example.com", RoleEnum.AUDITOR)
    return {
        "inv1": (inv1, inv1_h),
        "inv2": (inv2, inv2_h),
        "inv3": (inv3, inv3_h),
        "custodian": (cust, cust_h),
        "auditor": (aud, aud_h),
    }


@pytest.fixture()
def fake_ipfs(monkeypatch) -> FakeIPFSProvider:
    provider = FakeIPFSProvider()
    monkeypatch.setattr(settings, "ipfs_enabled", True)
    monkeypatch.setattr(settings, "ipfs_required", False)
    monkeypatch.setattr(evidence_route_module, "get_ipfs_provider", lambda: provider)
    return provider


def _create_case(client, headers, case_number="CASE-IPFS-001", title="IPFS Case"):
    res = client.post(
        "/api/v1/cases",
        headers=headers,
        json={"case_number": case_number, "title": title},
    )
    assert res.status_code == 201, res.text
    return res.json()


def _upload(client, headers, case_id: int, filename="evidence.pdf", content=SYNTHETIC_PDF, mime="application/pdf"):
    return client.post(
        f"/api/v1/cases/{case_id}/evidence",
        headers=headers,
        files={"file": (filename, content, mime)},
    )


def test_ipfs_disabled_mode_default(client, actors, isolated_encryption_env):
    """When IPFS_ENABLED=false, evidence stores locally with LOCAL_ONLY status."""
    assert isinstance(get_ipfs_provider(), DisabledIPFSProvider)
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    res = _upload(client, inv1_h, case["id"])
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["ipfs_cid"] is None
    assert body["storage_status"] == StorageStatus.LOCAL_ONLY.value
    assert body["ipfs_pinned"] is False
    assert body["is_encrypted"] is True

    dl = client.get(f"/api/v1/evidence/{body['id']}/download", headers=inv1_h)
    assert dl.status_code == 200
    assert dl.content == SYNTHETIC_PDF


def test_successful_ipfs_upload_stores_only_ciphertext_and_cid(
    client, actors, fake_ipfs: FakeIPFSProvider, db_session: Session, isolated_encryption_env
):
    """Upload pushes only encrypted .enc bytes with random filename and records CID."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    res = _upload(client, inv1_h, case["id"], filename="secret_case_doc.pdf")
    assert res.status_code == 201, res.text
    body = res.json()

    assert body["ipfs_cid"] is not None
    assert body["ipfs_provider"] == "kubo"
    assert body["storage_status"] == StorageStatus.IPFS_PINNED.value
    assert body["ipfs_pinned"] is True
    assert body["ipfs_uploaded_at"] is not None

    # Never leak sensitive internal fields or paths in response.
    for forbidden in ("encrypted_storage_path", "wrapped_dek", "encryption_nonce", "authentication_tag", "ipfs_last_error"):
        assert forbidden not in body

    # Uploaded blob is pure ciphertext, never plaintext or original filename.
    uploaded_name = fake_ipfs.uploaded_filenames[0]
    assert uploaded_name.endswith(".enc")
    assert "secret_case_doc" not in uploaded_name
    uploaded_bytes = fake_ipfs.store[body["ipfs_cid"]]
    assert uploaded_bytes != SYNTHETIC_PDF
    assert b"BEAF-X Phase 3.5 IPFS" not in uploaded_bytes

    # Local fallback copy is still retained.
    rec = db_session.scalars(select(Evidence).where(Evidence.id == body["id"])).one()
    assert (storage_dir / rec.encrypted_storage_path).is_file()


def test_optional_ipfs_upload_failure_falls_back_to_local(
    client, actors, fake_ipfs: FakeIPFSProvider, db_session: Session, isolated_encryption_env
):
    """With IPFS_REQUIRED=false, upload failure keeps local .enc and sets IPFS_FAILED."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    fake_ipfs.fail_upload = IPFSUploadError("connection refused")
    res = _upload(client, inv1_h, case["id"])
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["storage_status"] == StorageStatus.IPFS_FAILED.value
    assert body["ipfs_cid"] is None
    assert body["ipfs_pinned"] is False

    rec = db_session.scalars(select(Evidence).where(Evidence.id == body["id"])).one()
    assert (storage_dir / rec.encrypted_storage_path).is_file()
    assert rec.ipfs_last_error is not None

    # Download still works from local encrypted copy.
    dl = client.get(f"/api/v1/evidence/{body['id']}/download", headers=inv1_h)
    assert dl.status_code == 200
    assert dl.content == SYNTHETIC_PDF


def test_required_ipfs_upload_failure_aborts_registration(
    client, actors, fake_ipfs: FakeIPFSProvider, db_session: Session, isolated_encryption_env, monkeypatch
):
    """With IPFS_REQUIRED=true, upload failure returns 503 with zero DB row or local file."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    monkeypatch.setattr(settings, "ipfs_required", True)
    fake_ipfs.fail_upload = IPFSUnavailableError("Kubo offline")

    res = _upload(client, inv1_h, case["id"])
    assert res.status_code == 503
    assert db_session.scalars(select(Evidence)).all() == []
    assert list(storage_dir.glob("*.enc")) == []


def test_ipfs_retrieval_and_decryption_even_without_local_copy(
    client, actors, fake_ipfs: FakeIPFSProvider, db_session: Session, isolated_encryption_env
):
    """Download retrieves ciphertext from IPFS by CID, decrypts, and verifies SHA-256."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    body = _upload(client, inv1_h, case["id"]).json()
    rec = db_session.scalars(select(Evidence).where(Evidence.id == body["id"])).one()

    # Delete local copy to prove download truly fetched from IPFS by CID.
    (storage_dir / rec.encrypted_storage_path).unlink()

    dl = client.get(f"/api/v1/evidence/{body['id']}/download", headers=inv1_h)
    assert dl.status_code == 200
    assert dl.content == SYNTHETIC_PDF
    assert fake_ipfs.fetch_calls == 1


def test_ipfs_invalid_ciphertext_blocks_download_and_does_not_mask_tampering(
    client, actors, fake_ipfs: FakeIPFSProvider
):
    """Corrupted ciphertext returned from IPFS fails GCM authentication with 500."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    body = _upload(client, inv1_h, case["id"]).json()

    tampered = bytearray(fake_ipfs.store[body["ipfs_cid"]])
    tampered[0] ^= 0xFF
    fake_ipfs.store[body["ipfs_cid"]] = bytes(tampered)

    dl = client.get(f"/api/v1/evidence/{body['id']}/download", headers=inv1_h)
    assert dl.status_code == 500
    assert b"BEAF-X Phase 3.5 IPFS" not in dl.content


def test_ipfs_sha256_mismatch_blocks_delivery(
    client, actors, fake_ipfs: FakeIPFSProvider, db_session: Session
):
    """Valid GCM ciphertext with mismatched registered SHA-256 is blocked."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    body = _upload(client, inv1_h, case["id"]).json()

    rec = db_session.scalars(select(Evidence).where(Evidence.id == body["id"])).one()
    rec.sha256_hash = "f" * 64
    db_session.commit()

    dl = client.get(f"/api/v1/evidence/{body['id']}/download", headers=inv1_h)
    assert dl.status_code == 500
    assert "integrity" in dl.json()["detail"].lower()


def test_ipfs_unavailable_and_oversized_fetch_fall_back_to_local(
    client, actors, fake_ipfs: FakeIPFSProvider
):
    """When IPFS is down or returns oversized data, download falls back to local .enc."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    body = _upload(client, inv1_h, case["id"]).json()

    # Case 1: Kubo unreachable
    fake_ipfs.available = False
    dl1 = client.get(f"/api/v1/evidence/{body['id']}/download", headers=inv1_h)
    assert dl1.status_code == 200
    assert dl1.content == SYNTHETIC_PDF

    # Case 2: Oversized stream returned by IPFS provider
    fake_ipfs.available = True
    fake_ipfs.store[body["ipfs_cid"]] = b"X" * (len(SYNTHETIC_PDF) + 1024)
    dl2 = client.get(f"/api/v1/evidence/{body['id']}/download", headers=inv1_h)
    assert dl2.status_code == 200
    assert dl2.content == SYNTHETIC_PDF


def test_missing_cid_and_legacy_record_behavior(
    client, actors, fake_ipfs: FakeIPFSProvider, db_session: Session
):
    """Records without CID download locally; legacy unencrypted rows return 409."""
    inv1, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    body = _upload(client, inv1_h, case["id"]).json()

    rec = db_session.scalars(select(Evidence).where(Evidence.id == body["id"])).one()
    rec.ipfs_cid = None
    rec.storage_status = StorageStatus.LOCAL_ONLY.value
    db_session.commit()

    dl = client.get(f"/api/v1/evidence/{body['id']}/download", headers=inv1_h)
    assert dl.status_code == 200
    assert dl.content == SYNTHETIC_PDF

    # Legacy metadata-only record (pre-3.4)
    legacy = Evidence(
        evidence_number="EVD-LEGACY-0001",
        case_id=case["id"],
        original_filename="old.pdf",
        file_extension=".pdf",
        mime_type="application/pdf",
        file_size=123,
        sha256_hash="a" * 64,
        registered_by=inv1.id,
        status="REGISTERED",
    )
    db_session.add(legacy)
    db_session.commit()
    db_session.refresh(legacy)
    assert client.get(f"/api/v1/evidence/{legacy.id}/download", headers=inv1_h).status_code == 409


def test_sync_retry_endpoint_and_authorization(
    client, actors, admin_headers, fake_ipfs: FakeIPFSProvider
):
    """Retry/sync endpoint pushes IPFS_FAILED records and enforces RBAC + revocation."""
    _, inv1_h = actors["inv1"]
    inv2, inv2_h = actors["inv2"]
    _, inv3_h = actors["inv3"]
    case = _create_case(client, inv1_h)

    # First upload fails optionally -> IPFS_FAILED
    fake_ipfs.fail_upload = IPFSUploadError("temporary error")
    body = _upload(client, inv1_h, case["id"]).json()
    assert body["storage_status"] == StorageStatus.IPFS_FAILED.value

    # Unauthorized roles & unassigned investigator -> 403; unauth -> 401
    assert client.post(f"/api/v1/evidence/{body['id']}/ipfs/sync").status_code == 401
    for key in ("custodian", "auditor", "inv3"):
        _, headers = actors[key]
        assert client.post(f"/api/v1/evidence/{body['id']}/ipfs/sync", headers=headers).status_code == 403

    # Active assignee can sync when Kubo recovers
    assign = client.post(
        f"/api/v1/cases/{case['id']}/assignments",
        headers=admin_headers,
        json={"investigator_id": inv2.id},
    ).json()
    fake_ipfs.fail_upload = None
    sync = client.post(f"/api/v1/evidence/{body['id']}/ipfs/sync", headers=inv2_h)
    assert sync.status_code == 200
    assert sync.json()["storage_status"] == StorageStatus.IPFS_PINNED.value
    assert sync.json()["ipfs_cid"] is not None

    # Revoked assignee immediately loses access to sync and download
    client.patch(f"/api/v1/assignments/{assign['id']}/revoke", headers=admin_headers)
    assert client.post(f"/api/v1/evidence/{body['id']}/ipfs/sync", headers=inv2_h).status_code == 403
    assert client.get(f"/api/v1/evidence/{body['id']}/download", headers=inv2_h).status_code == 403


def test_db_failure_after_ipfs_upload_triggers_unpin_and_local_cleanup(
    client, actors, fake_ipfs: FakeIPFSProvider, db_session: Session, isolated_encryption_env, monkeypatch
):
    """DB commit failure after IPFS upload calls best-effort unpin and deletes local .enc."""
    _, storage_dir = isolated_encryption_env
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)

    def _boom():
        raise SQLAlchemyError("simulated commit failure")

    monkeypatch.setattr(db_session, "commit", _boom)

    res = _upload(client, inv1_h, case["id"])
    assert res.status_code == 500
    assert len(fake_ipfs.unpinned_calls) == 1
    assert fake_ipfs.pinned == set()
    assert list(storage_dir.glob("*.enc")) == []


def test_temporary_files_cleaned_up_after_download(client, actors, fake_ipfs: FakeIPFSProvider):
    """No lingering beafx_ipfs_*.enc or beafx_dec_*.tmp files remain after download."""
    _, inv1_h = actors["inv1"]
    case = _create_case(client, inv1_h)
    body = _upload(client, inv1_h, case["id"]).json()

    tmp_root = Path(tempfile.gettempdir())
    before_ipfs = set(tmp_root.glob("beafx_ipfs_*.enc"))
    before_dec = set(tmp_root.glob("beafx_dec_*.tmp"))

    dl = client.get(f"/api/v1/evidence/{body['id']}/download", headers=inv1_h)
    assert dl.status_code == 200
    assert dl.content == SYNTHETIC_PDF

    assert set(tmp_root.glob("beafx_ipfs_*.enc")) == before_ipfs
    assert set(tmp_root.glob("beafx_dec_*.tmp")) == before_dec


def test_alembic_migration_chain_to_0006():
    """Verify Alembic cleanly migrates 0001 -> 0002 -> 0003 -> 0004 -> 0005 -> 0006."""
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
            "ipfs_cid",
            "ipfs_provider",
            "storage_status",
            "ipfs_pinned",
            "ipfs_uploaded_at",
            "ipfs_last_error",
        }.issubset(cols)
        indexes = {idx["name"] for idx in insp.get_indexes("evidence")}
        assert "ix_evidence_ipfs_cid" in indexes
        assert "ix_evidence_storage_status" in indexes
    finally:
        engine.dispose()
