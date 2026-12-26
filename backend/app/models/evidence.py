"""Evidence ORM model for BEAF-X digital evidence registration (Module 3.3).

Stores evidence registration metadata and the server-computed SHA-256 hash.
Uploaded plaintext file bytes are NOT stored permanently in this module;
encrypted content storage and IPFS pinning belong to a later module.
"""

from __future__ import annotations

from datetime import datetime, timezone
import enum
from typing import TYPE_CHECKING, Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.case import Case
    from app.models.user import User


class EvidenceStatus(str, enum.Enum):
    """Initial registration status for digital evidence records."""

    REGISTERED = "REGISTERED"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Evidence(Base):
    """Digital evidence metadata record linked to a case and submitting user."""

    __tablename__ = "evidence"
    __table_args__ = (
        CheckConstraint("file_size > 0", name="ck_evidence_positive_size"),
        CheckConstraint("length(sha256_hash) = 64", name="ck_evidence_sha256_length"),
        CheckConstraint("status IN ('REGISTERED')", name="ck_evidence_valid_status"),
        CheckConstraint(
            "ciphertext_size IS NULL OR ciphertext_size > 0",
            name="ck_evidence_positive_ciphertext_size",
        ),
        CheckConstraint(
            "encryption_algorithm IS NULL OR encryption_algorithm = 'AES-256-GCM'",
            name="ck_evidence_valid_encryption_algorithm",
        ),
        UniqueConstraint(
            "encrypted_storage_path",
            name="uq_evidence_encrypted_storage_path",
        ),
        CheckConstraint(
            "storage_status IS NULL OR storage_status IN ('LOCAL_ONLY', 'IPFS_PINNED', 'IPFS_FAILED')",
            name="ck_evidence_valid_storage_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_number: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    case_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("cases.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_extension: Mapped[str] = mapped_column(String(32), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(128), nullable=False)
    file_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    registered_by: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=EvidenceStatus.REGISTERED.value, index=True
    )
    # Additive multimedia validation metadata (nullable for backward compatibility).
    evidence_category: Mapped[Optional[str]] = mapped_column(
        String(32), nullable=True, index=True
    )
    detected_format: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    validation_status: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    # Phase 3.4: AES-256-GCM envelope encryption metadata (nullable for legacy rows).
    # Plaintext DEKs and the master KEK are NEVER stored in the database.
    encryption_algorithm: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    encryption_nonce: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    authentication_tag: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    wrapped_dek: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    dek_wrapping_nonce: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    key_version: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    # Relative unpredictable filename inside ENCRYPTED_STORAGE_DIR (never absolute path).
    encrypted_storage_path: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True
    )
    ciphertext_size: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)

    # Phase 3.5: IPFS ciphertext storage metadata (nullable for backward compatibility).
    # Only AES-256-GCM ciphertext (.enc) is ever uploaded; CID alone does not guarantee availability.
    ipfs_cid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    ipfs_provider: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    storage_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    ipfs_pinned: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    ipfs_uploaded_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    ipfs_last_error: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    case: Mapped["Case"] = relationship("Case", foreign_keys=[case_id])
    registrar: Mapped["User"] = relationship("User", foreign_keys=[registered_by])
