"""SQLAlchemy 2.x ORM models for BEAF-X Phase 3.6.2 blockchain custody ledger.

Confirmed architecture (single-host permissioned PoA-style prototype — NOT BFT):
- 4 distinct validator identities with separate Ed25519 keypairs.
- Quorum: 3 out of 4 active validators endorsing the exact same block hash.
- SHA-256 hashing and Ed25519 digital signatures.
- Globally unique, monotonically increasing event sequence number.
- Strictly append-only `ledger_blocks`, `block_endorsements`, and `custody_events`.

Privacy rules:
- ONLY Ed25519 public keys and SHA-256 fingerprints are stored in PostgreSQL.
  Validator private keys are NEVER stored in the database.
- Plaintext evidence, filenames, AES keys, DEKs, wrapped DEKs, KEKs, passwords,
  and JWT tokens are NEVER stored in ledger tables.
"""

from __future__ import annotations

from datetime import datetime, timezone
import enum
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.case import Case
    from app.models.evidence import Evidence
    from app.models.user import User


class ValidatorStatus(str, enum.Enum):
    """Lifecycle states for a registered permissioned PoA validator identity."""

    ACTIVE = "ACTIVE"
    RETIRED = "RETIRED"


class BlockStatus(str, enum.Enum):
    """Block status persisted once quorum endorsements are satisfied."""

    COMMITTED = "COMMITTED"


class PendingBlockStatus(str, enum.Enum):
    """Staging lifecycle status while collecting 3-of-4 validator endorsements."""

    PENDING = "PENDING"
    COMMITTED = "COMMITTED"


class CustodyEventType(str, enum.Enum):
    """Allowed append-only chain-of-custody lifecycle event types."""

    EVIDENCE_REGISTERED = "EVIDENCE_REGISTERED"
    EVIDENCE_ENCRYPTED = "EVIDENCE_ENCRYPTED"
    IPFS_PINNED = "IPFS_PINNED"
    IPFS_SYNC_FAILED = "IPFS_SYNC_FAILED"
    EVIDENCE_ACCESSED = "EVIDENCE_ACCESSED"
    EVIDENCE_DOWNLOADED = "EVIDENCE_DOWNLOADED"
    EVIDENCE_INTEGRITY_VERIFIED = "EVIDENCE_INTEGRITY_VERIFIED"
    CASE_ASSIGNED = "CASE_ASSIGNED"
    CASE_REVOKED = "CASE_REVOKED"
    CUSTODY_NOTE_ADDED = "CUSTODY_NOTE_ADDED"


CUSTODY_EVENT_TYPES_SQL = ", ".join(f"'{item.value}'" for item in CustodyEventType)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class LedgerValidator(Base):
    """Registered PoA validator identity (public key ONLY — never private keys)."""

    __tablename__ = "ledger_validators"
    __table_args__ = (
        CheckConstraint(
            "status IN ('ACTIVE', 'RETIRED')",
            name="ck_ledger_validators_valid_status",
        ),
        CheckConstraint(
            "(status = 'ACTIVE' AND retired_at IS NULL) "
            "OR (status = 'RETIRED' AND retired_at IS NOT NULL)",
            name="ck_ledger_validators_retirement_consistency",
        ),
        CheckConstraint(
            "length(key_fingerprint) = 64",
            name="ck_ledger_validators_fingerprint_length",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    validator_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    # Raw 32-byte Ed25519 public key encoded as base64 (never a private key).
    public_key_b64: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    key_fingerprint: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=ValidatorStatus.ACTIVE.value, index=True
    )
    added_by: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    retired_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    added_by_user: Mapped[Optional["User"]] = relationship("User", foreign_keys=[added_by])
    proposed_blocks: Mapped[List["LedgerBlock"]] = relationship(
        "LedgerBlock", back_populates="proposer"
    )
    endorsements: Mapped[List["BlockEndorsement"]] = relationship(
        "BlockEndorsement", back_populates="validator"
    )


class LedgerBlock(Base):
    """Append-only PoA ledger block sealing one or more ordered custody events."""

    __tablename__ = "ledger_blocks"
    __table_args__ = (
        CheckConstraint("block_index >= 0", name="ck_ledger_blocks_non_negative_index"),
        CheckConstraint(
            "length(previous_block_hash) = 64",
            name="ck_ledger_blocks_prev_hash_length",
        ),
        CheckConstraint(
            "length(events_root_hash) = 64",
            name="ck_ledger_blocks_root_hash_length",
        ),
        CheckConstraint(
            "length(block_hash) = 64",
            name="ck_ledger_blocks_hash_length",
        ),
        CheckConstraint("quorum_required >= 1", name="ck_ledger_blocks_quorum_positive"),
        CheckConstraint(
            "endorsement_count >= 0",
            name="ck_ledger_blocks_endorsement_non_negative",
        ),
        CheckConstraint(
            "status IN ('COMMITTED')",
            name="ck_ledger_blocks_valid_status",
        ),
        CheckConstraint(
            "status != 'COMMITTED' OR endorsement_count >= quorum_required",
            name="ck_ledger_blocks_committed_requires_quorum",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    block_index: Mapped[int] = mapped_column(
        Integer, unique=True, nullable=False, index=True
    )
    previous_block_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    events_root_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    block_hash: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    proposer_validator_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("ledger_validators.validator_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    quorum_required: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    endorsement_count: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=BlockStatus.COMMITTED.value, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    proposer: Mapped["LedgerValidator"] = relationship(
        "LedgerValidator", back_populates="proposed_blocks"
    )
    endorsements: Mapped[List["BlockEndorsement"]] = relationship(
        "BlockEndorsement", back_populates="block"
    )
    events: Mapped[List["CustodyEvent"]] = relationship(
        "CustodyEvent", back_populates="block"
    )


class PendingLedgerBlock(Base):
    """Staging block collecting validator endorsements prior to immutable commit.

    Once `endorsement_count >= quorum_required` (verified directly from
    `pending_block_endorsements`), an immutable `LedgerBlock` and its
    `BlockEndorsement` rows are inserted atomically in the same transaction.
    `ledger_blocks` and `block_endorsements` remain strictly append-only forever.
    """

    __tablename__ = "pending_ledger_blocks"
    __table_args__ = (
        CheckConstraint(
            "block_index >= 0",
            name="ck_pending_ledger_blocks_non_negative_index",
        ),
        CheckConstraint(
            "length(previous_block_hash) = 64",
            name="ck_pending_ledger_blocks_prev_hash_length",
        ),
        CheckConstraint(
            "length(events_root_hash) = 64",
            name="ck_pending_ledger_blocks_root_hash_length",
        ),
        CheckConstraint(
            "length(block_hash) = 64",
            name="ck_pending_ledger_blocks_hash_length",
        ),
        CheckConstraint(
            "quorum_required >= 1",
            name="ck_pending_ledger_blocks_quorum_positive",
        ),
        CheckConstraint(
            "endorsement_count >= 0",
            name="ck_pending_ledger_blocks_endorsement_non_negative",
        ),
        CheckConstraint(
            "status IN ('PENDING', 'COMMITTED')",
            name="ck_pending_ledger_blocks_valid_status",
        ),
        CheckConstraint(
            "(status = 'PENDING' AND committed_block_id IS NULL AND committed_at IS NULL) "
            "OR (status = 'COMMITTED' AND committed_block_id IS NOT NULL "
            "AND committed_at IS NOT NULL AND endorsement_count >= quorum_required)",
            name="ck_pending_ledger_blocks_commit_consistency",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    block_index: Mapped[int] = mapped_column(
        Integer, unique=True, nullable=False, index=True
    )
    previous_block_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    events_root_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    block_hash: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    proposer_validator_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("ledger_validators.validator_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    quorum_required: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    endorsement_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=PendingBlockStatus.PENDING.value, index=True
    )
    committed_block_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("ledger_blocks.id", ondelete="RESTRICT"), nullable=True, unique=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    committed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    proposer: Mapped["LedgerValidator"] = relationship(
        "LedgerValidator", foreign_keys=[proposer_validator_id]
    )
    committed_block: Mapped[Optional["LedgerBlock"]] = relationship(
        "LedgerBlock", foreign_keys=[committed_block_id]
    )
    endorsements: Mapped[List["PendingBlockEndorsement"]] = relationship(
        "PendingBlockEndorsement", back_populates="pending_block"
    )


class PendingBlockEndorsement(Base):
    """Verified Ed25519 endorsement collected for a pending staging block."""

    __tablename__ = "pending_block_endorsements"
    __table_args__ = (
        UniqueConstraint(
            "pending_block_id",
            "validator_id",
            name="uq_pending_block_endorsements_block_validator",
        ),
        CheckConstraint(
            "length(block_hash) = 64",
            name="ck_pending_block_endorsements_hash_length",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    pending_block_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("pending_ledger_blocks.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    validator_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("ledger_validators.validator_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    block_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    signature_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    signed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    pending_block: Mapped["PendingLedgerBlock"] = relationship(
        "PendingLedgerBlock", back_populates="endorsements"
    )
    validator: Mapped["LedgerValidator"] = relationship(
        "LedgerValidator", foreign_keys=[validator_id]
    )


class BlockEndorsement(Base):
    """Append-only Ed25519 endorsement by a distinct validator for a block hash."""

    __tablename__ = "block_endorsements"
    __table_args__ = (
        UniqueConstraint(
            "block_id",
            "validator_id",
            name="uq_block_endorsements_block_validator",
        ),
        CheckConstraint(
            "length(block_hash) = 64",
            name="ck_block_endorsements_hash_length",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    block_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("ledger_blocks.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    validator_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("ledger_validators.validator_id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    block_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    # Base64-encoded 64-byte Ed25519 signature over the normalized block_hash.
    signature_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    signed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    block: Mapped["LedgerBlock"] = relationship(
        "LedgerBlock", back_populates="endorsements"
    )
    validator: Mapped["LedgerValidator"] = relationship(
        "LedgerValidator", back_populates="endorsements"
    )


class CustodyEvent(Base):
    """Strictly append-only hash-linked chain-of-custody ledger event.

    Contains privacy-minimal integrity metadata ONLY (no plaintext evidence,
    filenames, encryption keys, wrapped DEKs, passwords, or tokens).
    """

    __tablename__ = "custody_events"
    __table_args__ = (
        CheckConstraint(
            "sequence_number >= 1",
            name="ck_custody_events_positive_sequence",
        ),
        CheckConstraint(
            f"event_type IN ({CUSTODY_EVENT_TYPES_SQL})",
            name="ck_custody_events_valid_type",
        ),
        CheckConstraint(
            "evidence_sha256 IS NULL OR length(evidence_sha256) = 64",
            name="ck_custody_events_evidence_sha256_length",
        ),
        CheckConstraint(
            "length(previous_event_hash) = 64",
            name="ck_custody_events_prev_hash_length",
        ),
        CheckConstraint(
            "length(event_hash) = 64",
            name="ck_custody_events_hash_length",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sequence_number: Mapped[int] = mapped_column(
        BigInteger, unique=True, nullable=False, index=True
    )
    event_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    case_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("cases.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    evidence_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("evidence.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    block_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("ledger_blocks.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    actor_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ipfs_cid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    previous_event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    payload_canonical_json: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_note: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    case: Mapped["Case"] = relationship("Case", foreign_keys=[case_id])
    evidence: Mapped[Optional["Evidence"]] = relationship(
        "Evidence", foreign_keys=[evidence_id]
    )
    block: Mapped["LedgerBlock"] = relationship("LedgerBlock", back_populates="events")
    actor: Mapped["User"] = relationship("User", foreign_keys=[actor_id])


# Application/ORM-layer append-only enforcement (complemented by PostgreSQL
# triggers created in Alembic migration 20261226_0007).
def _reject_mutation(_mapper, _connection, target) -> None:
    raise ValueError(
        f"{target.__class__.__name__} records are append-only and cannot be modified or deleted."
    )


for _immutable_model in (LedgerBlock, BlockEndorsement, CustodyEvent):
    event.listen(_immutable_model, "before_update", _reject_mutation)
    event.listen(_immutable_model, "before_delete", _reject_mutation)
