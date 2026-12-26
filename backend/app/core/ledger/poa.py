"""Simplified Proof-of-Authority (PoA)-style 3-of-4 consensus engine (Phase 3.6.3).

Honest architectural notes:
- Single-host permissioned PoA-style prototype with 4 distinct validator
  identities and a required quorum of 3 out of 4 active validators.
- NOT a fully distributed Byzantine Fault Tolerant (BFT) protocol and NOT
  physically independent validator machines.
- Uses staging tables (`pending_ledger_blocks` / `pending_block_endorsements`)
  so blocks remain PENDING until 3 distinct ACTIVE validators sign the exact
  same block hash, at which point an immutable `COMMITTED` `LedgerBlock` and its
  `BlockEndorsement` rows are inserted atomically in one transaction.
- The proposer is NEVER automatically counted as an endorsement.
"""

from collections.abc import Sequence
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.core.ledger.canonical import (
    DEFAULT_POA_QUORUM,
    DEFAULT_POA_VALIDATOR_COUNT,
    GENESIS_PREVIOUS_HASH,
    canonical_json_bytes,
    compute_events_root_hash,
    sha256_hex,
    validate_sha256_hex,
)
from app.core.ledger.keystore import validate_validator_id
from app.core.ledger.signing import (
    LedgerSigningError,
    load_ed25519_public_key_b64,
    public_key_fingerprint,
    verify_hash,
)
from app.models.custody import (
    BlockEndorsement,
    BlockStatus,
    LedgerBlock,
    LedgerValidator,
    PendingBlockEndorsement,
    PendingBlockStatus,
    PendingLedgerBlock,
    ValidatorStatus,
)


class LedgerError(RuntimeError):
    """Base error for sanitized PoA ledger validation and consensus failures."""


class LedgerConflictError(LedgerError):
    """Raised on duplicate validators, duplicate endorsements, or state conflicts."""


class LedgerNotFoundError(LedgerError):
    """Raised when a validator or block does not exist."""


class LedgerValidationError(LedgerError):
    """Raised on invalid keys, bad signatures, inactive validators, or mismatched hashes."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def build_block_payload(
    *,
    block_index: int,
    previous_block_hash: str,
    events_root_hash: str,
    proposer_validator_id: str,
    created_at: datetime,
) -> dict[str, object]:
    """Build the deterministic canonical payload hashed for a PoA ledger block."""
    return {
        "block_index": int(block_index),
        "previous_block_hash": validate_sha256_hex(previous_block_hash),
        "events_root_hash": validate_sha256_hex(events_root_hash),
        "proposer_validator_id": proposer_validator_id.strip(),
        "created_at": _ensure_utc(created_at),
    }


def compute_block_hash(
    *,
    block_index: int,
    previous_block_hash: str,
    events_root_hash: str,
    proposer_validator_id: str,
    created_at: datetime,
) -> str:
    """Compute canonical SHA-256 hash over a deterministic block header payload."""
    payload = build_block_payload(
        block_index=block_index,
        previous_block_hash=previous_block_hash,
        events_root_hash=events_root_hash,
        proposer_validator_id=proposer_validator_id,
        created_at=created_at,
    )
    return sha256_hex(canonical_json_bytes(payload))


def count_active_validators(db: Session) -> int:
    """Return exact count of ACTIVE registered validators."""
    return int(
        db.scalar(
            select(func.count(LedgerValidator.id)).where(
                LedgerValidator.status == ValidatorStatus.ACTIVE.value
            )
        )
        or 0
    )


def register_validator(
    db: Session,
    *,
    validator_id: str,
    display_name: str,
    public_key_b64: str,
    added_by_user_id: int | None,
    max_active_validators: int = DEFAULT_POA_VALIDATOR_COUNT,
) -> LedgerValidator:
    """Register a new ACTIVE validator storing public key and fingerprint ONLY."""
    try:
        safe_id = validate_validator_id(validator_id)
        public_key = load_ed25519_public_key_b64(public_key_b64)
    except LedgerSigningError as exc:
        raise LedgerValidationError(str(exc)) from exc

    cleaned_name = display_name.strip()
    if len(cleaned_name) < 2:
        raise LedgerValidationError("display_name must be at least 2 characters.")

    fingerprint = public_key_fingerprint(public_key)
    normalized_b64 = public_key_b64.strip()

    existing = db.scalars(
        select(LedgerValidator).where(
            (LedgerValidator.validator_id == safe_id)
            | (LedgerValidator.public_key_b64 == normalized_b64)
            | (LedgerValidator.key_fingerprint == fingerprint)
        )
    ).first()
    if existing is not None:
        raise LedgerConflictError(
            "A validator with this validator_id, public key, or fingerprint already exists."
        )

    active_count = count_active_validators(db)
    if active_count >= max_active_validators:
        raise LedgerConflictError(
            f"Maximum active validator count ({max_active_validators}) has already been reached."
        )

    validator = LedgerValidator(
        validator_id=safe_id,
        display_name=cleaned_name,
        public_key_b64=normalized_b64,
        key_fingerprint=fingerprint,
        status=ValidatorStatus.ACTIVE.value,
        added_by=added_by_user_id,
        created_at=_utc_now(),
        retired_at=None,
    )
    db.add(validator)
    try:
        db.commit()
        db.refresh(validator)
    except IntegrityError as exc:
        db.rollback()
        raise LedgerConflictError(
            "A validator with this validator_id, public key, or fingerprint already exists."
        ) from exc
    return validator


def retire_validator(db: Session, *, validator_id: str) -> LedgerValidator:
    """Retire an ACTIVE validator while preserving all past endorsements and history."""
    validator = db.scalars(
        select(LedgerValidator).where(LedgerValidator.validator_id == validator_id)
    ).first()
    if validator is None:
        raise LedgerNotFoundError("Validator not found.")
    if validator.status == ValidatorStatus.RETIRED.value:
        raise LedgerConflictError("Validator is already retired.")

    validator.status = ValidatorStatus.RETIRED.value
    validator.retired_at = _utc_now()
    db.commit()
    db.refresh(validator)
    return validator


def propose_pending_block(
    db: Session,
    *,
    proposer_validator_id: str,
    event_hashes: Sequence[str] = (),
    quorum_required: int = DEFAULT_POA_QUORUM,
) -> PendingLedgerBlock:
    """Create a new PENDING block linked to the latest committed or pending tip.

    IMPORTANT: Does NOT count the proposer automatically as an endorsement.
    The proposer must submit a separate valid Ed25519 endorsement if its vote
    is intended to count toward quorum.
    """
    proposer = db.scalars(
        select(LedgerValidator).where(
            LedgerValidator.validator_id == proposer_validator_id
        )
    ).first()
    if proposer is None:
        raise LedgerNotFoundError("Proposer validator not found.")
    if proposer.status != ValidatorStatus.ACTIVE.value:
        raise LedgerValidationError("Only an ACTIVE validator may propose a block.")

    if quorum_required < 1:
        raise LedgerValidationError("quorum_required must be at least 1.")

    # Do not allow multiple concurrent PENDING blocks for unambiguous chain order.
    open_pending = db.scalars(
        select(PendingLedgerBlock).where(
            PendingLedgerBlock.status == PendingBlockStatus.PENDING.value
        )
    ).first()
    if open_pending is not None:
        raise LedgerConflictError(
            f"Pending block #{open_pending.block_index} must be committed before proposing another block."
        )

    latest_committed = db.scalars(
        select(LedgerBlock).order_by(LedgerBlock.block_index.desc()).limit(1)
    ).first()
    if latest_committed is None:
        block_index = 0
        previous_block_hash = GENESIS_PREVIOUS_HASH
    else:
        block_index = latest_committed.block_index + 1
        previous_block_hash = latest_committed.block_hash

    try:
        events_root_hash = compute_events_root_hash(event_hashes)
    except ValueError as exc:
        raise LedgerValidationError(str(exc)) from exc

    created_at = _utc_now()
    block_hash = compute_block_hash(
        block_index=block_index,
        previous_block_hash=previous_block_hash,
        events_root_hash=events_root_hash,
        proposer_validator_id=proposer.validator_id,
        created_at=created_at,
    )

    pending = PendingLedgerBlock(
        block_index=block_index,
        previous_block_hash=previous_block_hash,
        events_root_hash=events_root_hash,
        block_hash=block_hash,
        proposer_validator_id=proposer.validator_id,
        quorum_required=quorum_required,
        endorsement_count=0,
        status=PendingBlockStatus.PENDING.value,
        committed_block_id=None,
        created_at=created_at,
        committed_at=None,
    )
    db.add(pending)
    try:
        db.commit()
        db.refresh(pending)
    except IntegrityError as exc:
        db.rollback()
        raise LedgerConflictError("Block index or block hash conflict.") from exc
    return pending


def endorse_pending_block(
    db: Session,
    *,
    pending_block_id: int,
    validator_id: str,
    signature_b64: str,
    claimed_block_hash: str | None = None,
) -> PendingLedgerBlock:
    """Verify and record one validator endorsement; commit atomically at quorum.

    Uses row-level locking (`FOR UPDATE`) on PostgreSQL so concurrent
    endorsements cannot commit the same block inconsistently.
    """
    stmt = (
        select(PendingLedgerBlock)
        .where(PendingLedgerBlock.id == pending_block_id)
        .with_for_update()
    )
    pending = db.scalars(stmt).first()
    if pending is None:
        raise LedgerNotFoundError("Ledger block not found.")

    if pending.status == PendingBlockStatus.COMMITTED.value:
        raise LedgerConflictError("This block is already committed and cannot accept more endorsements.")

    if claimed_block_hash is not None:
        try:
            normalized_claimed = validate_sha256_hex(claimed_block_hash)
        except ValueError as exc:
            raise LedgerValidationError(str(exc)) from exc
        if normalized_claimed != pending.block_hash:
            raise LedgerValidationError("Submitted block_hash does not match this pending block.")

    validator = db.scalars(
        select(LedgerValidator).where(LedgerValidator.validator_id == validator_id)
    ).first()
    if validator is None:
        raise LedgerNotFoundError("Validator identity not found.")
    if validator.status != ValidatorStatus.ACTIVE.value:
        raise LedgerValidationError("Retired or inactive validators cannot endorse blocks.")

    duplicate = db.scalars(
        select(PendingBlockEndorsement).where(
            PendingBlockEndorsement.pending_block_id == pending.id,
            PendingBlockEndorsement.validator_id == validator.validator_id,
        )
    ).first()
    if duplicate is not None:
        raise LedgerConflictError("This validator has already endorsed this block.")

    # Verify Ed25519 signature strictly against the registered public key.
    try:
        public_key = load_ed25519_public_key_b64(validator.public_key_b64)
    except LedgerSigningError as exc:
        raise LedgerValidationError(str(exc)) from exc

    if not verify_hash(public_key, pending.block_hash, signature_b64):
        raise LedgerValidationError(
            "Invalid Ed25519 signature for this block hash and validator public key."
        )

    now = _utc_now()
    db.add(
        PendingBlockEndorsement(
            pending_block_id=pending.id,
            validator_id=validator.validator_id,
            block_hash=pending.block_hash,
            signature_b64=signature_b64.strip(),
            signed_at=now,
        )
    )

    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise LedgerConflictError("This validator has already endorsed this block.") from exc

    # Recount verified distinct ACTIVE validator endorsements directly from DB rows.
    verified_rows = db.scalars(
        select(PendingBlockEndorsement)
        .options(joinedload(PendingBlockEndorsement.validator))
        .where(
            PendingBlockEndorsement.pending_block_id == pending.id,
            PendingBlockEndorsement.block_hash == pending.block_hash,
        )
        .order_by(PendingBlockEndorsement.id.asc())
    ).all()

    valid_active_endorsements: list[PendingBlockEndorsement] = []
    seen_validators: set[str] = set()
    for row in verified_rows:
        if row.validator_id in seen_validators:
            continue
        if row.validator is None or row.validator.status != ValidatorStatus.ACTIVE.value:
            continue
        pub = load_ed25519_public_key_b64(row.validator.public_key_b64)
        if verify_hash(pub, pending.block_hash, row.signature_b64):
            seen_validators.add(row.validator_id)
            valid_active_endorsements.append(row)

    verified_count = len(valid_active_endorsements)
    pending.endorsement_count = verified_count

    if verified_count >= pending.quorum_required:
        committed_block = LedgerBlock(
            block_index=pending.block_index,
            previous_block_hash=pending.previous_block_hash,
            events_root_hash=pending.events_root_hash,
            block_hash=pending.block_hash,
            proposer_validator_id=pending.proposer_validator_id,
            quorum_required=pending.quorum_required,
            endorsement_count=verified_count,
            status=BlockStatus.COMMITTED.value,
            created_at=now,
        )
        db.add(committed_block)
        db.flush()

        for row in valid_active_endorsements:
            db.add(
                BlockEndorsement(
                    block_id=committed_block.id,
                    validator_id=row.validator_id,
                    block_hash=row.block_hash,
                    signature_b64=row.signature_b64,
                    signed_at=row.signed_at,
                )
            )

        pending.status = PendingBlockStatus.COMMITTED.value
        pending.committed_block_id = committed_block.id
        pending.committed_at = now

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise LedgerConflictError("Concurrent endorsement conflict. Please retry.") from exc

    return db.scalars(
        select(PendingLedgerBlock)
        .options(joinedload(PendingLedgerBlock.endorsements))
        .where(PendingLedgerBlock.id == pending.id)
    ).unique().one()
