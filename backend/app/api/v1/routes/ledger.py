"""Validator management and 3-of-4 PoA block endorsement endpoints (Phase 3.6.3)."""

from fastapi import APIRouter, Depends, HTTPException, Path, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.core.config import settings
from app.core.ledger.canonical import PROTOTYPE_DISCLAIMER
from app.core.ledger.poa import (
    LedgerConflictError,
    LedgerNotFoundError,
    LedgerValidationError,
    count_active_validators,
    endorse_pending_block,
    propose_pending_block,
    register_validator,
    retire_validator,
)
from app.core.security import require_roles
from app.db.session import get_db
from app.models.custody import (
    LedgerBlock,
    LedgerValidator,
    PendingBlockStatus,
    PendingLedgerBlock,
    ValidatorStatus,
)
from app.models.role import RoleEnum
from app.models.user import User
from app.schemas.ledger import (
    BlockEndorseRequest,
    BlockEndorsementResponse,
    BlockProposeRequest,
    LedgerBlockResponse,
    LedgerStatusResponse,
    ValidatorCreate,
    ValidatorResponse,
)

router = APIRouter(prefix="/ledger", tags=["Ledger"])


def _to_validator_response(val: LedgerValidator) -> ValidatorResponse:
    return ValidatorResponse(
        id=val.id,
        validator_id=val.validator_id,
        display_name=val.display_name,
        public_key_b64=val.public_key_b64,
        key_fingerprint=val.key_fingerprint,
        status=ValidatorStatus(val.status),
        added_by=val.added_by,
        created_at=val.created_at,
        retired_at=val.retired_at,
    )


def _to_block_response(block: PendingLedgerBlock) -> LedgerBlockResponse:
    ordered_endorsements = sorted(block.endorsements, key=lambda e: e.id)
    return LedgerBlockResponse(
        id=block.id,
        block_index=block.block_index,
        previous_block_hash=block.previous_block_hash,
        events_root_hash=block.events_root_hash,
        block_hash=block.block_hash,
        proposer_validator_id=block.proposer_validator_id,
        quorum_required=block.quorum_required,
        endorsement_count=block.endorsement_count,
        status=PendingBlockStatus(block.status),
        committed_block_id=block.committed_block_id,
        created_at=block.created_at,
        committed_at=block.committed_at,
        endorsements=[
            BlockEndorsementResponse(
                id=item.id,
                validator_id=item.validator_id,
                block_hash=item.block_hash,
                signature_b64=item.signature_b64,
                signed_at=item.signed_at,
            )
            for item in ordered_endorsements
        ],
    )


@router.get(
    "/status",
    response_model=LedgerStatusResponse,
    summary="View PoA ledger prototype status and quorum configuration (ADMIN or AUDITOR)",
)
def get_ledger_status(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.AUDITOR)),
) -> LedgerStatusResponse:
    """Return non-secret validator, quorum, and block counts."""
    active_count = count_active_validators(db)
    total_validators = int(db.scalar(select(func.count(LedgerValidator.id))) or 0)
    committed_count = int(db.scalar(select(func.count(LedgerBlock.id))) or 0)
    pending_count = int(
        db.scalar(
            select(func.count(PendingLedgerBlock.id)).where(
                PendingLedgerBlock.status == PendingBlockStatus.PENDING.value
            )
        )
        or 0
    )
    latest_hash = db.scalar(
        select(LedgerBlock.block_hash).order_by(LedgerBlock.block_index.desc()).limit(1)
    )
    return LedgerStatusResponse(
        ledger_enabled=settings.poa_ledger_enabled,
        configured_validator_count=settings.poa_validator_count,
        active_validator_count=active_count,
        total_validator_count=total_validators,
        quorum_required=settings.poa_quorum,
        committed_block_count=committed_count,
        pending_block_count=pending_count,
        latest_block_hash=latest_hash,
        prototype_disclaimer=PROTOTYPE_DISCLAIMER,
    )


@router.get(
    "/validators",
    response_model=list[ValidatorResponse],
    summary="List registered PoA validators and public keys (ADMIN or AUDITOR)",
)
def list_validators(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.AUDITOR)),
) -> list[ValidatorResponse]:
    """Return validator public keys and statuses only — never private keys."""
    validators = db.scalars(
        select(LedgerValidator).order_by(LedgerValidator.id.asc())
    ).all()
    return [_to_validator_response(v) for v in validators]


@router.post(
    "/validators",
    response_model=ValidatorResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register an ACTIVE PoA validator public key (ADMIN only)",
)
def create_validator(
    payload: ValidatorCreate,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_roles(RoleEnum.ADMIN)),
) -> ValidatorResponse:
    """Register a validator using its public key only (no private-key endpoints)."""
    try:
        validator = register_validator(
            db,
            validator_id=payload.validator_id,
            display_name=payload.display_name,
            public_key_b64=payload.public_key_b64,
            added_by_user_id=current_admin.id,
            max_active_validators=settings.poa_validator_count,
        )
    except LedgerConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    except LedgerValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return _to_validator_response(validator)


@router.patch(
    "/validators/{validator_id}/retire",
    response_model=ValidatorResponse,
    summary="Retire an ACTIVE PoA validator while preserving history (ADMIN only)",
)
def retire_ledger_validator(
    validator_id: str = Path(..., min_length=3, max_length=64),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleEnum.ADMIN)),
) -> ValidatorResponse:
    """Mark a validator RETIRED so it can no longer endorse new blocks."""
    try:
        validator = retire_validator(db, validator_id=validator_id)
    except LedgerNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except LedgerConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    return _to_validator_response(validator)


@router.post(
    "/blocks",
    response_model=LedgerBlockResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Propose a new PENDING PoA block (ADMIN only; proposer is NOT auto-endorsed)",
)
def create_pending_block(
    payload: BlockProposeRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleEnum.ADMIN)),
) -> LedgerBlockResponse:
    """Create a pending block awaiting 3-of-4 distinct active validator endorsements."""
    try:
        pending = propose_pending_block(
            db,
            proposer_validator_id=payload.proposer_validator_id,
            event_hashes=payload.event_hashes,
            quorum_required=settings.poa_quorum,
        )
    except LedgerNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except LedgerConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    except LedgerValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    loaded = db.scalars(
        select(PendingLedgerBlock)
        .options(joinedload(PendingLedgerBlock.endorsements))
        .where(PendingLedgerBlock.id == pending.id)
    ).unique().one()
    return _to_block_response(loaded)


@router.get(
    "/blocks",
    response_model=list[LedgerBlockResponse],
    summary="List pending and committed PoA ledger blocks (ADMIN or AUDITOR)",
)
def list_blocks(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.AUDITOR)),
) -> list[LedgerBlockResponse]:
    """Return ordered ledger blocks with verified endorsement metadata."""
    blocks = db.scalars(
        select(PendingLedgerBlock)
        .options(joinedload(PendingLedgerBlock.endorsements))
        .order_by(PendingLedgerBlock.block_index.asc())
    ).unique().all()
    return [_to_block_response(b) for b in blocks]


@router.get(
    "/blocks/{block_id}",
    response_model=LedgerBlockResponse,
    summary="Retrieve one PoA ledger block and its endorsements (ADMIN or AUDITOR)",
)
def get_block(
    block_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.AUDITOR)),
) -> LedgerBlockResponse:
    """Return a single pending or committed block record."""
    block = db.scalars(
        select(PendingLedgerBlock)
        .options(joinedload(PendingLedgerBlock.endorsements))
        .where(PendingLedgerBlock.id == block_id)
    ).unique().first()
    if block is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Ledger block not found.",
        )
    return _to_block_response(block)


@router.post(
    "/blocks/{block_id}/endorse",
    response_model=LedgerBlockResponse,
    summary="Submit an Ed25519 validator endorsement for a pending block (ADMIN only)",
)
def endorse_block(
    payload: BlockEndorseRequest,
    block_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleEnum.ADMIN)),
) -> LedgerBlockResponse:
    """Verify Ed25519 signature and commit atomically once quorum (3 of 4) is reached."""
    try:
        updated = endorse_pending_block(
            db,
            pending_block_id=block_id,
            validator_id=payload.validator_id,
            signature_b64=payload.signature_b64,
            claimed_block_hash=payload.block_hash,
        )
    except LedgerNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except LedgerConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    except LedgerValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return _to_block_response(updated)
