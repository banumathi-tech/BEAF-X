"""Pydantic v2 schemas for BEAF-X Phase 3.6.3 validator & PoA block endpoints.

Never exposes validator private keys or internal secret file paths.
"""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.custody import PendingBlockStatus, ValidatorStatus


class ValidatorCreate(BaseModel):
    """ADMIN-only payload registering a validator's Ed25519 PUBLIC key only."""

    model_config = ConfigDict(extra="forbid")

    validator_id: str = Field(min_length=3, max_length=64)
    display_name: str = Field(min_length=2, max_length=120)
    public_key_b64: str = Field(min_length=16, max_length=128)


class ValidatorResponse(BaseModel):
    """Safe public metadata for a registered PoA validator."""

    id: int
    validator_id: str
    display_name: str
    public_key_b64: str
    key_fingerprint: str
    status: ValidatorStatus
    added_by: Optional[int] = None
    created_at: datetime
    retired_at: Optional[datetime] = None


class BlockProposeRequest(BaseModel):
    """ADMIN-only payload proposing a new PENDING block awaiting 3-of-4 endorsements."""

    model_config = ConfigDict(extra="forbid")

    proposer_validator_id: str = Field(min_length=3, max_length=64)
    event_hashes: list[str] = Field(default_factory=list, max_length=500)


class BlockEndorseRequest(BaseModel):
    """ADMIN-only payload submitting a validator's Ed25519 signature for a block hash.

    `extra='forbid'` rejects client-supplied fields like `endorsement_count` or `status`.
    """

    model_config = ConfigDict(extra="forbid")

    validator_id: str = Field(min_length=3, max_length=64)
    signature_b64: str = Field(min_length=16, max_length=128)
    block_hash: Optional[str] = Field(default=None, min_length=64, max_length=64)


class BlockEndorsementResponse(BaseModel):
    """Public record of a verified Ed25519 validator endorsement."""

    id: int
    validator_id: str
    block_hash: str
    signature_b64: str
    signed_at: datetime


class LedgerBlockResponse(BaseModel):
    """Status and endorsement details for a pending or committed PoA ledger block."""

    id: int
    block_index: int
    previous_block_hash: str
    events_root_hash: str
    block_hash: str
    proposer_validator_id: str
    quorum_required: int
    endorsement_count: int
    status: PendingBlockStatus
    committed_block_id: Optional[int] = None
    created_at: datetime
    committed_at: Optional[datetime] = None
    endorsements: list[BlockEndorsementResponse] = Field(default_factory=list)


class LedgerStatusResponse(BaseModel):
    """Read-only summary of the BEAF-X PoA-style ledger prototype state."""

    ledger_enabled: bool
    configured_validator_count: int
    active_validator_count: int
    total_validator_count: int
    quorum_required: int
    committed_block_count: int
    pending_block_count: int
    latest_block_hash: Optional[str] = None
    prototype_disclaimer: str
