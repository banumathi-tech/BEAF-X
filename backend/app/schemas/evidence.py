"""Pydantic v2 response schemas for BEAF-X digital evidence registration (Module 3.3)."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel

from app.models.evidence import EvidenceStatus


class EvidenceResponse(BaseModel):
    """Evidence registration metadata returned by the API.

    Never includes uploaded file contents or server filesystem paths.
    """

    id: int
    evidence_number: str
    case_id: int
    original_filename: str
    file_extension: str
    mime_type: str
    file_size: int
    sha256_hash: str
    registered_by: int
    registered_by_username: Optional[str] = None
    registered_at: datetime
    status: EvidenceStatus
    # Additive multimedia metadata (nullable for backward compatibility).
    evidence_category: Optional[str] = None
    detected_format: Optional[str] = None
    validation_status: Optional[str] = None
    # Non-secret encryption summary metadata (never exposes keys, nonces, tags, or paths).
    is_encrypted: bool = False
    encryption_algorithm: Optional[str] = None
    key_version: Optional[str] = None
    ciphertext_size: Optional[int] = None
    # Non-secret IPFS storage metadata (CID alone does not guarantee availability).
    ipfs_cid: Optional[str] = None
    ipfs_provider: Optional[str] = None
    storage_status: Optional[str] = None
    ipfs_pinned: Optional[bool] = None
    ipfs_uploaded_at: Optional[datetime] = None
