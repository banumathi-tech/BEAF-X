"""Deterministic canonical JSON serialization and SHA-256 hashing for BEAF-X ledger.

Honest architectural notes:
- SHA-256 event hashing establishes tamper-evidence / byte-level integrity
  relative to the recorded payload; it does NOT by itself prove real-world
  authenticity of the underlying forensic evidence source.
- The confirmed BEAF-X PoA-style prototype uses 4 distinct validator identities
  with a quorum of 3 out of 4 on a single laptop; it is NOT a fully distributed
  Byzantine Fault Tolerant (BFT) blockchain.
"""

from collections.abc import Sequence
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import re
from typing import Any

# Confirmed BEAF-X Phase 3.6 architecture constants.
DEFAULT_POA_VALIDATOR_COUNT = 4
DEFAULT_POA_QUORUM = 3
DEFAULT_POA_LEDGER_ENABLED = False
GENESIS_PREVIOUS_HASH = "0" * 64
PROTOTYPE_DISCLAIMER = (
    "Single-host permissioned Proof-of-Authority (PoA)-style prototype with "
    "4 validator identities and 3-of-4 quorum. Not physically independent nodes "
    "and not a fully distributed Byzantine Fault Tolerant (BFT) protocol."
)

_SHA256_HEX_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class CanonicalizationError(ValueError):
    """Raised when a ledger payload cannot be deterministically serialized."""


def _normalize_value(value: Any) -> Any:
    """Recursively normalize Python values for deterministic RFC 8259 JSON."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CanonicalizationError(
                "Non-finite floating-point values (NaN/Infinity) are not permitted in ledger payloads."
            )
        return value
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise CanonicalizationError(
                "Ledger timestamps must be timezone-aware UTC datetimes."
            )
        utc_value = value.astimezone(timezone.utc)
        return utc_value.isoformat().replace("+00:00", "Z")
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(
                    "Ledger JSON object keys must be strings."
                )
            normalized[key] = _normalize_value(item)
        return normalized
    if isinstance(value, (list, tuple)):
        return [_normalize_value(item) for item in value]

    raise CanonicalizationError(
        f"Unsupported type in canonical ledger payload: {type(value).__name__}"
    )


def canonical_json_str(payload: Any) -> str:
    """Serialize `payload` into deterministic compact sorted-key JSON."""
    normalized = _normalize_value(payload)
    try:
        return json.dumps(
            normalized,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise CanonicalizationError(f"Failed to canonicalize payload: {exc}") from exc


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize `payload` into deterministic UTF-8 canonical JSON bytes."""
    return canonical_json_str(payload).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase 64-character SHA-256 hex digest for raw bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("sha256_hex expects bytes-like input.")
    return hashlib.sha256(data).hexdigest()


def validate_sha256_hex(digest_hex: str) -> str:
    """Validate and normalize a 64-character hexadecimal SHA-256 digest."""
    if not isinstance(digest_hex, str):
        raise ValueError("SHA-256 digest must be a hexadecimal string.")
    normalized = digest_hex.strip().lower()
    if not _SHA256_HEX_PATTERN.fullmatch(normalized):
        raise ValueError("SHA-256 digest must be exactly 64 hexadecimal characters.")
    return normalized


def compute_event_hash(event_payload: dict[str, Any]) -> str:
    """Compute SHA-256 digest over a custody event's canonical JSON bytes."""
    if not isinstance(event_payload, dict):
        raise CanonicalizationError("Event payload must be a dictionary.")
    return sha256_hex(canonical_json_bytes(event_payload))


def compute_events_root_hash(event_hashes: Sequence[str]) -> str:
    """Compute a deterministic SHA-256 binary Merkle root over ordered event hashes.

    Uses SHA-256(b"empty") for an empty block and duplicates the final odd node
    at each tree level so the root is strictly order-dependent and unambiguous.
    """
    if not event_hashes:
        return sha256_hex(b"BEAFX_EMPTY_BLOCK")

    level = [validate_sha256_hex(h) for h in event_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            combined = f"{level[idx]}:{level[idx + 1]}".encode("ascii")
            next_level.append(sha256_hex(combined))
        level = next_level
    return level[0]


def verify_hash_match(actual_hex: str, expected_hex: str) -> bool:
    """Constant-time comparison of two SHA-256 hex digests."""
    try:
        actual = validate_sha256_hex(actual_hex)
        expected = validate_sha256_hex(expected_hex)
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)
