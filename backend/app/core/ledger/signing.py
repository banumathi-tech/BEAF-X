"""Ed25519 key generation, serialization, signing, and verification (Phase 3.6.1).

Uses the maintained `cryptography` library already installed in BEAF-X (no
custom cryptographic algorithms and no new packages).

Security notes:
- Private keys must remain protected locally outside Git and must NEVER be
  stored in PostgreSQL or included in logs/API responses.
- Only Ed25519 public keys (and fingerprints) may be persisted in PostgreSQL.
- `Ed25519KeyPair.__repr__` intentionally redacts `private_key_pem`.
"""

import base64
import binascii
from collections.abc import Sequence
from dataclasses import dataclass
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.core.ledger.canonical import validate_sha256_hex

ED25519_PUBLIC_KEY_SIZE_BYTES = 32
ED25519_SIGNATURE_SIZE_BYTES = 64


class LedgerSigningError(RuntimeError):
    """Raised when Ed25519 key loading or signing fails safely."""


@dataclass(frozen=True)
class Ed25519KeyPair:
    """Serialized Ed25519 validator keypair with redacted repr for safety."""

    validator_id: str
    public_key_b64: str
    public_key_pem: str
    private_key_pem: str
    key_fingerprint: str

    def __repr__(self) -> str:
        return (
            f"Ed25519KeyPair(validator_id={self.validator_id!r}, "
            f"key_fingerprint={self.key_fingerprint!r}, private_key_pem='<REDACTED>')"
        )


def public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Return SHA-256 hex fingerprint of the raw 32-byte Ed25519 public key."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()


def export_public_key_b64(public_key: Ed25519PublicKey) -> str:
    """Export an Ed25519 public key as base64-encoded raw 32 bytes."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def export_public_key_pem(public_key: Ed25519PublicKey) -> str:
    """Export an Ed25519 public key in standard SubjectPublicKeyInfo PEM format."""
    pem_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem_bytes.decode("ascii")


def generate_ed25519_keypair(validator_id: str) -> Ed25519KeyPair:
    """Generate a fresh Ed25519 keypair for a single named validator identity."""
    cleaned_id = validator_id.strip() if isinstance(validator_id, str) else ""
    if not cleaned_id:
        raise LedgerSigningError("validator_id must be a non-empty string.")

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")

    return Ed25519KeyPair(
        validator_id=cleaned_id,
        public_key_b64=export_public_key_b64(public_key),
        public_key_pem=export_public_key_pem(public_key),
        private_key_pem=private_pem,
        key_fingerprint=public_key_fingerprint(public_key),
    )


def generate_validator_keypairs(validator_ids: Sequence[str]) -> list[Ed25519KeyPair]:
    """Generate separate Ed25519 keypairs for each unique validator identity."""
    if not validator_ids:
        raise LedgerSigningError("At least one validator identity is required.")

    seen: set[str] = set()
    normalized_ids: list[str] = []
    for raw_id in validator_ids:
        cleaned = raw_id.strip() if isinstance(raw_id, str) else ""
        if not cleaned:
            raise LedgerSigningError("Validator identities must be non-empty strings.")
        if cleaned in seen:
            raise LedgerSigningError(f"Duplicate validator identity detected: {cleaned!r}.")
        seen.add(cleaned)
        normalized_ids.append(cleaned)

    return [generate_ed25519_keypair(vid) for vid in normalized_ids]


def load_ed25519_private_key_pem(pem_data: bytes | str) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PKCS#8 PEM data."""
    raw = pem_data.encode("ascii") if isinstance(pem_data, str) else pem_data
    try:
        key = serialization.load_pem_private_key(raw, password=None)
    except Exception:
        raise LedgerSigningError("Unable to load Ed25519 private key.")

    if not isinstance(key, Ed25519PrivateKey):
        raise LedgerSigningError("Loaded private key is not an Ed25519 key.")
    return key


def load_ed25519_public_key_pem(pem_data: bytes | str) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM data."""
    raw = pem_data.encode("ascii") if isinstance(pem_data, str) else pem_data
    try:
        key = serialization.load_pem_public_key(raw)
    except (ValueError, TypeError):
        raise LedgerSigningError("Unable to load Ed25519 public key.")

    if not isinstance(key, Ed25519PublicKey):
        raise LedgerSigningError("Loaded public key is not an Ed25519 key.")
    return key


def load_ed25519_public_key_b64(public_key_b64: str) -> Ed25519PublicKey:
    """Load an Ed25519 public key from base64-encoded raw 32 bytes."""
    if not isinstance(public_key_b64, str) or not public_key_b64.strip():
        raise LedgerSigningError("Public key must be a non-empty base64 string.")
    try:
        raw = base64.b64decode(public_key_b64.strip().encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        raise LedgerSigningError("Public key is not valid base64.")
    if len(raw) != ED25519_PUBLIC_KEY_SIZE_BYTES:
        raise LedgerSigningError("Ed25519 public key must be exactly 32 bytes.")
    return Ed25519PublicKey.from_public_bytes(raw)


def sign_bytes(private_key: Ed25519PrivateKey, message: bytes) -> str:
    """Sign arbitrary bytes with Ed25519 and return a base64-encoded 64-byte signature."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise LedgerSigningError("Signing requires an Ed25519PrivateKey.")
    if not isinstance(message, (bytes, bytearray, memoryview)):
        raise TypeError("Message to sign must be bytes-like.")
    signature = private_key.sign(bytes(message))
    return base64.b64encode(signature).decode("ascii")


def verify_bytes(
    public_key: Ed25519PublicKey,
    message: bytes,
    signature_b64: str,
) -> bool:
    """Verify a base64-encoded 64-byte Ed25519 signature over `message`."""
    if not isinstance(public_key, Ed25519PublicKey):
        return False
    if not isinstance(message, (bytes, bytearray, memoryview)):
        return False
    if not isinstance(signature_b64, str) or not signature_b64.strip():
        return False
    try:
        signature = base64.b64decode(signature_b64.strip().encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return False
    if len(signature) != ED25519_SIGNATURE_SIZE_BYTES:
        return False

    try:
        public_key.verify(signature, bytes(message))
        return True
    except InvalidSignature:
        return False


def sign_hash(private_key: Ed25519PrivateKey, digest_hex: str) -> str:
    """Sign a normalized lowercase 64-character SHA-256 hex digest using Ed25519."""
    normalized = validate_sha256_hex(digest_hex)
    return sign_bytes(private_key, normalized.encode("ascii"))


def verify_hash(
    public_key: Ed25519PublicKey,
    digest_hex: str,
    signature_b64: str,
) -> bool:
    """Verify an Ed25519 signature over a normalized lowercase SHA-256 hex digest."""
    try:
        normalized = validate_sha256_hex(digest_hex)
    except ValueError:
        return False
    return verify_bytes(public_key, normalized.encode("ascii"), signature_b64)
