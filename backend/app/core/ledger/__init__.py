"""BEAF-X permissioned PoA-style ledger primitives (Phase 3.6.1).

Architecture defaults (single-host academic prototype — NOT distributed BFT):
- Total validator identities: 4 distinct Ed25519 validator keypairs
- Required quorum: 3 out of 4 active validators endorsing the same block hash
- Hashing algorithm: SHA-256 over deterministic canonical JSON
- Digital signature algorithm: Ed25519 (via maintained `cryptography` library)
- Default feature flag: POA_LEDGER_ENABLED=false
"""

from app.core.ledger.canonical import (
    DEFAULT_POA_LEDGER_ENABLED,
    DEFAULT_POA_QUORUM,
    DEFAULT_POA_VALIDATOR_COUNT,
    GENESIS_PREVIOUS_HASH,
    PROTOTYPE_DISCLAIMER,
    CanonicalizationError,
    canonical_json_bytes,
    canonical_json_str,
    compute_event_hash,
    compute_events_root_hash,
    sha256_hex,
    validate_sha256_hex,
    verify_hash_match,
)
from app.core.ledger.keystore import (
    DEFAULT_VALIDATOR_IDS,
    load_validator_private_key,
    provision_validator_keystore,
    validate_validator_id,
)
from app.core.ledger.poa import (
    LedgerConflictError,
    LedgerError,
    LedgerNotFoundError,
    LedgerValidationError,
    build_block_payload,
    compute_block_hash,
    count_active_validators,
    endorse_pending_block,
    propose_pending_block,
    register_validator,
    retire_validator,
)
from app.core.ledger.signing import (
    ED25519_PUBLIC_KEY_SIZE_BYTES,
    ED25519_SIGNATURE_SIZE_BYTES,
    Ed25519KeyPair,
    LedgerSigningError,
    export_public_key_b64,
    export_public_key_pem,
    generate_ed25519_keypair,
    generate_validator_keypairs,
    load_ed25519_private_key_pem,
    load_ed25519_public_key_b64,
    load_ed25519_public_key_pem,
    public_key_fingerprint,
    sign_bytes,
    sign_hash,
    verify_bytes,
    verify_hash,
)

__all__ = [
    "CanonicalizationError",
    "DEFAULT_POA_LEDGER_ENABLED",
    "DEFAULT_POA_QUORUM",
    "DEFAULT_POA_VALIDATOR_COUNT",
    "DEFAULT_VALIDATOR_IDS",
    "ED25519_PUBLIC_KEY_SIZE_BYTES",
    "ED25519_SIGNATURE_SIZE_BYTES",
    "Ed25519KeyPair",
    "GENESIS_PREVIOUS_HASH",
    "LedgerConflictError",
    "LedgerError",
    "LedgerNotFoundError",
    "LedgerSigningError",
    "LedgerValidationError",
    "PROTOTYPE_DISCLAIMER",
    "build_block_payload",
    "canonical_json_bytes",
    "canonical_json_str",
    "compute_block_hash",
    "compute_event_hash",
    "compute_events_root_hash",
    "count_active_validators",
    "endorse_pending_block",
    "export_public_key_b64",
    "export_public_key_pem",
    "generate_ed25519_keypair",
    "generate_validator_keypairs",
    "load_ed25519_private_key_pem",
    "load_ed25519_public_key_b64",
    "load_ed25519_public_key_pem",
    "load_validator_private_key",
    "propose_pending_block",
    "provision_validator_keystore",
    "public_key_fingerprint",
    "register_validator",
    "retire_validator",
    "sha256_hex",
    "sign_bytes",
    "sign_hash",
    "validate_sha256_hex",
    "validate_validator_id",
    "verify_bytes",
    "verify_hash",
    "verify_hash_match",
]
