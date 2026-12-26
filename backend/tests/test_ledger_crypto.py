"""Focused unit tests for BEAF-X Phase 3.6.1 ledger crypto primitives.

Covers deterministic canonical JSON serialization, SHA-256 event hashing,
Merkle root computation, Ed25519 key generation for 4 distinct validators,
Ed25519 signing/verification, and confirmed architecture constants.
"""

import base64
from datetime import datetime, timedelta, timezone

import pytest

from app.core.ledger import (
    DEFAULT_POA_LEDGER_ENABLED,
    DEFAULT_POA_QUORUM,
    DEFAULT_POA_VALIDATOR_COUNT,
    ED25519_PUBLIC_KEY_SIZE_BYTES,
    ED25519_SIGNATURE_SIZE_BYTES,
    GENESIS_PREVIOUS_HASH,
    CanonicalizationError,
    LedgerSigningError,
    canonical_json_bytes,
    canonical_json_str,
    compute_event_hash,
    compute_events_root_hash,
    generate_ed25519_keypair,
    generate_validator_keypairs,
    load_ed25519_private_key_pem,
    load_ed25519_public_key_b64,
    load_ed25519_public_key_pem,
    public_key_fingerprint,
    sha256_hex,
    sign_bytes,
    sign_hash,
    validate_sha256_hex,
    verify_bytes,
    verify_hash,
    verify_hash_match,
)


def test_confirmed_poa_architecture_constants():
    """Confirm 4 validators, quorum 3, and POA_LEDGER_ENABLED=false default."""
    assert DEFAULT_POA_VALIDATOR_COUNT == 4
    assert DEFAULT_POA_QUORUM == 3
    assert DEFAULT_POA_LEDGER_ENABLED is False
    assert GENESIS_PREVIOUS_HASH == "0" * 64


def test_canonical_json_is_deterministic_across_key_orders():
    """Identical payloads with different key insertion orders produce identical bytes."""
    p1 = {"b": 2, "a": 1, "nested": {"z": True, "m": [3, 2, 1], "u": "café"}}
    p2 = {"nested": {"m": [3, 2, 1], "u": "café", "z": True}, "a": 1, "b": 2}

    assert canonical_json_str(p1) == canonical_json_str(p2)
    assert canonical_json_bytes(p1) == canonical_json_bytes(p2)
    assert canonical_json_str(p1) == '{"a":1,"b":2,"nested":{"m":[3,2,1],"u":"café","z":true}}'


def test_canonical_json_normalizes_timezone_aware_timestamps_to_utc():
    """Equivalent instants in different timezones serialize identically in UTC."""
    utc_dt = datetime(2026, 12, 26, 16, 0, 0, tzinfo=timezone.utc)
    ist_dt = utc_dt.astimezone(timezone(timedelta(hours=5, minutes=30)))

    assert canonical_json_str({"ts": utc_dt}) == '{"ts":"2026-12-26T16:00:00Z"}'
    assert canonical_json_str({"ts": ist_dt}) == canonical_json_str({"ts": utc_dt})


def test_canonical_json_rejects_non_deterministic_inputs():
    """Reject naive datetimes, NaN/Infinity, non-string keys, and unsupported types."""
    with pytest.raises(CanonicalizationError):
        canonical_json_str({"ts": datetime(2026, 12, 26, 12, 0, 0)})
    with pytest.raises(CanonicalizationError):
        canonical_json_str({"val": float("nan")})
    with pytest.raises(CanonicalizationError):
        canonical_json_str({"val": float("inf")})
    with pytest.raises(CanonicalizationError):
        canonical_json_str({1: "int-key"})
    with pytest.raises(CanonicalizationError):
        canonical_json_str({"obj": object()})


def test_compute_event_hash_determinism_and_tamper_sensitivity():
    """Event hash is stable across key orders and changes when any field changes."""
    e1 = {
        "sequence_number": 1,
        "event_type": "EVIDENCE_REGISTERED",
        "evidence_number": "EVD-20261226-ABC123DEF456",
        "previous_event_hash": GENESIS_PREVIOUS_HASH,
        "evidence_sha256": "a" * 64,
    }
    e2 = {k: e1[k] for k in reversed(list(e1.keys()))}
    h1 = compute_event_hash(e1)
    h2 = compute_event_hash(e2)

    assert len(h1) == 64
    assert h1 == validate_sha256_hex(h1.upper())
    assert h1 == h2
    assert verify_hash_match(h1, h2) is True

    tampered = dict(e1, sequence_number=2)
    h_tampered = compute_event_hash(tampered)
    assert h_tampered != h1
    assert verify_hash_match(h1, h_tampered) is False
    assert verify_hash_match("not-a-hash", h1) is False


def test_events_root_hash_empty_single_even_odd_and_order():
    """Merkle root is deterministic and strictly sensitive to leaf order."""
    empty_root = compute_events_root_hash([])
    assert len(empty_root) == 64
    assert empty_root == compute_events_root_hash([])

    h_a = sha256_hex(b"event-a")
    h_b = sha256_hex(b"event-b")
    h_c = sha256_hex(b"event-c")

    assert compute_events_root_hash([h_a]) == h_a
    assert compute_events_root_hash([h_a, h_b]) != compute_events_root_hash([h_b, h_a])

    odd_root = compute_events_root_hash([h_a, h_b, h_c])
    assert len(odd_root) == 64
    assert odd_root != compute_events_root_hash([h_a, h_c, h_b])

    with pytest.raises(ValueError):
        compute_events_root_hash(["bad-digest"])


def test_generate_four_distinct_validator_keypairs_and_redacted_repr():
    """All 4 validator identities receive unique Ed25519 keys; repr hides private key."""
    ids = ["validator-1", "validator-2", "validator-3", "validator-4"]
    keypairs = generate_validator_keypairs(ids)

    assert len(keypairs) == 4
    assert len({kp.validator_id for kp in keypairs}) == 4
    assert len({kp.public_key_b64 for kp in keypairs}) == 4
    assert len({kp.public_key_pem for kp in keypairs}) == 4
    assert len({kp.private_key_pem for kp in keypairs}) == 4
    assert len({kp.key_fingerprint for kp in keypairs}) == 4

    for kp in keypairs:
        raw_pub = base64.b64decode(kp.public_key_b64)
        assert len(raw_pub) == ED25519_PUBLIC_KEY_SIZE_BYTES
        assert "PRIVATE KEY" not in repr(kp)
        assert "REDACTED" in repr(kp)
        loaded_pub = load_ed25519_public_key_pem(kp.public_key_pem)
        loaded_pub_b64 = load_ed25519_public_key_b64(kp.public_key_b64)
        assert public_key_fingerprint(loaded_pub) == kp.key_fingerprint
        assert public_key_fingerprint(loaded_pub_b64) == kp.key_fingerprint

    with pytest.raises(LedgerSigningError):
        generate_validator_keypairs(["validator-1", "validator-1"])
    with pytest.raises(LedgerSigningError):
        generate_validator_keypairs([])
    with pytest.raises(LedgerSigningError):
        generate_ed25519_keypair("   ")


def test_ed25519_sign_and_verify_round_trip_and_rejections():
    """Signatures verify only for the matching keypair and untampered payload/digest."""
    kp1 = generate_ed25519_keypair("validator-1")
    kp2 = generate_ed25519_keypair("validator-2")

    priv1 = load_ed25519_private_key_pem(kp1.private_key_pem)
    pub1 = load_ed25519_public_key_b64(kp1.public_key_b64)
    pub2 = load_ed25519_public_key_b64(kp2.public_key_b64)

    message = canonical_json_bytes({"block_index": 0, "event": "GENESIS"})
    sig_b64 = sign_bytes(priv1, message)
    assert len(base64.b64decode(sig_b64)) == ED25519_SIGNATURE_SIZE_BYTES

    assert verify_bytes(pub1, message, sig_b64) is True
    assert verify_bytes(pub2, message, sig_b64) is False
    assert verify_bytes(pub1, message + b"!", sig_b64) is False
    assert verify_bytes(pub1, message, "!!!not-base64!!!") is False
    assert verify_bytes(pub1, message, base64.b64encode(b"short").decode("ascii")) is False

    # Flip one bit in signature
    sig_bytes = bytearray(base64.b64decode(sig_b64))
    sig_bytes[0] ^= 0x01
    bad_sig_b64 = base64.b64encode(bytes(sig_bytes)).decode("ascii")
    assert verify_bytes(pub1, message, bad_sig_b64) is False

    # Hash signing round trip (case-insensitive hex normalized to lowercase ASCII)
    digest = compute_event_hash({"event_type": "EVIDENCE_REGISTERED", "sequence_number": 1})
    digest_sig = sign_hash(priv1, digest.upper())
    assert verify_hash(pub1, digest, digest_sig) is True
    assert verify_hash(pub1, digest.upper(), digest_sig) is True
    assert verify_hash(pub2, digest, digest_sig) is False
    assert verify_hash(pub1, "0" * 64, digest_sig) is False
    assert verify_hash(pub1, "invalid-hex", digest_sig) is False

    with pytest.raises(ValueError):
        sign_hash(priv1, "not-a-sha256-digest")


def test_ed25519_invalid_key_loaders_fail_safely():
    """Malformed private/public key inputs raise LedgerSigningError."""
    with pytest.raises(LedgerSigningError):
        load_ed25519_private_key_pem("not-a-pem")
    with pytest.raises(LedgerSigningError):
        load_ed25519_public_key_pem("not-a-pem")
    with pytest.raises(LedgerSigningError):
        load_ed25519_public_key_b64("not-valid-base64!!!")
    with pytest.raises(LedgerSigningError):
        load_ed25519_public_key_b64(base64.b64encode(b"too-short").decode("ascii"))
