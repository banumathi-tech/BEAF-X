"""Protected local Ed25519 validator keystore (Phase 3.6.3).

Security rules:
- Stores validator private keys strictly on the local filesystem inside a
  gitignored directory (`private_storage/validator_keys/` by default), NEVER in
  PostgreSQL.
- Uses exclusive creation (`O_CREAT | O_EXCL`, mode `0o600`) so existing
  private keys can never be accidentally overwritten.
- Validates that every loaded private key matches its expected registered
  public key / fingerprint.
- Never logs, prints, or returns private key contents in error messages.
"""

from collections.abc import Sequence
import os
from pathlib import Path
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.ledger.signing import (
    Ed25519KeyPair,
    LedgerSigningError,
    export_public_key_b64,
    generate_validator_keypairs,
    load_ed25519_private_key_pem,
    load_ed25519_public_key_b64,
    public_key_fingerprint,
)

VALIDATOR_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
DEFAULT_VALIDATOR_IDS: tuple[str, ...] = (
    "validator-1",
    "validator-2",
    "validator-3",
    "validator-4",
)


def validate_validator_id(validator_id: str) -> str:
    """Validate and normalize a validator identifier safe for filenames and DB."""
    cleaned = validator_id.strip() if isinstance(validator_id, str) else ""
    if not VALIDATOR_ID_PATTERN.fullmatch(cleaned):
        raise LedgerSigningError(
            "validator_id must be 3-64 characters and contain only letters, digits, '.', '_', or '-'."
        )
    return cleaned


def _resolve_key_file(keys_dir: Path, validator_id: str, suffix: str) -> Path:
    safe_id = validate_validator_id(validator_id)
    base_dir = keys_dir.expanduser().resolve()
    candidate = (base_dir / f"{safe_id}{suffix}").resolve()
    if not candidate.is_relative_to(base_dir) or candidate == base_dir:
        raise LedgerSigningError("Invalid validator key path.")
    return candidate


def _write_exclusive(path: Path, content: str, *, mode: int) -> None:
    """Write text file strictly without overwriting any existing file."""
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    except FileExistsError:
        raise LedgerSigningError(
            f"Refusing to overwrite existing validator key file: {path.name}"
        )
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def provision_validator_keystore(
    keys_dir: Path,
    validator_ids: Sequence[str] = DEFAULT_VALIDATOR_IDS,
) -> list[Ed25519KeyPair]:
    """Generate and persist distinct Ed25519 keypairs without overwriting existing files.

    Raises `LedgerSigningError` before generating anything if any target key file
    already exists. On any write failure, removes only the newly created files
    from this invocation.
    """
    validated_ids = [validate_validator_id(vid) for vid in validator_ids]
    if len(set(validated_ids)) != len(validated_ids):
        raise LedgerSigningError("Duplicate validator identities are not allowed.")

    base_dir = keys_dir.expanduser().resolve()
    base_dir.mkdir(parents=True, exist_ok=True)

    # Pre-check so we never partially overwrite an existing keystore.
    for vid in validated_ids:
        priv_path = _resolve_key_file(base_dir, vid, ".private.pem")
        pub_path = _resolve_key_file(base_dir, vid, ".public.pem")
        if priv_path.exists() or pub_path.exists():
            raise LedgerSigningError(
                f"Validator key file already exists for '{vid}'. Refusing to overwrite."
            )

    keypairs = generate_validator_keypairs(validated_ids)
    created_paths: list[Path] = []
    try:
        for kp in keypairs:
            priv_path = _resolve_key_file(base_dir, kp.validator_id, ".private.pem")
            pub_path = _resolve_key_file(base_dir, kp.validator_id, ".public.pem")
            _write_exclusive(priv_path, kp.private_key_pem, mode=0o600)
            created_paths.append(priv_path)
            _write_exclusive(pub_path, kp.public_key_pem, mode=0o644)
            created_paths.append(pub_path)
    except Exception:
        for path in created_paths:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    return keypairs


def load_validator_private_key(
    keys_dir: Path,
    validator_id: str,
    *,
    expected_public_key_b64: str | None = None,
    expected_fingerprint: str | None = None,
) -> Ed25519PrivateKey:
    """Load a local validator private key and verify it matches registered public metadata."""
    priv_path = _resolve_key_file(keys_dir, validator_id, ".private.pem")
    if not priv_path.is_file():
        raise LedgerSigningError(f"Private key file not found for validator '{validator_id}'.")

    try:
        pem_data = priv_path.read_text(encoding="ascii")
    except OSError:
        raise LedgerSigningError(f"Unable to read private key file for validator '{validator_id}'.")

    private_key = load_ed25519_private_key_pem(pem_data)
    derived_public_key = private_key.public_key()
    derived_b64 = export_public_key_b64(derived_public_key)
    derived_fp = public_key_fingerprint(derived_public_key)

    if expected_public_key_b64 is not None:
        # Validate expected key format cleanly before comparing.
        load_ed25519_public_key_b64(expected_public_key_b64)
        if derived_b64 != expected_public_key_b64.strip():
            raise LedgerSigningError(
                f"Private key for validator '{validator_id}' does not match registered public key."
            )

    if expected_fingerprint is not None:
        if derived_fp != expected_fingerprint.strip().lower():
            raise LedgerSigningError(
                f"Private key for validator '{validator_id}' does not match registered fingerprint."
            )

    return private_key
