"""AES-256-GCM envelope encryption and private ciphertext storage service (Phase 3.4).

Architecture:
- Every uploaded evidence file gets a unique, random 256-bit Data Encryption Key (DEK)
  and a unique 96-bit GCM nonce generated via the OS CSPRNG (`os.urandom`).
- Evidence bytes are encrypted incrementally using `cryptography`'s streaming
  `Cipher(algorithms.AES(dek), modes.GCM(nonce))` API so large files are never
  loaded entirely into RAM.
- Each DEK is wrapped (encrypted) with AES-256-GCM using the 256-bit master
  Key Encryption Key (KEK) loaded from environment variables, binding `key_version`
  as Additional Authenticated Data (AAD).
- Only the wrapped DEK, nonces, GCM authentication tag, key version, and an
  unpredictable relative ciphertext filename are persisted in PostgreSQL.
  Plaintext DEKs and the KEK are NEVER stored in the database, logged, or returned.

Key backup & rotation notes:
- Back up `MASTER_KEK_BASE64` securely offline (e.g., encrypted password vault or
  hardware security module). Loss of the KEK renders all wrapped DEKs unrecoverable.
- To rotate KEKs cleanly in future versions, retain previous KEKs indexed by
  `key_version` and re-wrap only the stored DEKs without re-encrypting large
  ciphertext blobs.
"""

import base64
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENCRYPTION_ALGORITHM = "AES-256-GCM"
DEK_SIZE_BYTES = 32  # 256 bits
GCM_NONCE_SIZE_BYTES = 12  # 96 bits (recommended NIST SP 800-38D length)
GCM_TAG_SIZE_BYTES = 16  # 128 bits
CRYPTO_CHUNK_SIZE = 64 * 1024  # 64 KiB streaming chunk


class EncryptionConfigError(RuntimeError):
    """Raised when the master KEK or storage directory is missing or invalid."""


class DecryptionError(RuntimeError):
    """Raised when DEK unwrapping or AES-256-GCM authentication fails."""


class IntegrityVerificationError(RuntimeError):
    """Raised when decrypted plaintext SHA-256 does not match the registered hash."""


def generate_dek() -> bytes:
    """Generate a unique cryptographically secure 256-bit Data Encryption Key."""
    return os.urandom(DEK_SIZE_BYTES)


def generate_nonce() -> bytes:
    """Generate a unique cryptographically secure 96-bit AES-GCM nonce."""
    return os.urandom(GCM_NONCE_SIZE_BYTES)


def b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64_decode(encoded: str) -> bytes:
    return base64.b64decode(encoded.encode("ascii"), validate=True)


def wrap_dek(dek: bytes, kek: bytes, *, key_version: str) -> tuple[str, str]:
    """Wrap a 256-bit DEK with the master KEK using AES-256-GCM.

    Binds `key_version` as AAD so wrapped DEKs cannot be transplanted across versions.
    Returns (wrapped_dek_b64, wrapping_nonce_b64).
    """
    if len(dek) != DEK_SIZE_BYTES:
        raise ValueError("DEK must be exactly 32 bytes.")
    if len(kek) != DEK_SIZE_BYTES:
        raise EncryptionConfigError("Master KEK must be exactly 32 bytes.")

    wrapping_nonce = generate_nonce()
    aad = key_version.encode("utf-8")
    wrapped_bytes = AESGCM(kek).encrypt(wrapping_nonce, dek, aad)
    return b64_encode(wrapped_bytes), b64_encode(wrapping_nonce)


def unwrap_dek(
    wrapped_dek_b64: str,
    wrapping_nonce_b64: str,
    kek: bytes,
    *,
    key_version: str,
) -> bytes:
    """Unwrap a stored DEK using the master KEK and bound `key_version` AAD."""
    if len(kek) != DEK_SIZE_BYTES:
        raise EncryptionConfigError("Master KEK must be exactly 32 bytes.")

    try:
        wrapped_bytes = b64_decode(wrapped_dek_b64)
        wrapping_nonce = b64_decode(wrapping_nonce_b64)
        aad = key_version.encode("utf-8")
        dek = AESGCM(kek).decrypt(wrapping_nonce, wrapped_bytes, aad)
    except (InvalidTag, ValueError):
        raise DecryptionError("Unable to unwrap evidence encryption key.")

    if len(dek) != DEK_SIZE_BYTES:
        raise DecryptionError("Unwrapped evidence encryption key has unexpected length.")
    return dek


def ensure_storage_dir(storage_dir: Path) -> Path:
    """Create the private encrypted storage directory if it does not exist."""
    resolved = storage_dir.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def resolve_ciphertext_path(storage_dir: Path, relative_filename: str) -> Path:
    """Resolve a stored relative filename strictly inside `storage_dir`."""
    if not relative_filename or "/" in relative_filename or "\\" in relative_filename:
        raise DecryptionError("Invalid encrypted storage reference.")

    base_dir = storage_dir.resolve()
    candidate = (base_dir / relative_filename).resolve()
    if not candidate.is_relative_to(base_dir) or candidate == base_dir:
        raise DecryptionError("Invalid encrypted storage reference.")
    return candidate


def create_unique_ciphertext_file(storage_dir: Path) -> tuple[str, Path]:
    """Reserve an unpredictable, non-overwriting `.enc` file inside `storage_dir`."""
    base_dir = ensure_storage_dir(storage_dir)
    for _ in range(10):
        filename = f"{secrets.token_hex(24)}.enc"
        full_path = base_dir / filename
        try:
            # Exclusive creation guarantees we never overwrite an existing file.
            fd = os.open(full_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            return filename, full_path
        except FileExistsError:
            continue
    raise EncryptionConfigError("Could not allocate a unique encrypted storage file.")


def cleanup_file(path: Path | None) -> None:
    """Safely remove a temporary or partial file without raising if already absent."""
    if path is None:
        return
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


class StreamingEvidenceEncryptor:
    """Incrementally encrypts evidence bytes into a private file using AES-256-GCM."""

    def __init__(self, storage_dir: Path) -> None:
        self._storage_dir = storage_dir
        self._dek = generate_dek()
        self._nonce = generate_nonce()
        self._cipher = Cipher(algorithms.AES(self._dek), modes.GCM(self._nonce))
        self._encryptor = self._cipher.encryptor()
        self.relative_filename, self.ciphertext_path = create_unique_ciphertext_file(storage_dir)
        self._file = open(self.ciphertext_path, "wb")
        self.ciphertext_size = 0
        self._closed = False
        self._finalized = False

    def write_chunk(self, plaintext_chunk: bytes) -> None:
        """Encrypt and write a single bounded plaintext chunk to disk."""
        encrypted = self._encryptor.update(plaintext_chunk)
        if encrypted:
            self._file.write(encrypted)
            self.ciphertext_size += len(encrypted)

    def finalize_and_wrap(self, kek: bytes, *, key_version: str) -> dict[str, str | int]:
        """Finalize AES-256-GCM encryption, fsync ciphertext, and wrap the DEK."""
        try:
            tail = self._encryptor.finalize()
            if tail:
                self._file.write(tail)
                self.ciphertext_size += len(tail)
            self._file.flush()
            os.fsync(self._file.fileno())
            self._file.close()
            self._closed = True
            self._finalized = True

            tag = self._encryptor.tag
            wrapped_dek_b64, wrapping_nonce_b64 = wrap_dek(
                self._dek, kek, key_version=key_version
            )
            return {
                "encryption_algorithm": ENCRYPTION_ALGORITHM,
                "encryption_nonce": b64_encode(self._nonce),
                "authentication_tag": b64_encode(tag),
                "wrapped_dek": wrapped_dek_b64,
                "dek_wrapping_nonce": wrapping_nonce_b64,
                "key_version": key_version,
                "encrypted_storage_path": self.relative_filename,
                "ciphertext_size": self.ciphertext_size,
            }
        except Exception:
            self.abort()
            raise

    def abort(self) -> None:
        """Close the stream and delete any partial/incomplete ciphertext file."""
        if not self._closed:
            try:
                self._file.close()
            except OSError:
                pass
            self._closed = True
        if not self._finalized:
            cleanup_file(self.ciphertext_path)

    def discard_committed_file(self) -> None:
        """Delete the finalized ciphertext file (e.g., if the DB commit fails)."""
        cleanup_file(self.ciphertext_path)


def decrypt_ciphertext_path_to_tempfile(
    *,
    ciphertext_path: Path,
    encryption_nonce_b64: str,
    authentication_tag_b64: str,
    wrapped_dek_b64: str,
    dek_wrapping_nonce_b64: str,
    key_version: str,
    expected_sha256: str,
    kek: bytes,
) -> Path:
    """Decrypt a validated local ciphertext Path to a temp file with full verification.

    Shared by both local fallback storage and temporary ciphertext files fetched
    from IPFS by CID. Guarantees:
    - Never returns a path unless BOTH AES-256-GCM authentication AND SHA-256
      integrity verification succeed.
    - Deletes the temporary plaintext file immediately on any error.
    """
    if not ciphertext_path.is_file():
        raise DecryptionError("Encrypted evidence artifact is missing from storage.")

    dek = unwrap_dek(
        wrapped_dek_b64,
        dek_wrapping_nonce_b64,
        kek,
        key_version=key_version,
    )

    try:
        nonce = b64_decode(encryption_nonce_b64)
        tag = b64_decode(authentication_tag_b64)
        if len(nonce) != GCM_NONCE_SIZE_BYTES or len(tag) != GCM_TAG_SIZE_BYTES:
            raise DecryptionError("Stored encryption metadata is malformed.")
        decryptor = Cipher(algorithms.AES(dek), modes.GCM(nonce, tag)).decryptor()
    except (ValueError, TypeError):
        raise DecryptionError("Stored encryption metadata is malformed.")

    tmp_fd, tmp_name = tempfile.mkstemp(prefix="beafx_dec_", suffix=".tmp")
    tmp_path = Path(tmp_name)
    hasher = hashlib.sha256()

    try:
        with os.fdopen(tmp_fd, "wb") as out_file, open(ciphertext_path, "rb") as in_file:
            while True:
                chunk = in_file.read(CRYPTO_CHUNK_SIZE)
                if not chunk:
                    break
                plaintext_chunk = decryptor.update(chunk)
                if plaintext_chunk:
                    hasher.update(plaintext_chunk)
                    out_file.write(plaintext_chunk)

            tail = decryptor.finalize()
            if tail:
                hasher.update(tail)
                out_file.write(tail)
            out_file.flush()
    except InvalidTag:
        cleanup_file(tmp_path)
        raise DecryptionError("Encrypted evidence failed GCM authentication check.")
    except DecryptionError:
        cleanup_file(tmp_path)
        raise
    except Exception:
        cleanup_file(tmp_path)
        raise DecryptionError("Unable to decrypt evidence artifact.")

    computed_sha256 = hasher.hexdigest()
    if not hmac.compare_digest(computed_sha256, expected_sha256.lower()):
        cleanup_file(tmp_path)
        raise IntegrityVerificationError(
            "Decrypted evidence SHA-256 hash does not match the registered hash."
        )

    return tmp_path


def decrypt_evidence_to_tempfile(
    *,
    storage_dir: Path,
    relative_filename: str,
    encryption_nonce_b64: str,
    authentication_tag_b64: str,
    wrapped_dek_b64: str,
    dek_wrapping_nonce_b64: str,
    key_version: str,
    expected_sha256: str,
    kek: bytes,
) -> Path:
    """Resolve local private ciphertext path and decrypt with GCM + SHA-256 checks.

    Kept backward-compatible for all existing Phase 3.4 callers.
    """
    ciphertext_path = resolve_ciphertext_path(storage_dir, relative_filename)
    return decrypt_ciphertext_path_to_tempfile(
        ciphertext_path=ciphertext_path,
        encryption_nonce_b64=encryption_nonce_b64,
        authentication_tag_b64=authentication_tag_b64,
        wrapped_dek_b64=wrapped_dek_b64,
        dek_wrapping_nonce_b64=dek_wrapping_nonce_b64,
        key_version=key_version,
        expected_sha256=expected_sha256,
        kek=kek,
    )
