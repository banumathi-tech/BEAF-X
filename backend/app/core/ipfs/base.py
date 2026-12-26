"""Abstract interface, result types, and exceptions for BEAF-X IPFS providers."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
import enum
from pathlib import Path
import re

# Conservative CID pattern supporting CIDv0 (Qm...) and base32/base36/base58 CIDv1.
CID_PATTERN = re.compile(r"^[A-Za-z0-9]{20,128}$")


class StorageStatus(str, enum.Enum):
    """Durability states for encrypted evidence artifacts."""

    LOCAL_ONLY = "LOCAL_ONLY"
    IPFS_PINNED = "IPFS_PINNED"
    IPFS_FAILED = "IPFS_FAILED"


class IPFSStorageError(RuntimeError):
    """Base exception for sanitized IPFS provider errors."""


class IPFSUnavailableError(IPFSStorageError):
    """Raised when the IPFS provider is disabled or unreachable."""


class IPFSUploadError(IPFSStorageError):
    """Raised when uploading or pinning ciphertext to IPFS fails."""


class IPFSNotFoundError(IPFSStorageError):
    """Raised when a requested CID is unavailable or not found."""


class IPFSRetrievalError(IPFSStorageError):
    """Raised when downloading ciphertext from IPFS fails."""


class IPFSSizeLimitError(IPFSStorageError):
    """Raised when retrieved IPFS data exceeds the allowed byte limit."""


@dataclass(frozen=True)
class IPFSUploadResult:
    """Metadata returned by a successful ciphertext upload to IPFS."""

    cid: str
    provider: str
    pinned: bool
    size: int


def validate_cid_format(cid: str) -> str:
    """Reject empty or malformed CIDs before issuing HTTP requests."""
    cleaned = cid.strip() if isinstance(cid, str) else ""
    if not cleaned or not CID_PATTERN.fullmatch(cleaned):
        raise IPFSRetrievalError("Invalid IPFS CID format.")
    return cleaned


class IPFSStorageProvider(ABC):
    """Provider abstraction allowing Kubo RPC or future remote pinning backends.

    Contract:
    - Implementations must accept ONLY encrypted ciphertext files (`.enc`).
    - Implementations must stream disk-based transfers without loading whole
      large files into RAM.
    - Error messages must be sanitized and never include secrets or raw tokens.
    """

    provider_name: str

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if the provider endpoint responds as healthy."""

    @abstractmethod
    def add_ciphertext(self, file_path: Path, *, filename: str) -> IPFSUploadResult:
        """Upload and pin a local encrypted `.enc` file to IPFS."""

    @abstractmethod
    def fetch_ciphertext_to_path(
        self, cid: str, dest_path: Path, *, max_bytes: int
    ) -> int:
        """Stream ciphertext for `cid` into `dest_path` enforcing `max_bytes`."""

    @abstractmethod
    def pin(self, cid: str) -> bool:
        """Ensure `cid` is pinned by the provider."""

    @abstractmethod
    def unpin(self, cid: str) -> bool:
        """Best-effort unpin of `cid` (used for cleanup after DB failures)."""
