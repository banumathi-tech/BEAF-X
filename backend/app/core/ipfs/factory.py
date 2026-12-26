"""Factory selecting the configured IPFS storage provider."""

from pathlib import Path

from app.core.config import settings
from app.core.ipfs.base import (
    IPFSStorageProvider,
    IPFSUnavailableError,
    IPFSUploadResult,
)
from app.core.ipfs.kubo import KuboRPCProvider


class DisabledIPFSProvider(IPFSStorageProvider):
    """No-op provider used when `IPFS_ENABLED=false` (local encrypted storage only)."""

    provider_name = "disabled"

    def is_available(self) -> bool:
        return False

    def add_ciphertext(self, file_path: Path, *, filename: str) -> IPFSUploadResult:
        raise IPFSUnavailableError("IPFS integration is disabled.")

    def fetch_ciphertext_to_path(
        self, cid: str, dest_path: Path, *, max_bytes: int
    ) -> int:
        raise IPFSUnavailableError("IPFS integration is disabled.")

    def pin(self, cid: str) -> bool:
        return False

    def unpin(self, cid: str) -> bool:
        return False


def get_ipfs_provider() -> IPFSStorageProvider:
    """Instantiate the configured IPFS provider based on environment settings."""
    if not settings.ipfs_enabled:
        return DisabledIPFSProvider()

    provider = settings.ipfs_provider.strip().lower()
    if provider == "kubo":
        return KuboRPCProvider(
            api_url=settings.ipfs_api_url,
            timeout_seconds=settings.ipfs_timeout_seconds,
            max_retries=settings.ipfs_max_retries,
            retry_backoff_seconds=settings.ipfs_retry_backoff_seconds,
            api_token=settings.ipfs_api_token,
        )

    return DisabledIPFSProvider()
