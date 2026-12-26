"""Lightweight local IPFS Kubo HTTP RPC provider using httpx.

Security notes:
- Bind Kubo RPC (`5001`) strictly to `127.0.0.1` — never expose it publicly.
- Only encrypted `.enc` ciphertext files with unpredictable names are uploaded.
- Uses streaming disk-based upload/download with bounded timeouts and retries.
- Never buffers entire large evidence files in RAM.
"""

from pathlib import Path
import time
from urllib.parse import urlparse

import httpx

from app.core.ipfs.base import (
    IPFSNotFoundError,
    IPFSRetrievalError,
    IPFSSizeLimitError,
    IPFSStorageProvider,
    IPFSUnavailableError,
    IPFSUploadError,
    IPFSUploadResult,
    validate_cid_format,
)

IPFS_STREAM_CHUNK_SIZE = 64 * 1024  # 64 KiB chunk size for low RAM usage


def _validate_api_url(api_url: str) -> str:
    cleaned = api_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("IPFS_API_URL must be a valid http:// or https:// URL.")
    return cleaned


class KuboRPCProvider(IPFSStorageProvider):
    """IPFS provider communicating with a local Kubo daemon over HTTP RPC."""

    provider_name = "kubo"

    def __init__(
        self,
        *,
        api_url: str = "http://127.0.0.1:5001",
        timeout_seconds: float = 15.0,
        max_retries: int = 2,
        retry_backoff_seconds: float = 0.5,
        api_token: str | None = None,
    ) -> None:
        self._api_url = _validate_api_url(api_url)
        self._timeout = httpx.Timeout(timeout_seconds, connect=min(5.0, timeout_seconds))
        self._max_retries = max(0, int(max_retries))
        self._retry_backoff = max(0.0, float(retry_backoff_seconds))
        self._headers = (
            {"Authorization": f"Bearer {api_token.strip()}"}
            if api_token and api_token.strip()
            else {}
        )

    def _endpoint(self, path: str) -> str:
        return f"{self._api_url}{path}"

    def _sleep_backoff(self, attempt: int) -> None:
        if self._retry_backoff > 0:
            time.sleep(self._retry_backoff * (2 ** attempt))

    def is_available(self) -> bool:
        """Check whether the local Kubo RPC API responds to `/api/v0/id`."""
        try:
            with httpx.Client(
                timeout=httpx.Timeout(min(3.0, self._timeout.read or 3.0)),
                headers=self._headers,
            ) as client:
                response = client.post(self._endpoint("/api/v0/id"))
                return response.status_code == 200
        except httpx.HTTPError:
            return False

    def add_ciphertext(self, file_path: Path, *, filename: str) -> IPFSUploadResult:
        """Stream an encrypted `.enc` file from disk to Kubo `/api/v0/add?pin=true`."""
        if not file_path.is_file():
            raise IPFSUploadError("Encrypted artifact file is missing for IPFS upload.")
        if not filename.endswith(".enc") or "/" in filename or "\\" in filename:
            raise IPFSUploadError("Refusing to upload a non-ciphertext filename to IPFS.")

        last_error: str = "ipfs_upload_failed"
        for attempt in range(self._max_retries + 1):
            try:
                with httpx.Client(timeout=self._timeout, headers=self._headers) as client:
                    with open(file_path, "rb") as stream:
                        response = client.post(
                            self._endpoint("/api/v0/add"),
                            params={"pin": "true", "cid-version": "1"},
                            files={"file": (filename, stream, "application/octet-stream")},
                        )

                if response.status_code >= 500:
                    last_error = f"ipfs_server_error_{response.status_code}"
                    if attempt < self._max_retries:
                        self._sleep_backoff(attempt)
                        continue
                    raise IPFSUploadError(f"IPFS upload failed ({last_error}).")

                if response.status_code != 200:
                    raise IPFSUploadError(
                        f"IPFS upload rejected (HTTP {response.status_code})."
                    )

                try:
                    # Kubo returns JSON (or NDJSON for multiple entries); read last non-empty line.
                    lines = [ln for ln in response.text.splitlines() if ln.strip()]
                    if not lines:
                        raise ValueError("Empty response body.")
                    payload = httpx.Response(200, text=lines[-1]).json()
                except ValueError:
                    raise IPFSUploadError("IPFS returned an invalid upload response.")

                raw_cid = payload.get("Hash") if isinstance(payload, dict) else None
                try:
                    cid = validate_cid_format(str(raw_cid or ""))
                except IPFSRetrievalError:
                    raise IPFSUploadError("IPFS returned an invalid CID.")

                raw_size = payload.get("Size")
                try:
                    reported_size = int(raw_size) if raw_size is not None else file_path.stat().st_size
                except (TypeError, ValueError):
                    reported_size = file_path.stat().st_size

                return IPFSUploadResult(
                    cid=cid,
                    provider=self.provider_name,
                    pinned=True,
                    size=reported_size,
                )
            except httpx.RequestError:
                last_error = "ipfs_unreachable"
                if attempt < self._max_retries:
                    self._sleep_backoff(attempt)
                    continue
                raise IPFSUnavailableError("IPFS Kubo RPC endpoint is unreachable.")

        raise IPFSUploadError(f"IPFS upload failed ({last_error}).")

    def fetch_ciphertext_to_path(
        self, cid: str, dest_path: Path, *, max_bytes: int
    ) -> int:
        """Stream ciphertext for `cid` from Kubo `/api/v0/cat` directly to `dest_path`."""
        valid_cid = validate_cid_format(cid)
        if max_bytes <= 0:
            raise IPFSSizeLimitError("Maximum retrieval size must be positive.")

        for attempt in range(self._max_retries + 1):
            bytes_written = 0
            try:
                with httpx.Client(timeout=self._timeout, headers=self._headers) as client:
                    with client.stream(
                        "POST",
                        self._endpoint("/api/v0/cat"),
                        params={"arg": valid_cid},
                    ) as response:
                        if response.status_code == 404:
                            raise IPFSNotFoundError("Requested CID was not found in IPFS.")
                        if response.status_code >= 500:
                            if attempt < self._max_retries:
                                self._sleep_backoff(attempt)
                                continue
                            raise IPFSRetrievalError(
                                f"IPFS retrieval failed (HTTP {response.status_code})."
                            )
                        if response.status_code != 200:
                            raise IPFSRetrievalError(
                                f"IPFS retrieval failed (HTTP {response.status_code})."
                            )

                        with open(dest_path, "wb") as out_file:
                            for chunk in response.iter_bytes(IPFS_STREAM_CHUNK_SIZE):
                                if not chunk:
                                    continue
                                bytes_written += len(chunk)
                                if bytes_written > max_bytes:
                                    raise IPFSSizeLimitError(
                                        "Retrieved IPFS ciphertext exceeds expected size limit."
                                    )
                                out_file.write(chunk)
                            out_file.flush()

                if bytes_written == 0:
                    raise IPFSNotFoundError("IPFS returned an empty ciphertext stream.")
                return bytes_written
            except (IPFSSizeLimitError, IPFSNotFoundError):
                dest_path.unlink(missing_ok=True)
                raise
            except httpx.RequestError:
                dest_path.unlink(missing_ok=True)
                if attempt < self._max_retries:
                    self._sleep_backoff(attempt)
                    continue
                raise IPFSUnavailableError("IPFS Kubo RPC endpoint is unreachable.")
            except IPFSRetrievalError:
                dest_path.unlink(missing_ok=True)
                raise

        dest_path.unlink(missing_ok=True)
        raise IPFSRetrievalError("IPFS retrieval failed.")

    def pin(self, cid: str) -> bool:
        """Pin an existing CID on the local Kubo node."""
        valid_cid = validate_cid_format(cid)
        try:
            with httpx.Client(timeout=self._timeout, headers=self._headers) as client:
                response = client.post(
                    self._endpoint("/api/v0/pin/add"),
                    params={"arg": valid_cid},
                )
                return response.status_code == 200
        except httpx.HTTPError:
            return False

    def unpin(self, cid: str) -> bool:
        """Best-effort unpin of a CID on the local Kubo node."""
        try:
            valid_cid = validate_cid_format(cid)
            with httpx.Client(timeout=self._timeout, headers=self._headers) as client:
                response = client.post(
                    self._endpoint("/api/v0/pin/rm"),
                    params={"arg": valid_cid},
                )
                return response.status_code == 200
        except (IPFSRetrievalError, httpx.HTTPError):
            return False
