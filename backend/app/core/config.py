"""Application configuration loaded from environment variables using python-dotenv and Pydantic."""

import base64
import binascii
from functools import lru_cache
import os
from pathlib import Path
from typing import List, Optional

from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.engine import URL

from app.core.evidence_validation import (
    DEFAULT_ALLOWED_EVIDENCE_EXTENSIONS,
    DEFAULT_ALLOWED_EVIDENCE_MIME_TYPES,
    EvidenceCategory,
)
from app.core.ledger.canonical import (
    DEFAULT_POA_LEDGER_ENABLED,
    DEFAULT_POA_QUORUM,
    DEFAULT_POA_VALIDATOR_COUNT,
)

# backend/ directory (two levels above app/core/config.py)
BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT = BACKEND_DIR.parent
ENV_FILE = BACKEND_DIR / ".env"
# Default private storage lives strictly outside backend/app/ and is never served statically.
DEFAULT_ENCRYPTED_STORAGE_DIR = PROJECT_ROOT / "private_storage" / "encrypted_evidence"
DEFAULT_VALIDATOR_KEYS_DIR = PROJECT_ROOT / "private_storage" / "validator_keys"

# Load variables from backend/.env into process environment without overriding
# variables already set in the operating system shell.
load_dotenv(dotenv_path=ENV_FILE, override=False)


def _parse_bool(value: Optional[str], default: bool = False) -> bool:
    """Convert common string boolean values from environment variables."""
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_origins(value: Optional[str]) -> List[str]:
    """Parse a comma-separated list of CORS origins."""
    if not value:
        return ["http://localhost:5173", "http://127.0.0.1:5173"]
    return [origin.strip() for origin in value.split(",") if origin.strip()]


def _parse_csv_list(value: Optional[str], default: List[str], *, lower: bool = True) -> List[str]:
    """Parse a comma-separated environment list with fallback defaults."""
    if not value or not value.strip():
        return list(default)
    items = [item.strip() for item in value.split(",") if item.strip()]
    if not items:
        return list(default)
    return [item.lower() for item in items] if lower else items


class Settings(BaseModel):
    """Validated runtime configuration for the BEAF-X backend."""

    app_name: str = Field(default="BEAF-X API", min_length=1)
    app_version: str = Field(default="0.2.0", min_length=1)
    app_env: str = Field(default="development")
    debug: bool = Field(default=False)

    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8000, ge=1, le=65535)
    allowed_origins: List[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )

    postgres_host: str = Field(default="localhost")
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    postgres_db: str = Field(default="beaf_x")
    postgres_user: str = Field(default="postgres")
    postgres_password: Optional[str] = Field(default=None)
    database_url: Optional[str] = Field(default=None)
    db_echo: bool = Field(default=False)

    # Phase 2: JWT authentication settings (loaded from environment variables)
    jwt_secret_key: Optional[str] = Field(default=None)
    jwt_algorithm: str = Field(default="HS256", min_length=1)
    access_token_expire_minutes: int = Field(default=30, ge=1, le=1440)

    # Phase 3 (Module 3.3 + Multimedia Enhancement): Evidence upload limits
    max_upload_size_bytes: int = Field(
        default=100 * 1024 * 1024, ge=1, le=2 * 1024 * 1024 * 1024
    )
    max_document_size_bytes: int = Field(
        default=25 * 1024 * 1024, ge=1, le=2 * 1024 * 1024 * 1024
    )
    max_image_size_bytes: int = Field(
        default=25 * 1024 * 1024, ge=1, le=2 * 1024 * 1024 * 1024
    )
    max_audio_size_bytes: int = Field(
        default=50 * 1024 * 1024, ge=1, le=2 * 1024 * 1024 * 1024
    )
    max_archive_size_bytes: int = Field(
        default=50 * 1024 * 1024, ge=1, le=2 * 1024 * 1024 * 1024
    )
    max_video_size_bytes: int = Field(
        default=100 * 1024 * 1024, ge=1, le=2 * 1024 * 1024 * 1024
    )
    max_forensic_size_bytes: int = Field(
        default=100 * 1024 * 1024, ge=1, le=2 * 1024 * 1024 * 1024
    )
    allowed_evidence_extensions: List[str] = Field(
        default_factory=lambda: list(DEFAULT_ALLOWED_EVIDENCE_EXTENSIONS)
    )
    allowed_evidence_mime_types: List[str] = Field(
        default_factory=lambda: list(DEFAULT_ALLOWED_EVIDENCE_MIME_TYPES)
    )

    # Phase 3.4: AES-256-GCM envelope encryption & private storage settings
    master_kek_base64: Optional[str] = Field(default=None)
    master_kek_version: str = Field(default="v1", min_length=1, max_length=32)
    encrypted_storage_dir: str = Field(
        default_factory=lambda: str(DEFAULT_ENCRYPTED_STORAGE_DIR)
    )

    # Phase 3.5: Optional IPFS (Kubo RPC) ciphertext storage settings
    ipfs_enabled: bool = Field(default=False)
    ipfs_required: bool = Field(default=False)
    ipfs_provider: str = Field(default="kubo", min_length=1, max_length=32)
    ipfs_api_url: str = Field(default="http://127.0.0.1:5001", min_length=1)
    ipfs_timeout_seconds: float = Field(default=15.0, ge=1.0, le=300.0)
    ipfs_max_retries: int = Field(default=2, ge=0, le=5)
    ipfs_retry_backoff_seconds: float = Field(default=0.5, ge=0.0, le=10.0)
    ipfs_api_token: Optional[str] = Field(default=None)

    # Phase 3.6: Permissioned PoA-style ledger prototype (4 validators, quorum 3)
    poa_ledger_enabled: bool = Field(default=DEFAULT_POA_LEDGER_ENABLED)
    poa_validator_count: int = Field(default=DEFAULT_POA_VALIDATOR_COUNT, ge=4, le=100)
    poa_quorum: int = Field(default=DEFAULT_POA_QUORUM, ge=1, le=100)
    poa_validator_keys_dir: str = Field(
        default_factory=lambda: str(DEFAULT_VALIDATOR_KEYS_DIR)
    )

    def get_validator_keys_path(self) -> Path:
        """Return resolved protected local directory for validator private keys."""
        return Path(self.poa_validator_keys_dir).expanduser().resolve()

    @property
    def is_encryption_configured(self) -> bool:
        """Return True when MASTER_KEK_BASE64 decodes cleanly to exactly 32 bytes."""
        try:
            self.get_master_kek_bytes()
            return True
        except ValueError:
            return False

    def get_master_kek_bytes(self) -> bytes:
        """Decode and validate the 256-bit (32-byte) master Key Encryption Key.

        Never includes the raw key value in any error message.
        """
        if not self.master_kek_base64 or not self.master_kek_base64.strip():
            raise ValueError(
                "MASTER_KEK_BASE64 is not configured. Set a base64-encoded 32-byte key in backend/.env."
            )
        try:
            kek = base64.b64decode(self.master_kek_base64.strip(), validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("MASTER_KEK_BASE64 is not valid base64.")
        if len(kek) != 32:
            raise ValueError(
                "MASTER_KEK_BASE64 must decode to exactly 32 bytes (256 bits) for AES-256-GCM."
            )
        return kek

    def get_encrypted_storage_path(self) -> Path:
        """Return resolved private directory for storing encrypted evidence blobs."""
        return Path(self.encrypted_storage_dir).expanduser().resolve()

    def get_max_upload_size_for_category(self, category: str) -> int:
        """Return effective max byte limit respecting both global and category caps."""
        category_limits = {
            EvidenceCategory.DOCUMENTS.value: self.max_document_size_bytes,
            EvidenceCategory.IMAGES.value: self.max_image_size_bytes,
            EvidenceCategory.AUDIO.value: self.max_audio_size_bytes,
            EvidenceCategory.ARCHIVES.value: self.max_archive_size_bytes,
            EvidenceCategory.VIDEOS.value: self.max_video_size_bytes,
            EvidenceCategory.FORENSIC_SYSTEM.value: self.max_forensic_size_bytes,
        }
        return min(self.max_upload_size_bytes, category_limits.get(category, self.max_upload_size_bytes))

    @field_validator("app_env")
    @classmethod
    def normalize_env(cls, value: str) -> str:
        return value.strip().lower() or "development"

    @field_validator("jwt_algorithm")
    @classmethod
    def validate_jwt_algorithm(cls, value: str) -> str:
        allowed = {"HS256", "HS384", "HS512"}
        normalized = value.strip().upper()
        if normalized not in allowed:
            raise ValueError(f"JWT_ALGORITHM must be one of {sorted(allowed)}.")
        return normalized

    @property
    def is_jwt_configured(self) -> bool:
        """Return True when a strong JWT signing secret (>= 32 chars) is configured."""
        return bool(self.jwt_secret_key and len(self.jwt_secret_key.strip()) >= 32)

    @property
    def is_database_configured(self) -> bool:
        """Return True when either DATABASE_URL or all PostgreSQL fields are set."""
        if self.database_url and self.database_url.strip():
            return True
        return bool(
            self.postgres_host
            and self.postgres_db
            and self.postgres_user
            and self.postgres_password
        )

    def build_database_url(self) -> Optional[URL | str]:
        """Build a SQLAlchemy database URL safely without hardcoding credentials."""
        if self.database_url and self.database_url.strip():
            return self.database_url.strip()

        if not self.is_database_configured:
            return None

        # URL.create safely escapes special characters inside passwords.
        return URL.create(
            drivername="postgresql+psycopg",
            username=self.postgres_user,
            password=self.postgres_password,
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Create and cache validated settings loaded from environment variables."""
    return Settings(
        app_name=os.getenv("APP_NAME", "BEAF-X API"),
        app_version=os.getenv("APP_VERSION", "0.2.0"),
        app_env=os.getenv("APP_ENV", "development"),
        debug=_parse_bool(os.getenv("DEBUG"), default=False),
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "8000")),
        allowed_origins=_parse_origins(os.getenv("ALLOWED_ORIGINS")),
        postgres_host=os.getenv("POSTGRES_HOST", "localhost"),
        postgres_port=int(os.getenv("POSTGRES_PORT", "5432")),
        postgres_db=os.getenv("POSTGRES_DB", "beaf_x"),
        postgres_user=os.getenv("POSTGRES_USER", "postgres"),
        postgres_password=os.getenv("POSTGRES_PASSWORD") or None,
        database_url=os.getenv("DATABASE_URL") or None,
        db_echo=_parse_bool(os.getenv("DB_ECHO"), default=False),
        jwt_secret_key=os.getenv("JWT_SECRET_KEY") or None,
        jwt_algorithm=os.getenv("JWT_ALGORITHM", "HS256"),
        access_token_expire_minutes=int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30")),
        max_upload_size_bytes=int(os.getenv("MAX_UPLOAD_SIZE_BYTES", str(100 * 1024 * 1024))),
        max_document_size_bytes=int(os.getenv("MAX_DOCUMENT_SIZE_BYTES", str(25 * 1024 * 1024))),
        max_image_size_bytes=int(os.getenv("MAX_IMAGE_SIZE_BYTES", str(25 * 1024 * 1024))),
        max_audio_size_bytes=int(os.getenv("MAX_AUDIO_SIZE_BYTES", str(50 * 1024 * 1024))),
        max_archive_size_bytes=int(os.getenv("MAX_ARCHIVE_SIZE_BYTES", str(50 * 1024 * 1024))),
        max_video_size_bytes=int(os.getenv("MAX_VIDEO_SIZE_BYTES", str(100 * 1024 * 1024))),
        max_forensic_size_bytes=int(os.getenv("MAX_FORENSIC_SIZE_BYTES", str(100 * 1024 * 1024))),
        allowed_evidence_extensions=[
            ext if ext.startswith(".") else f".{ext}"
            for ext in _parse_csv_list(
                os.getenv("ALLOWED_EVIDENCE_EXTENSIONS"),
                DEFAULT_ALLOWED_EVIDENCE_EXTENSIONS,
                lower=True,
            )
        ],
        allowed_evidence_mime_types=_parse_csv_list(
            os.getenv("ALLOWED_EVIDENCE_MIME_TYPES"),
            DEFAULT_ALLOWED_EVIDENCE_MIME_TYPES,
            lower=True,
        ),
        master_kek_base64=os.getenv("MASTER_KEK_BASE64") or None,
        master_kek_version=os.getenv("MASTER_KEK_VERSION", "v1").strip() or "v1",
        encrypted_storage_dir=(
            os.getenv("ENCRYPTED_STORAGE_DIR", str(DEFAULT_ENCRYPTED_STORAGE_DIR)).strip()
            or str(DEFAULT_ENCRYPTED_STORAGE_DIR)
        ),
        ipfs_enabled=_parse_bool(os.getenv("IPFS_ENABLED"), default=False),
        ipfs_required=_parse_bool(os.getenv("IPFS_REQUIRED"), default=False),
        ipfs_provider=os.getenv("IPFS_PROVIDER", "kubo").strip().lower() or "kubo",
        ipfs_api_url=os.getenv("IPFS_API_URL", "http://127.0.0.1:5001").strip(),
        ipfs_timeout_seconds=float(os.getenv("IPFS_TIMEOUT_SECONDS", "15.0")),
        ipfs_max_retries=int(os.getenv("IPFS_MAX_RETRIES", "2")),
        ipfs_retry_backoff_seconds=float(os.getenv("IPFS_RETRY_BACKOFF_SECONDS", "0.5")),
        ipfs_api_token=os.getenv("IPFS_API_TOKEN") or None,
        poa_ledger_enabled=_parse_bool(
            os.getenv("POA_LEDGER_ENABLED"), default=DEFAULT_POA_LEDGER_ENABLED
        ),
        poa_validator_count=int(
            os.getenv("POA_VALIDATOR_COUNT", str(DEFAULT_POA_VALIDATOR_COUNT))
        ),
        poa_quorum=int(os.getenv("POA_QUORUM", str(DEFAULT_POA_QUORUM))),
        poa_validator_keys_dir=(
            os.getenv("POA_VALIDATOR_KEYS_DIR", str(DEFAULT_VALIDATOR_KEYS_DIR)).strip()
            or str(DEFAULT_VALIDATOR_KEYS_DIR)
        ),
    )


settings = get_settings()
