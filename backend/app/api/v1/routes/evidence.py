"""Digital evidence registration, encryption, IPFS storage, and retrieval endpoints.

Storage & security architecture (Phase 3.3 + 3.4 + 3.5):
- Validates uploaded multimedia and forensic files using layered checks
  (filename/extension, MIME compatibility, header magic bytes or explicit
  text/raw-binary policy).
- Streams uploads in bounded 64 KiB chunks to compute the original SHA-256 hash
  AND encrypt bytes simultaneously using AES-256-GCM with a unique random 256-bit
  Data Encryption Key (DEK) and unique 96-bit nonce.
- Wraps each DEK using AES-256-GCM with the environment-configured 256-bit
  master Key Encryption Key (KEK), binding `key_version` as AAD.
- Saves encrypted ciphertext locally as an unpredictable `<hex>.enc` file outside
  the served application tree (retained as fallback).
- When `IPFS_ENABLED=true`, uploads ONLY the encrypted `.enc` file to the
  configured IPFS provider (never plaintext, original filenames, DEKs, or KEKs).
  Note: storing a CID does NOT by itself guarantee long-term availability.
- Authorized downloads fetch ciphertext from IPFS when available (falling back
  to local encrypted storage if IPFS is unavailable or retrieval fails), verify
  BOTH the GCM authentication tag AND original SHA-256 hash before returning a
  single plaintext byte, and delete all temporary files afterward.
"""

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path as FsPath, PurePosixPath
import re
import tempfile
import uuid

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    HTTPException,
    Path,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, joinedload

from app.api.v1.routes.cases import ensure_case_access
from app.core.config import settings
from app.core.crypto import (
    CRYPTO_CHUNK_SIZE,
    DecryptionError,
    EncryptionConfigError,
    IntegrityVerificationError,
    StreamingEvidenceEncryptor,
    cleanup_file,
    decrypt_ciphertext_path_to_tempfile,
    decrypt_evidence_to_tempfile,
    resolve_ciphertext_path,
)
from app.core.evidence_validation import (
    EVIDENCE_FORMAT_SPECS,
    FormatSpec,
    validate_file_content_header,
)
from app.core.ipfs import (
    IPFSNotFoundError,
    IPFSRetrievalError,
    IPFSSizeLimitError,
    IPFSStorageError,
    IPFSUnavailableError,
    IPFSUploadError,
    StorageStatus,
    get_ipfs_provider,
)
from app.core.security import require_roles
from app.db.session import get_db
from app.models.case import Case
from app.models.evidence import Evidence, EvidenceStatus
from app.models.role import RoleEnum
from app.models.user import User
from app.schemas.evidence import EvidenceResponse

router = APIRouter(tags=["Evidence"])

CHUNK_SIZE = CRYPTO_CHUNK_SIZE  # 64 KiB streaming buffer (keeps RAM usage minimal)
HEADER_SAMPLE_SIZE = 512  # Bounded prefix sample used for magic-byte/text checks
CONTROL_CHARS_PATTERN = re.compile(r"[\x00-\x1f\x7f]")


def _to_evidence_response(record: Evidence) -> EvidenceResponse:
    return EvidenceResponse(
        id=record.id,
        evidence_number=record.evidence_number,
        case_id=record.case_id,
        original_filename=record.original_filename,
        file_extension=record.file_extension,
        mime_type=record.mime_type,
        file_size=record.file_size,
        sha256_hash=record.sha256_hash,
        registered_by=record.registered_by,
        registered_by_username=record.registrar.username if record.registrar else None,
        registered_at=record.registered_at,
        status=EvidenceStatus(record.status),
        evidence_category=record.evidence_category,
        detected_format=record.detected_format,
        validation_status=record.validation_status,
        is_encrypted=bool(record.encrypted_storage_path and record.wrapped_dek),
        encryption_algorithm=record.encryption_algorithm,
        key_version=record.key_version,
        ciphertext_size=record.ciphertext_size,
        ipfs_cid=record.ipfs_cid,
        ipfs_provider=record.ipfs_provider,
        storage_status=record.storage_status,
        ipfs_pinned=record.ipfs_pinned,
        ipfs_uploaded_at=record.ipfs_uploaded_at,
    )


def _sanitize_ipfs_error(exc: Exception) -> str:
    """Return a short safe error description suitable for DB storage."""
    if isinstance(exc, IPFSUnavailableError):
        return "IPFS provider unreachable"
    if isinstance(exc, IPFSNotFoundError):
        return "IPFS content unavailable"
    if isinstance(exc, IPFSSizeLimitError):
        return "IPFS ciphertext exceeded size limit"
    if isinstance(exc, IPFSUploadError):
        return "IPFS ciphertext upload failed"
    if isinstance(exc, IPFSRetrievalError):
        return "IPFS ciphertext retrieval failed"
    return exc.__class__.__name__


def _require_master_kek() -> tuple[bytes, str]:
    """Load and validate the master KEK from configuration without exposing secrets."""
    try:
        kek = settings.get_master_kek_bytes()
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Evidence encryption service is not properly configured.",
        )
    return kek, settings.master_kek_version


def _sanitize_filename_and_extension(raw_filename: str | None) -> tuple[str, str]:
    """Strip directory paths and control characters; validate extension allowlist."""
    if not raw_filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must include a valid filename.",
        )

    cleaned = CONTROL_CHARS_PATTERN.sub("", raw_filename).strip()
    basename = cleaned.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if not basename or basename in {".", ".."}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded filename is invalid.",
        )

    extension = PurePosixPath(basename).suffix.lower()
    if (
        not extension
        or extension not in settings.allowed_evidence_extensions
        or extension not in EVIDENCE_FORMAT_SPECS
    ):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Unsupported file extension.",
        )

    if len(basename) > 255:
        stem = basename[: 255 - len(extension)]
        basename = f"{stem}{extension}"

    return basename, extension


def _validate_mime_type(raw_mime_type: str | None, spec: FormatSpec) -> str:
    """Validate normalized MIME type against global allowlist and extension spec."""
    if not raw_mime_type:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Missing file MIME type.",
        )

    mime_type = raw_mime_type.split(";", 1)[0].strip().lower()
    if mime_type not in settings.allowed_evidence_mime_types:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Unsupported file MIME type.",
        )

    if mime_type not in spec.allowed_mime_types:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="File MIME type does not match the file extension.",
        )

    return mime_type


def _generate_evidence_number(timestamp: datetime) -> str:
    """Generate a unique backend-controlled evidence identifier."""
    return f"EVD-{timestamp.strftime('%Y%m%d')}-{uuid.uuid4().hex[:12].upper()}"


async def _stream_validate_hash_and_encrypt(
    upload: UploadFile,
    *,
    extension: str,
    max_bytes: int,
    kek: bytes,
    key_version: str,
) -> tuple[str, int, str, str, str, StreamingEvidenceEncryptor, dict[str, str | int]]:
    """Stream uploaded bytes in 64 KiB chunks to validate, hash, and AES-256-GCM encrypt."""
    hasher = hashlib.sha256()
    header_buf = bytearray()
    header_validated = False
    evidence_category = ""
    detected_format = ""
    validation_status = ""
    total_size = 0

    try:
        encryptor = StreamingEvidenceEncryptor(settings.get_encrypted_storage_path())
    except (OSError, EncryptionConfigError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Private encrypted storage is unavailable.",
        )

    try:
        while True:
            chunk = await upload.read(CHUNK_SIZE)
            if not chunk:
                break

            total_size += len(chunk)
            if total_size > max_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=f"Uploaded file exceeds the maximum allowed size of {max_bytes} bytes.",
                )

            if len(header_buf) < HEADER_SAMPLE_SIZE:
                needed = HEADER_SAMPLE_SIZE - len(header_buf)
                header_buf.extend(chunk[:needed])

            if not header_validated and len(header_buf) >= HEADER_SAMPLE_SIZE:
                evidence_category, detected_format, validation_status = (
                    validate_file_content_header(extension, bytes(header_buf))
                )
                header_validated = True

            hasher.update(chunk)
            encryptor.write_chunk(chunk)

        if total_size == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file must not be empty.",
            )

        if not header_validated:
            evidence_category, detected_format, validation_status = (
                validate_file_content_header(extension, bytes(header_buf))
            )

        encryption_metadata = encryptor.finalize_and_wrap(kek, key_version=key_version)
        return (
            hasher.hexdigest(),
            total_size,
            evidence_category,
            detected_format,
            validation_status,
            encryptor,
            encryption_metadata,
        )
    except HTTPException:
        encryptor.abort()
        raise
    except EncryptionConfigError:
        encryptor.abort()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Evidence encryption service is not properly configured.",
        )
    except Exception:
        encryptor.abort()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to encrypt uploaded evidence.",
        )


@router.post(
    "/cases/{case_id}/evidence",
    response_model=EvidenceResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register, hash (SHA-256), AES-256-GCM encrypt, and optionally pin ciphertext to IPFS",
)
async def register_evidence(
    request: Request,
    case_id: int = Path(..., ge=1),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleEnum.INVESTIGATOR)),
) -> EvidenceResponse:
    """Validate an uploaded file, compute SHA-256, encrypt locally, and optionally upload ciphertext to IPFS."""
    encryptor: StreamingEvidenceEncryptor | None = None
    ipfs_provider = None
    uploaded_cid: str | None = None

    try:
        form = await request.form()
        extra_fields = sorted(set(form.keys()) - {"file"})
        if extra_fields:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    "Unexpected form field(s) are not allowed: "
                    + ", ".join(extra_fields)
                ),
            )

        case = db.scalars(select(Case).where(Case.id == case_id)).first()
        if case is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Case not found.",
            )

        ensure_case_access(case, current_user, db)

        safe_filename, extension = _sanitize_filename_and_extension(file.filename)
        spec = EVIDENCE_FORMAT_SPECS[extension]
        mime_type = _validate_mime_type(file.content_type, spec)
        max_bytes = settings.get_max_upload_size_for_category(spec.category.value)

        kek, key_version = _require_master_kek()

        (
            sha256_hash,
            file_size,
            evidence_category,
            detected_format,
            validation_status,
            encryptor,
            encryption_metadata,
        ) = await _stream_validate_hash_and_encrypt(
            file,
            extension=extension,
            max_bytes=max_bytes,
            kek=kek,
            key_version=key_version,
        )

        # Phase 3.5: Optional IPFS ciphertext upload (never plaintext or keys).
        ipfs_cid: str | None = None
        ipfs_provider_name: str | None = None
        storage_status = StorageStatus.LOCAL_ONLY.value
        ipfs_pinned = False
        ipfs_uploaded_at: datetime | None = None
        ipfs_last_error: str | None = None

        if settings.ipfs_enabled:
            ipfs_provider = get_ipfs_provider()
            try:
                upload_result = ipfs_provider.add_ciphertext(
                    encryptor.ciphertext_path,
                    filename=encryptor.relative_filename,
                )
                uploaded_cid = upload_result.cid
                ipfs_cid = upload_result.cid
                ipfs_provider_name = upload_result.provider
                storage_status = StorageStatus.IPFS_PINNED.value
                ipfs_pinned = upload_result.pinned
                ipfs_uploaded_at = datetime.now(timezone.utc)
            except IPFSStorageError as exc:
                if settings.ipfs_required:
                    encryptor.discard_committed_file()
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Required IPFS ciphertext upload failed; evidence was not registered.",
                    )
                ipfs_provider_name = ipfs_provider.provider_name
                storage_status = StorageStatus.IPFS_FAILED.value
                ipfs_pinned = False
                ipfs_last_error = _sanitize_ipfs_error(exc)

        now = datetime.now(timezone.utc)
        evidence_number = _generate_evidence_number(now)

        record = Evidence(
            evidence_number=evidence_number,
            case_id=case.id,
            original_filename=safe_filename,
            file_extension=extension,
            mime_type=mime_type,
            file_size=file_size,
            sha256_hash=sha256_hash,
            registered_by=current_user.id,
            registered_at=now,
            status=EvidenceStatus.REGISTERED.value,
            evidence_category=evidence_category,
            detected_format=detected_format,
            validation_status=validation_status,
            encryption_algorithm=str(encryption_metadata["encryption_algorithm"]),
            encryption_nonce=str(encryption_metadata["encryption_nonce"]),
            authentication_tag=str(encryption_metadata["authentication_tag"]),
            wrapped_dek=str(encryption_metadata["wrapped_dek"]),
            dek_wrapping_nonce=str(encryption_metadata["dek_wrapping_nonce"]),
            key_version=str(encryption_metadata["key_version"]),
            encrypted_storage_path=str(encryption_metadata["encrypted_storage_path"]),
            ciphertext_size=int(encryption_metadata["ciphertext_size"]),
            ipfs_cid=ipfs_cid,
            ipfs_provider=ipfs_provider_name,
            storage_status=storage_status,
            ipfs_pinned=ipfs_pinned,
            ipfs_uploaded_at=ipfs_uploaded_at,
            ipfs_last_error=ipfs_last_error,
        )

        try:
            db.add(record)
            db.commit()
            db.refresh(record)
        except IntegrityError:
            db.rollback()
            if uploaded_cid and ipfs_provider is not None:
                ipfs_provider.unpin(uploaded_cid)
            encryptor.discard_committed_file()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Could not generate a unique evidence identifier. Please retry.",
            )
        except SQLAlchemyError:
            db.rollback()
            if uploaded_cid and ipfs_provider is not None:
                ipfs_provider.unpin(uploaded_cid)
            encryptor.discard_committed_file()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Unable to register evidence due to a server error.",
            )

        record.registrar = current_user
        return _to_evidence_response(record)
    except HTTPException:
        if encryptor is not None:
            encryptor.abort()
        raise
    finally:
        await file.close()


@router.get(
    "/cases/{case_id}/evidence",
    response_model=list[EvidenceResponse],
    summary="List registered evidence metadata for an authorized case (ADMIN or authorized INVESTIGATOR)",
)
def list_case_evidence(
    case_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.INVESTIGATOR)),
) -> list[EvidenceResponse]:
    """Return metadata for all evidence registered under an authorized case."""
    case = db.scalars(select(Case).where(Case.id == case_id)).first()
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found.",
        )

    ensure_case_access(case, current_user, db)

    stmt = (
        select(Evidence)
        .options(joinedload(Evidence.registrar))
        .where(Evidence.case_id == case.id)
        .order_by(Evidence.registered_at.desc(), Evidence.id.desc())
    )
    records = db.scalars(stmt).all()
    return [_to_evidence_response(item) for item in records]


@router.get(
    "/evidence/{evidence_id}",
    response_model=EvidenceResponse,
    summary="Retrieve metadata for one registered evidence item (ADMIN or authorized INVESTIGATOR)",
)
def get_evidence(
    evidence_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.INVESTIGATOR)),
) -> EvidenceResponse:
    """Return metadata for a single evidence record after checking case access."""
    stmt = (
        select(Evidence)
        .options(joinedload(Evidence.case), joinedload(Evidence.registrar))
        .where(Evidence.id == evidence_id)
    )
    record = db.scalars(stmt).first()
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence record not found.",
        )

    ensure_case_access(record.case, current_user, db)
    return _to_evidence_response(record)


@router.post(
    "/evidence/{evidence_id}/ipfs/sync",
    response_model=EvidenceResponse,
    summary="Retry pinning an existing LOCAL_ONLY or IPFS_FAILED evidence ciphertext to IPFS",
)
def sync_evidence_to_ipfs(
    evidence_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.INVESTIGATOR)),
) -> EvidenceResponse:
    """Upload an existing local `.enc` ciphertext artifact to IPFS and record its CID."""
    stmt = (
        select(Evidence)
        .options(joinedload(Evidence.case), joinedload(Evidence.registrar))
        .where(Evidence.id == evidence_id)
    )
    record = db.scalars(stmt).first()
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence record not found.",
        )

    ensure_case_access(record.case, current_user, db)

    if record.storage_status == StorageStatus.IPFS_PINNED.value and record.ipfs_cid:
        return _to_evidence_response(record)

    if not settings.ipfs_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="IPFS integration is disabled.",
        )

    if not record.encrypted_storage_path:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="No local encrypted artifact is available to sync to IPFS.",
        )

    try:
        local_enc_path = resolve_ciphertext_path(
            settings.get_encrypted_storage_path(), record.encrypted_storage_path
        )
    except DecryptionError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Local encrypted artifact reference is invalid.",
        )

    if not local_enc_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Local encrypted artifact file is missing.",
        )

    provider = get_ipfs_provider()
    registrar = record.registrar
    try:
        upload_result = provider.add_ciphertext(
            local_enc_path,
            filename=record.encrypted_storage_path,
        )
    except IPFSStorageError as exc:
        record.ipfs_provider = provider.provider_name
        record.storage_status = StorageStatus.IPFS_FAILED.value
        record.ipfs_pinned = False
        record.ipfs_last_error = _sanitize_ipfs_error(exc)
        try:
            db.commit()
        except SQLAlchemyError:
            db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="IPFS ciphertext sync failed; local encrypted copy remains preserved.",
        )

    record.ipfs_cid = upload_result.cid
    record.ipfs_provider = upload_result.provider
    record.storage_status = StorageStatus.IPFS_PINNED.value
    record.ipfs_pinned = upload_result.pinned
    record.ipfs_uploaded_at = datetime.now(timezone.utc)
    record.ipfs_last_error = None

    try:
        db.commit()
        db.refresh(record)
    except SQLAlchemyError:
        db.rollback()
        provider.unpin(upload_result.cid)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to record IPFS metadata due to a server error.",
        )

    record.registrar = registrar
    return _to_evidence_response(record)


@router.get(
    "/evidence/{evidence_id}/download",
    summary="Decrypt, verify integrity, and download authorized evidence (IPFS primary, local fallback)",
)
def download_evidence(
    background_tasks: BackgroundTasks,
    evidence_id: int = Path(..., ge=1),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(RoleEnum.ADMIN, RoleEnum.INVESTIGATOR)),
) -> FileResponse:
    """Retrieve ciphertext (IPFS first, local fallback), verify GCM + SHA-256, and stream plaintext."""
    stmt = (
        select(Evidence)
        .options(joinedload(Evidence.case))
        .where(Evidence.id == evidence_id)
    )
    record = db.scalars(stmt).first()
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evidence record not found.",
        )

    ensure_case_access(record.case, current_user, db)

    if not (
        record.encrypted_storage_path
        and record.encryption_nonce
        and record.authentication_tag
        and record.wrapped_dek
        and record.dek_wrapping_nonce
        and record.key_version
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This evidence record has no encrypted artifact available for download.",
        )

    kek, _ = _require_master_kek()
    temp_plaintext_path: FsPath | None = None
    max_ciphertext_bytes = int(record.ciphertext_size or record.file_size)

    # Attempt IPFS retrieval first when enabled and CID is recorded.
    # Only fall back to local storage on transport/availability failures — never
    # mask GCM authentication or SHA-256 tampering failures!
    if record.ipfs_cid and settings.ipfs_enabled:
        provider = get_ipfs_provider()
        tmp_fd, tmp_name = tempfile.mkstemp(prefix="beafx_ipfs_", suffix=".enc")
        os.close(tmp_fd)
        temp_ipfs_path = FsPath(tmp_name)
        try:
            provider.fetch_ciphertext_to_path(
                record.ipfs_cid,
                temp_ipfs_path,
                max_bytes=max_ciphertext_bytes,
            )
            temp_plaintext_path = decrypt_ciphertext_path_to_tempfile(
                ciphertext_path=temp_ipfs_path,
                encryption_nonce_b64=record.encryption_nonce,
                authentication_tag_b64=record.authentication_tag,
                wrapped_dek_b64=record.wrapped_dek,
                dek_wrapping_nonce_b64=record.dek_wrapping_nonce,
                key_version=record.key_version,
                expected_sha256=record.sha256_hash,
                kek=kek,
            )
        except IPFSStorageError:
            # Unavailable/failed/oversized IPFS retrieval -> fall back to local copy.
            temp_plaintext_path = None
        except IntegrityVerificationError:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Evidence integrity verification failed; download blocked.",
            )
        except DecryptionError:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Unable to decrypt and authenticate evidence artifact.",
            )
        finally:
            cleanup_file(temp_ipfs_path)

    # Fallback path (or primary when IPFS is disabled or no CID exists).
    if temp_plaintext_path is None:
        try:
            temp_plaintext_path = decrypt_evidence_to_tempfile(
                storage_dir=settings.get_encrypted_storage_path(),
                relative_filename=record.encrypted_storage_path,
                encryption_nonce_b64=record.encryption_nonce,
                authentication_tag_b64=record.authentication_tag,
                wrapped_dek_b64=record.wrapped_dek,
                dek_wrapping_nonce_b64=record.dek_wrapping_nonce,
                key_version=record.key_version,
                expected_sha256=record.sha256_hash,
                kek=kek,
            )
        except EncryptionConfigError:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Evidence encryption service is not properly configured.",
            )
        except IntegrityVerificationError:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Evidence integrity verification failed; download blocked.",
            )
        except DecryptionError:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Unable to decrypt and authenticate evidence artifact.",
            )

    background_tasks.add_task(cleanup_file, temp_plaintext_path)
    return FileResponse(
        path=temp_plaintext_path,
        media_type=record.mime_type,
        filename=record.original_filename,
        background=background_tasks,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )
