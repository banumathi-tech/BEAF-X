"""Centralized multimedia evidence format registry and layered validation.

Important forensic caveat:
Extension checks, MIME checks, and header magic-byte checks catch common
mismatches and renamed executables, but they do NOT cryptographically prove
file authenticity or deep structural validity. Server-side SHA-256 hashing
establishes integrity of the exact uploaded byte stream.
"""

from dataclasses import dataclass
import enum

from fastapi import HTTPException, status


class EvidenceCategory(str, enum.Enum):
    """Supported forensic evidence categories."""

    DOCUMENTS = "DOCUMENTS"
    IMAGES = "IMAGES"
    VIDEOS = "VIDEOS"
    AUDIO = "AUDIO"
    ARCHIVES = "ARCHIVES"
    FORENSIC_SYSTEM = "FORENSIC_SYSTEM"


class ValidationStatus(str, enum.Enum):
    """Result classification from layered format validation."""

    SIGNATURE_VERIFIED = "SIGNATURE_VERIFIED"
    TEXT_POLICY_VERIFIED = "TEXT_POLICY_VERIFIED"
    NO_RELIABLE_SIGNATURE_POLICY = "NO_RELIABLE_SIGNATURE_POLICY"


@dataclass(frozen=True)
class FormatSpec:
    """Validation specification for a single supported evidence extension."""

    extension: str
    category: EvidenceCategory
    detected_format: str
    allowed_mime_types: frozenset[str]
    has_magic_signature: bool


# Centralized allowlist covering documents, images, videos, audio, archives,
# and digital forensic/system files (preserving Module 3.3 .eml/.pcap/.pcapng).
EVIDENCE_FORMAT_SPECS: dict[str, FormatSpec] = {
    # DOCUMENTS
    ".pdf": FormatSpec(".pdf", EvidenceCategory.DOCUMENTS, "PDF", frozenset({"application/pdf"}), True),
    ".doc": FormatSpec(
        ".doc",
        EvidenceCategory.DOCUMENTS,
        "OLE2_WORD_DOC",
        frozenset({"application/msword", "application/octet-stream"}),
        True,
    ),
    ".docx": FormatSpec(
        ".docx",
        EvidenceCategory.DOCUMENTS,
        "OOXML_DOCX",
        frozenset({"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip"}),
        True,
    ),
    ".txt": FormatSpec(".txt", EvidenceCategory.DOCUMENTS, "PLAIN_TEXT", frozenset({"text/plain"}), False),
    ".xls": FormatSpec(
        ".xls",
        EvidenceCategory.DOCUMENTS,
        "OLE2_EXCEL_XLS",
        frozenset({"application/vnd.ms-excel", "application/octet-stream"}),
        True,
    ),
    ".xlsx": FormatSpec(
        ".xlsx",
        EvidenceCategory.DOCUMENTS,
        "OOXML_XLSX",
        frozenset({"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "application/zip"}),
        True,
    ),
    ".csv": FormatSpec(
        ".csv",
        EvidenceCategory.DOCUMENTS,
        "CSV_TEXT",
        frozenset({"text/csv", "text/plain", "application/vnd.ms-excel"}),
        False,
    ),
    ".xml": FormatSpec(
        ".xml",
        EvidenceCategory.DOCUMENTS,
        "XML_TEXT",
        frozenset({"application/xml", "text/xml", "text/plain"}),
        False,
    ),
    ".json": FormatSpec(
        ".json",
        EvidenceCategory.DOCUMENTS,
        "JSON_TEXT",
        frozenset({"application/json", "text/json", "text/plain"}),
        False,
    ),
    # IMAGES
    ".jpg": FormatSpec(".jpg", EvidenceCategory.IMAGES, "JPEG", frozenset({"image/jpeg"}), True),
    ".jpeg": FormatSpec(".jpeg", EvidenceCategory.IMAGES, "JPEG", frozenset({"image/jpeg"}), True),
    ".png": FormatSpec(".png", EvidenceCategory.IMAGES, "PNG", frozenset({"image/png"}), True),
    ".tiff": FormatSpec(
        ".tiff", EvidenceCategory.IMAGES, "TIFF", frozenset({"image/tiff"}), True
    ),
    ".tif": FormatSpec(
        ".tif", EvidenceCategory.IMAGES, "TIFF", frozenset({"image/tiff"}), True
    ),
    ".bmp": FormatSpec(
        ".bmp", EvidenceCategory.IMAGES, "BMP", frozenset({"image/bmp", "image/x-ms-bmp"}), True
    ),
    ".webp": FormatSpec(".webp", EvidenceCategory.IMAGES, "WEBP", frozenset({"image/webp"}), True),
    # VIDEOS
    ".mp4": FormatSpec(".mp4", EvidenceCategory.VIDEOS, "MP4_ISOBMFF", frozenset({"video/mp4"}), True),
    ".mov": FormatSpec(
        ".mov", EvidenceCategory.VIDEOS, "MOV_QUICKTIME", frozenset({"video/quicktime", "video/mp4"}), True
    ),
    ".avi": FormatSpec(
        ".avi", EvidenceCategory.VIDEOS, "AVI", frozenset({"video/x-msvideo", "video/avi", "video/msvideo"}), True
    ),
    ".mkv": FormatSpec(
        ".mkv",
        EvidenceCategory.VIDEOS,
        "MATROSKA_MKV",
        frozenset({"video/x-matroska", "application/octet-stream"}),
        True,
    ),
    ".webm": FormatSpec(".webm", EvidenceCategory.VIDEOS, "WEBM", frozenset({"video/webm"}), True),
    # AUDIO
    ".mp3": FormatSpec(
        ".mp3", EvidenceCategory.AUDIO, "MP3", frozenset({"audio/mpeg", "audio/mp3"}), True
    ),
    ".wav": FormatSpec(
        ".wav", EvidenceCategory.AUDIO, "WAV", frozenset({"audio/wav", "audio/x-wav", "audio/wave"}), True
    ),
    ".m4a": FormatSpec(
        ".m4a", EvidenceCategory.AUDIO, "M4A_ISOBMFF", frozenset({"audio/mp4", "audio/x-m4a", "audio/m4a"}), True
    ),
    ".aac": FormatSpec(
        ".aac", EvidenceCategory.AUDIO, "AAC", frozenset({"audio/aac", "audio/x-aac", "audio/mp4"}), True
    ),
    ".flac": FormatSpec(
        ".flac", EvidenceCategory.AUDIO, "FLAC", frozenset({"audio/flac", "audio/x-flac"}), True
    ),
    # ARCHIVES (never extracted or executed)
    ".zip": FormatSpec(
        ".zip",
        EvidenceCategory.ARCHIVES,
        "ZIP_ARCHIVE",
        frozenset({"application/zip", "application/x-zip-compressed"}),
        True,
    ),
    # DIGITAL FORENSIC & SYSTEM FILES
    ".e01": FormatSpec(
        ".e01",
        EvidenceCategory.FORENSIC_SYSTEM,
        "EWF_E01",
        frozenset({"application/octet-stream", "application/x-ewf", "application/x-encase"}),
        True,
    ),
    ".dd": FormatSpec(
        ".dd",
        EvidenceCategory.FORENSIC_SYSTEM,
        "RAW_DISK_IMAGE",
        frozenset({"application/octet-stream"}),
        False,
    ),
    ".raw": FormatSpec(
        ".raw",
        EvidenceCategory.FORENSIC_SYSTEM,
        "RAW_DISK_IMAGE",
        frozenset({"application/octet-stream"}),
        False,
    ),
    ".bin": FormatSpec(
        ".bin",
        EvidenceCategory.FORENSIC_SYSTEM,
        "BINARY_DATA",
        frozenset({"application/octet-stream"}),
        False,
    ),
    ".dat": FormatSpec(
        ".dat",
        EvidenceCategory.FORENSIC_SYSTEM,
        "BINARY_DATA",
        frozenset({"application/octet-stream", "text/plain"}),
        False,
    ),
    ".log": FormatSpec(
        ".log",
        EvidenceCategory.FORENSIC_SYSTEM,
        "LOG_TEXT",
        frozenset({"text/plain", "application/octet-stream"}),
        False,
    ),
    # Preserved from Module 3.3 for backward compatibility
    ".eml": FormatSpec(
        ".eml",
        EvidenceCategory.DOCUMENTS,
        "EMAIL_EML",
        frozenset({"message/rfc822", "text/plain"}),
        False,
    ),
    ".pcap": FormatSpec(
        ".pcap",
        EvidenceCategory.FORENSIC_SYSTEM,
        "PCAP",
        frozenset({"application/vnd.tcpdump.pcap", "application/octet-stream"}),
        True,
    ),
    ".pcapng": FormatSpec(
        ".pcapng",
        EvidenceCategory.FORENSIC_SYSTEM,
        "PCAPNG",
        frozenset({"application/x-pcapng", "application/octet-stream"}),
        True,
    ),
}

DEFAULT_ALLOWED_EVIDENCE_EXTENSIONS: list[str] = list(EVIDENCE_FORMAT_SPECS.keys())
DEFAULT_ALLOWED_EVIDENCE_MIME_TYPES: list[str] = sorted(
    {mime for spec in EVIDENCE_FORMAT_SPECS.values() for mime in spec.allowed_mime_types}
)

# Executable binary headers rejected if disguised under non-executable extensions.
_DISGUISED_EXECUTABLE_MAGICS: tuple[bytes, ...] = (
    b"MZ",            # Windows PE / EXE / DLL
    b"\x7fELF",       # Linux ELF binary
    b"\xfe\xed\xfa\xce",  # Mach-O 32-bit
    b"\xfe\xed\xfa\xcf",  # Mach-O 64-bit
    b"\xce\xfa\xed\xfe",  # Mach-O 32-bit reverse
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit reverse
)

_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_EWF_V1_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"
_EWF_V2_MAGIC = b"EVF2\x0d\x0a\x81\x00"
_EBML_MAGIC = b"\x1a\x45\xdf\xa3"
_PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
)
_TEXT_EXTENSIONS = frozenset({".txt", ".log", ".csv", ".json", ".xml", ".eml"})
_RAW_BINARY_FORENSIC_EXTENSIONS = frozenset({".dd", ".raw", ".bin", ".dat"})


def _unsupported(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail=detail)


def _matches_magic(extension: str, header: bytes) -> bool:
    """Verify reliable file header magic bytes for the claimed extension."""
    if extension == ".pdf":
        return header.startswith(b"%PDF-")
    if extension in {".doc", ".xls"}:
        return header.startswith(_OLE2_MAGIC)
    if extension in {".docx", ".xlsx", ".zip"}:
        return header.startswith(_ZIP_MAGICS)
    if extension in {".jpg", ".jpeg"}:
        return header.startswith(b"\xff\xd8\xff")
    if extension == ".png":
        return header.startswith(b"\x89PNG\r\n\x1a\n")
    if extension in {".tiff", ".tif"}:
        return header.startswith((b"II*\x00", b"MM\x00*"))
    if extension == ".bmp":
        return header.startswith(b"BM")
    if extension == ".webp":
        return len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP"
    if extension in {".mp4", ".m4a"}:
        return len(header) >= 8 and header[4:8] == b"ftyp"
    if extension == ".mov":
        return len(header) >= 8 and header[4:8] in {
            b"ftyp",
            b"moov",
            b"mdat",
            b"wide",
            b"free",
            b"skip",
        }
    if extension == ".avi":
        return len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"AVI "
    if extension in {".mkv", ".webm"}:
        return header.startswith(_EBML_MAGIC)
    if extension == ".mp3":
        if header.startswith(b"ID3"):
            return True
        return len(header) >= 2 and header[0] == 0xFF and (header[1] & 0xE0) == 0xE0
    if extension == ".wav":
        return len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WAVE"
    if extension == ".aac":
        if len(header) >= 2 and header[0] == 0xFF and (header[1] & 0xF0) == 0xF0:
            return True
        return len(header) >= 8 and header[4:8] == b"ftyp"
    if extension == ".flac":
        return header.startswith(b"fLaC")
    if extension == ".e01":
        return header.startswith((_EWF_V1_MAGIC, _EWF_V2_MAGIC))
    if extension == ".pcap":
        return len(header) >= 4 and header[:4] in _PCAP_MAGICS
    if extension == ".pcapng":
        return header.startswith(b"\x0a\x0d\x0d\x0a")
    return False


def _validate_text_header(extension: str, header: bytes) -> None:
    """Validate text-based formats that do not have binary magic bytes."""
    if b"\x00" in header:
        raise _unsupported("Binary content is not allowed for a text-based evidence format.")

    # Decode safely, dropping up to 3 trailing bytes in case a UTF-8 code point
    # spans the fixed header sample boundary.
    sample = header
    decoded = None
    for trim in range(4):
        try:
            decoded = (sample if trim == 0 else sample[:-trim]).decode("utf-8-sig")
            break
        except UnicodeDecodeError:
            continue

    if decoded is None:
        raise _unsupported("Text evidence file contains invalid UTF-8 byte sequences.")

    stripped = decoded.lstrip()
    if extension == ".json" and stripped and stripped[0] not in '{["-0123456789tfn':
        raise _unsupported("File content header does not look like valid JSON.")
    if extension == ".xml" and stripped and not stripped.startswith("<"):
        raise _unsupported("File content header does not look like valid XML.")


def validate_file_content_header(extension: str, header: bytes) -> tuple[str, str, str]:
    """Run layered signature/policy checks on the leading bytes of an uploaded file.

    Returns:
        (evidence_category, detected_format, validation_status)
    """
    spec = EVIDENCE_FORMAT_SPECS.get(extension)
    if spec is None:
        raise _unsupported("Unsupported file extension.")

    # Reject disguised native executables across all non-executable extensions.
    if header.startswith(_DISGUISED_EXECUTABLE_MAGICS):
        raise _unsupported("Disguised executable content is not permitted.")

    if spec.has_magic_signature:
        if not _matches_magic(extension, header):
            raise _unsupported(
                f"File header signature does not match the claimed '{extension}' format."
            )
        return (
            spec.category.value,
            spec.detected_format,
            ValidationStatus.SIGNATURE_VERIFIED.value,
        )

    if extension in _TEXT_EXTENSIONS:
        _validate_text_header(extension, header)
        return (
            spec.category.value,
            spec.detected_format,
            ValidationStatus.TEXT_POLICY_VERIFIED.value,
        )

    if extension in _RAW_BINARY_FORENSIC_EXTENSIONS:
        return (
            spec.category.value,
            spec.detected_format,
            ValidationStatus.NO_RELIABLE_SIGNATURE_POLICY.value,
        )

    return (
        spec.category.value,
        spec.detected_format,
        ValidationStatus.NO_RELIABLE_SIGNATURE_POLICY.value,
    )
