"""Magic-byte file signature intelligence, category filtering, and static heuristics (Phase 3.4)."""

from pathlib import Path
from typing import Any, Optional

from .archive_inspector import inspect_zip_archive

HEADER_READ_BYTES = 4096
SCRIPT_INSPECT_BYTES = 65536  # 64 KB cap for static script inspection

EXECUTABLE_EXTS = frozenset({"exe", "dll", "msi", "sys", "scr", "com", "pif", "cpl", "msp"})
SCRIPT_EXTS = frozenset({"js", "vbs", "bat", "cmd", "ps1", "py", "sh", "vbe", "jse", "hta", "wsf"})
DOCUMENT_EXTS = frozenset({"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf"})
ARCHIVE_EXTS = frozenset({"zip", "rar", "7z", "tar", "gz"})
ANDROID_EXTS = frozenset({"apk"})
IMAGE_EXTS = frozenset({"jpg", "jpeg", "png", "gif", "bmp", "webp", "tiff", "svg"})
AUDIO_EXTS = frozenset({"mp3", "wav", "aac", "flac", "ogg", "m4a", "wma"})
VIDEO_EXTS = frozenset({"mp4", "mkv", "avi", "mov", "webm", "wmv", "mpeg"})

ZIP_BASED_DOCS = frozenset({"docx", "xlsx", "pptx", "odt", "ods", "odp"})
PLAIN_TEXT_EXTS = frozenset({"txt", "csv", "json", "md", "log", "xml", "html", "htm", "css"})

DEFAULT_SCAN_PREFERENCES: dict[str, bool] = {
    "documents": True,
    "executables": True,
    "scripts": True,
    "archives": True,
    "androidPackages": True,
    "images": False,
    "audio": False,
    "videos": False,
}

RTLO_CHARS = frozenset({"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"})

SUSPICIOUS_SCRIPT_PATTERNS = (
    b"-encodedcommand",
    b"-windowstyle hidden",
    b"invoke-expression",
    b"frombase64string",
    b"wscript.shell",
    b"createobject(",
    b"eval(",
    b"fromcharcode",
)

DOWNLOAD_EXECUTE_PATTERNS = (
    b"invoke-webrequest",
    b"start-bitstransfer",
    b"bitsadmin /transfer",
    b"certutil -urlcache",
    b"net.webclient",
    b"downloadstring(",
    b"downloadfile(",
)

REGISTRY_PERSISTENCE_PATTERNS = (
    b"currentversion\\run",
    b"currentversion\\runonce",
    b"software\\microsoft\\windows\\currentversion\\run",
)

STARTUP_FOLDER_PATTERNS = (
    b"start menu\\programs\\startup",
    b"shell:startup",
)

SCHEDULED_TASK_PATTERNS = (
    b"schtasks /create",
    b"register-scheduledtask",
    b"new-scheduledtaskaction",
)

SERVICE_OR_WMI_PATTERNS = (
    b"sc create ",
    b"new-service ",
    b"__eventfilter",
    b"commandlineeventconsumer",
    b"root\\subscription",
)

STARTUP_FILENAME_TOKENS = ("startup", "autorun", "autostart", "boot_helper")


def detect_magic_format(header: bytes) -> str:
    """Identifies actual file format from leading magic bytes."""
    if not header:
        return "empty"
    if header.startswith(b"MZ"):
        return "pe_executable"
    if header.startswith(b"\x7fELF"):
        return "elf_executable"
    if header.startswith((b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")):
        return "macho_executable"
    if header.startswith(b"%PDF-"):
        return "pdf_document"
    if header.startswith((b"{\\rtf1", b"{\\rtf")):
        return "rtf_document"
    if header.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole_document"
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip_archive"
    if header.startswith(b"Rar!\x1a\x07"):
        return "rar_archive"
    if header.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z_archive"
    if header.startswith(b"\x1f\x8b\x08"):
        return "gz_archive"
    if len(header) >= 262 and header[257:262] == b"ustar":
        return "tar_archive"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png_image"
    if header.startswith(b"\xff\xd8\xff"):
        return "jpeg_image"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "gif_image"
    if header.startswith(b"BM"):
        return "bmp_image"
    if header.startswith((b"II*\x00", b"MM\x00*")):
        return "tiff_image"
    if header.startswith(b"RIFF") and header[8:12] == b"WEBP":
        return "webp_image"
    if header.startswith(b"RIFF") and header[8:12] == b"WAVE":
        return "wav_audio"
    if header.startswith(b"RIFF") and header[8:12] == b"AVI ":
        return "avi_video"
    if header.startswith(b"ID3") or (len(header) >= 2 and header[0] == 0xFF and (header[1] & 0xE0) == 0xE0):
        return "mp3_audio"
    if header.startswith(b"fLaC"):
        return "flac_audio"
    if header.startswith(b"OggS"):
        return "ogg_audio"
    if len(header) >= 12 and header[4:8] == b"ftyp":
        brand = header[8:12]
        if brand in (b"M4A ", b"M4B "):
            return "m4a_audio"
        if brand == b"qt  ":
            return "mov_video"
        return "mp4_video"
    if header.startswith(b"\x1a\x45\xdf\xa3"):
        return "mkv_webm_video"
    if header.startswith(b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"):
        return "asf_media"
    if header.startswith((b"\x00\x00\x01\xba", b"\x00\x00\x01\xb3")):
        return "mpeg_video"
    if header.startswith(b"#!"):
        return "script_text"
    stripped = header.lstrip().lower()
    if stripped.startswith(b"<svg") or (stripped.startswith(b"<?xml") and b"<svg" in header.lower()):
        return "svg_image"
    return "unknown_or_text"


def _get_extension(filename: str) -> str:
    idx = filename.rfind(".")
    if idx <= 0 or idx == len(filename) - 1:
        return ""
    return filename[idx + 1:].lower()


def _has_double_extension(filename: str) -> bool:
    parts = [p for p in filename.lower().split(".") if p]
    if len(parts) < 3:
        return False
    outer, inner = parts[-1], parts[-2]
    is_outer_risky = outer in EXECUTABLE_EXTS or outer in SCRIPT_EXTS
    is_inner_decoy = inner in DOCUMENT_EXTS or inner in IMAGE_EXTS or inner in AUDIO_EXTS or inner in VIDEO_EXTS
    return is_outer_risky and is_inner_decoy


def _looks_like_text_or_script(header: bytes) -> bool:
    if not header:
        return False
    lower = header.lower()
    if any(pat in lower for pat in SUSPICIOUS_SCRIPT_PATTERNS):
        return True
    if lower.lstrip().startswith((b"<script", b"<html", b"<?php", b"@echo off", b"powershell")):
        return True
    return False


def _resolve_verified_category(detected_format: str, ext: str) -> Optional[str]:
    """
    Maps a file to one of the 8 configurable scan preference categories ONLY
    when its actual magic-byte signature matches that category (never extension alone).
    """
    if detected_format in {"pe_executable", "elf_executable", "macho_executable"}:
        return "executables"
    if detected_format == "script_text" or (ext in SCRIPT_EXTS and detected_format == "unknown_or_text"):
        return "scripts"
    if detected_format == "pdf_document" or detected_format == "rtf_document" or detected_format == "ole_document":
        return "documents"
    if detected_format == "zip_archive" and ext in ZIP_BASED_DOCS:
        return "documents"
    if detected_format == "zip_archive" and ext in ANDROID_EXTS:
        return "androidPackages"
    if detected_format in {"zip_archive", "rar_archive", "7z_archive", "tar_archive", "gz_archive"}:
        return "archives"
    if detected_format in {"png_image", "jpeg_image", "gif_image", "bmp_image", "tiff_image", "webp_image", "svg_image"} and ext in IMAGE_EXTS:
        return "images"
    if detected_format in {"mp3_audio", "wav_audio", "flac_audio", "ogg_audio", "m4a_audio", "asf_media"} and ext in AUDIO_EXTS:
        return "audio"
    if detected_format in {"mp4_video", "mkv_webm_video", "avi_video", "mov_video", "mpeg_video", "asf_media"} and ext in VIDEO_EXTS:
        return "videos"
    return None


def evaluate_scan_policy(
    canonical_path: Path,
    filename: str,
    *,
    scan_preferences: Optional[dict[str, bool]] = None,
) -> dict[str, Any]:
    """
    Reads only the file header (4 KB) to check whether the file can be safely
    skipped by user category preferences, AFTER checking for double extensions,
    RTLO spoofing, and executable/script signature disguises.
    """
    prefs = dict(DEFAULT_SCAN_PREFERENCES)
    if isinstance(scan_preferences, dict):
        for k in DEFAULT_SCAN_PREFERENCES:
            if isinstance(scan_preferences.get(k), bool):
                prefs[k] = scan_preferences[k]

    with open(canonical_path, "rb") as handle:
        header = handle.read(HEADER_READ_BYTES)

    detected_format = detect_magic_format(header)
    ext = _get_extension(filename)
    has_rtlo = any(ch in RTLO_CHARS for ch in filename)
    double_ext = _has_double_extension(filename)
    is_binary_exec = detected_format in {"pe_executable", "elf_executable", "macho_executable"}
    has_script_payload = detected_format == "script_text" or _looks_like_text_or_script(header)

    category = _resolve_verified_category(detected_format, ext)

    # Critical security exception: NEVER skip if RTLO, double extension,
    # executable/script header, or unknown/mismatched signature is present.
    should_skip = (
        not has_rtlo
        and not double_ext
        and not is_binary_exec
        and not has_script_payload
        and category is not None
        and prefs.get(category, True) is False
    )

    return {
        "shouldSkip": should_skip,
        "category": category or "other",
        "detectedFormat": detected_format,
        "header": header,
    }


def inspect_file_static(
    canonical_path: Path,
    filename: str,
    file_size: int,
    *,
    is_unexpected: bool = False,
    header_override: Optional[bytes] = None,
) -> dict[str, Any]:
    """
    Performs local magic-byte, extension-mismatch, script-heuristic, and
    safe ZIP archive inspection without executing anything.
    """
    if header_override is not None:
        header = header_override
    else:
        with open(canonical_path, "rb") as handle:
            header = handle.read(HEADER_READ_BYTES)

    detected_format = detect_magic_format(header)
    ext = _get_extension(filename)
    indicators: list[dict[str, Any]] = []

    if any(ch in RTLO_CHARS for ch in filename):
        indicators.append({
            "id": "RTLO_FILENAME_SPOOFING",
            "severity": "strong",
            "explanation": "Filename contains Right-to-Left Override Unicode characters that can disguise the real extension."
        })

    if _has_double_extension(filename):
        indicators.append({
            "id": "DOUBLE_EXTENSION",
            "severity": "moderate",
            "explanation": f"Filename '{filename}' uses a double extension to look like a document or media file."
        })

    is_binary_exec = detected_format in {"pe_executable", "elf_executable", "macho_executable"}
    if is_binary_exec and ext in DOCUMENT_EXTS:
        indicators.append({
            "id": "EXECUTABLE_DISGUISED_AS_DOCUMENT",
            "severity": "strong",
            "explanation": f"File has a '.{ext}' document extension, but its header is a binary executable ({detected_format})."
        })
    elif is_binary_exec and (ext in IMAGE_EXTS or ext in AUDIO_EXTS or ext in VIDEO_EXTS):
        indicators.append({
            "id": "EXECUTABLE_DISGUISED_AS_MEDIA",
            "severity": "strong",
            "explanation": f"File has a '.{ext}' media extension, but its header is a binary executable ({detected_format})."
        })

    if (ext in IMAGE_EXTS or ext in AUDIO_EXTS or ext in VIDEO_EXTS) and (
        (_looks_like_text_or_script(header) and detected_format != "svg_image")
        or detected_format == "script_text"
    ):
        indicators.append({
            "id": "SCRIPT_DISGUISED_AS_MEDIA",
            "severity": "strong",
            "explanation": f"File claims to be a '.{ext}' media file, but contains script or HTML code."
        })

    if ext == "pdf" and detected_format not in {"pdf_document", "empty"}:
        indicators.append({
            "id": "FORMAT_EXTENSION_MISMATCH",
            "severity": "moderate",
            "explanation": f"File claims to be a PDF, but its signature is '{detected_format}'."
        })

    if is_unexpected and (is_binary_exec or ext in EXECUTABLE_EXTS or ext in SCRIPT_EXTS):
        indicators.append({
            "id": "UNEXPECTED_EXECUTABLE_DOWNLOAD",
            "severity": "moderate",
            "explanation": "An executable or script download started unexpectedly without clear user action."
        })

    if ext in SCRIPT_EXTS or detected_format == "script_text":
        with open(canonical_path, "rb") as handle:
            script_sample = handle.read(SCRIPT_INSPECT_BYTES).lower()

        if any(pat in script_sample for pat in SUSPICIOUS_SCRIPT_PATTERNS):
            indicators.append({
                "id": "OBFUSCATED_SCRIPT_PATTERNS",
                "severity": "moderate",
                "explanation": "Script contains obfuscated or hidden-execution patterns."
            })
        if any(pat in script_sample for pat in DOWNLOAD_EXECUTE_PATTERNS):
            indicators.append({
                "id": "DOWNLOAD_AND_EXECUTE_PATTERN",
                "severity": "moderate",
                "explanation": "Script references remote payload download commands."
            })
        if any(pat in script_sample for pat in REGISTRY_PERSISTENCE_PATTERNS):
            indicators.append({
                "id": "REGISTRY_PERSISTENCE_REFERENCE",
                "severity": "moderate",
                "explanation": "Script references Windows Run/RunOnce startup registry keys."
            })
        if any(pat in script_sample for pat in STARTUP_FOLDER_PATTERNS):
            indicators.append({
                "id": "STARTUP_FOLDER_REFERENCE",
                "severity": "moderate",
                "explanation": "Script references Windows Startup folder locations."
            })
        if any(pat in script_sample for pat in SCHEDULED_TASK_PATTERNS):
            indicators.append({
                "id": "SCHEDULED_TASK_COMMAND",
                "severity": "moderate",
                "explanation": "Script contains scheduled-task creation commands."
            })
        if any(pat in script_sample for pat in SERVICE_OR_WMI_PATTERNS):
            indicators.append({
                "id": "SERVICE_OR_WMI_PERSISTENCE",
                "severity": "moderate",
                "explanation": "Script references Windows service creation or WMI event subscriptions."
            })

    lower_name = filename.lower()
    if any(tok in lower_name for tok in STARTUP_FILENAME_TOKENS) and not any(
        ind["id"] == "RTLO_FILENAME_SPOOFING" for ind in indicators
    ):
        # Strictly weak notice: legitimate utilities/installers can contain "startup".
        indicators.append({
            "id": "STARTUP_FILENAME_PATTERN",
            "severity": "weak",
            "explanation": "Filename mentions startup/autorun; verify whether this is an intentional utility."
        })

    # Safe metadata-only ZIP inspection (including APK which is ZIP-based)
    if detected_format == "zip_archive" and ext not in ZIP_BASED_DOCS:
        indicators.extend(inspect_zip_archive(canonical_path, file_size))
    elif ext in {"zip", "apk"} and detected_format != "zip_archive" and file_size > 0:
        indicators.append({
            "id": "MALFORMED_ARCHIVE",
            "severity": "moderate",
            "explanation": f"File has a '.{ext}' extension, but its signature is '{detected_format}'."
        })

    # Determine verdict conservatively:
    # - Never mark MALICIOUS solely because it is an executable.
    # - Unsupported formats (rar, 7z, unknown binary) must NOT return CLEAN.
    is_binary_unknown = (
        detected_format == "unknown_or_text"
        and (ext not in PLAIN_TEXT_EXTS or b"\x00" in header)
    )
    is_unsupported_archive = detected_format in {"rar_archive", "7z_archive", "tar_archive", "gz_archive"}

    if file_size == 0 and ext in {"exe", "pdf", "zip", "apk"}:
        verdict = "UNKNOWN"
        explanation = "Downloaded file is empty (0 bytes), so static inspection is inconclusive."
    elif any(ind["severity"] in {"strong", "moderate"} for ind in indicators) or len(indicators) >= 2:
        verdict = "SUSPICIOUS"
        explanation = "Suspicious file characteristics were detected. Review carefully before opening."
    elif is_unsupported_archive or is_binary_unknown:
        verdict = "UNKNOWN"
        explanation = (
            f"File format ('{detected_format}') is not supported for full static inspection; "
            "safety cannot be verified."
        )
    else:
        verdict = "CLEAN"
        explanation = (
            "Static signature and heuristic checks found no suspicious indicators. "
            "Note: antivirus scanning is not yet active in Stage 3.4."
        )

    return {
        "detectedFormat": detected_format,
        "indicators": indicators,
        "verdict": verdict,
        "explanation": explanation,
    }
