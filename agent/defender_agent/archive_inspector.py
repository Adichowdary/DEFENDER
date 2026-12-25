"""Safe metadata-only ZIP archive inspection with zip-bomb and traversal protection (Phase 3.4)."""

import io
import zipfile
from pathlib import Path
from typing import Any

MAX_ARCHIVE_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_ENTRY_COUNT = 500
MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024  # 200 MB
MAX_DECOMPRESSION_RATIO = 50.0
MAX_NESTED_DEPTH = 2
MAX_NESTED_READ_BYTES = 10 * 1024 * 1024  # 10 MB

DANGEROUS_INNER_EXTENSIONS = frozenset({
    ".exe", ".msi", ".dll", ".scr", ".com", ".pif",
    ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf", ".lnk"
})

STARTUP_INNER_TOKENS = ("startup", "autorun", "autostart", "logon", "scheduled")
BENIGN_INNER_DECOYS = frozenset({".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt"})


def _has_traversal(entry_name: str) -> bool:
    normalized = entry_name.replace("\\", "/")
    if normalized.startswith("/") or ":" in normalized.split("/")[0]:
        return True
    return ".." in normalized.split("/")


def _inspect_zip_obj(
    zf: zipfile.ZipFile,
    depth: int,
    indicators: list[dict[str, Any]],
    stats: dict[str, int],
) -> None:
    infos = zf.infolist()
    stats["entryCount"] += len(infos)

    if stats["entryCount"] > MAX_ENTRY_COUNT:
        indicators.append({
            "id": "ARCHIVE_ENTRY_LIMIT_EXCEEDED",
            "severity": "moderate",
            "explanation": f"Archive contains more than {MAX_ENTRY_COUNT} entries, limiting full inspection."
        })
        return

    total_compressed = 0
    total_uncompressed = 0

    for info in infos:
        total_compressed += max(0, info.compress_size)
        total_uncompressed += max(0, info.file_size)

        if _has_traversal(info.filename):
            indicators.append({
                "id": "ARCHIVE_PATH_TRAVERSAL",
                "severity": "strong",
                "explanation": f"Archive entry '{info.filename}' contains path-traversal characters."
            })

        lower_name = info.filename.lower()
        base_name = lower_name.replace("\\", "/").split("/")[-1]
        for ext in DANGEROUS_INNER_EXTENSIONS:
            if lower_name.endswith(ext):
                if any(tok in base_name for tok in STARTUP_INNER_TOKENS):
                    indicators.append({
                        "id": "ARCHIVE_STARTUP_SCRIPT",
                        "severity": "moderate",
                        "explanation": f"Archive contains a startup-related script or executable ('{info.filename}')."
                    })
                else:
                    indicators.append({
                        "id": "DANGEROUS_ARCHIVE_CONTENTS",
                        "severity": "moderate",
                        "explanation": f"Archive contains an executable or script file ('{info.filename}')."
                    })
                parts = [p for p in base_name.split(".") if p]
                if len(parts) >= 3 and f".{parts[-2]}" in BENIGN_INNER_DECOYS:
                    indicators.append({
                        "id": "ARCHIVE_DOUBLE_EXTENSION",
                        "severity": "strong",
                        "explanation": f"Archive entry '{info.filename}' uses a deceptive double extension."
                    })
                break

        if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_DECOMPRESSION_RATIO:
            indicators.append({
                "id": "SUSPICIOUS_COMPRESSION_RATIO",
                "severity": "strong",
                "explanation": f"Archive entry '{info.filename}' has an extreme compression ratio (possible zip bomb)."
            })

        if lower_name.endswith(".zip") and info.file_size > 0:
            if depth >= MAX_NESTED_DEPTH:
                indicators.append({
                    "id": "ARCHIVE_NESTING_LIMIT_EXCEEDED",
                    "severity": "moderate",
                    "explanation": f"Archive nesting exceeds maximum inspection depth ({MAX_NESTED_DEPTH}); deeper contents were not inspected."
                })
            elif info.file_size <= MAX_NESTED_READ_BYTES:
                try:
                    nested_bytes = zf.read(info)
                    with zipfile.ZipFile(io.BytesIO(nested_bytes), "r") as nested_zf:
                        _inspect_zip_obj(nested_zf, depth + 1, indicators, stats)
                except (zipfile.BadZipFile, RuntimeError, OSError):
                    indicators.append({
                        "id": "MALFORMED_NESTED_ARCHIVE",
                        "severity": "moderate",
                        "explanation": f"Nested archive '{info.filename}' is corrupted or unreadable."
                    })

    if total_uncompressed > MAX_UNCOMPRESSED_BYTES or (
        total_compressed > 0 and (total_uncompressed / total_compressed) > MAX_DECOMPRESSION_RATIO
    ):
        indicators.append({
            "id": "ZIP_BOMB_RISK",
            "severity": "strong",
            "explanation": "Archive uncompressed size or ratio exceeds safe limits (possible zip bomb)."
        })


def inspect_zip_archive(canonical_path: Path, file_size: int) -> list[dict[str, Any]]:
    """
    Inspects a ZIP archive strictly via metadata/in-memory bounds.
    Never extracts entries to the user's filesystem.
    """
    if file_size > MAX_ARCHIVE_BYTES:
        return [{
            "id": "ARCHIVE_TOO_LARGE_FOR_INSPECTION",
            "severity": "weak",
            "explanation": f"Archive exceeds {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB inspection cap."
        }]

    indicators: list[dict[str, Any]] = []
    stats = {"entryCount": 0}

    try:
        with zipfile.ZipFile(canonical_path, "r") as zf:
            _inspect_zip_obj(zf, depth=1, indicators=indicators, stats=stats)
    except zipfile.BadZipFile:
        indicators.append({
            "id": "MALFORMED_ARCHIVE",
            "severity": "moderate",
            "explanation": "Archive header is corrupted or not a valid ZIP file."
        })
    except OSError:
        indicators.append({
            "id": "ARCHIVE_READ_ERROR",
            "severity": "weak",
            "explanation": "Could not read archive structure."
        })

    # Deduplicate by indicator id + explanation.
    seen = set()
    unique = []
    for ind in indicators:
        key = (ind["id"], ind["explanation"])
        if key not in seen:
            seen.add(key)
            unique.append(ind)
    return unique
