"""Secure local file identification and TOCTOU identity verification (Phase 3.4)."""

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from .config import get_log_dir
from .errors import ValidationError


@dataclass(frozen=True)
class FileIdentity:
    """Immutable filesystem identity snapshot to detect file replacement during scan."""

    dev: int
    ino: int
    size: int
    mtime_ns: int


def get_default_allowed_roots() -> list[Path]:
    """
    Returns default user download/document directories plus any explicitly
    configured custom Chrome download directories from %LOCALAPPDATA%/DEFENDER/config.json.
    """
    home = Path.home()
    roots = [
        home / "Downloads",
        home / "Desktop",
        home / "Documents",
    ]

    temp_dir = os.environ.get("TEMP") or os.environ.get("TMP")
    if temp_dir:
        roots.append(Path(temp_dir))

    # Optional explicit user-configured custom download directories.
    config_file = get_log_dir().parent / "config.json"
    if config_file.is_file():
        try:
            cfg = json.loads(config_file.read_text(encoding="utf-8"))
            for custom in cfg.get("allowedDownloadDirs", []):
                if isinstance(custom, str) and os.path.isabs(custom):
                    roots.append(Path(custom))
        except (OSError, json.JSONDecodeError):
            pass

    return [r.resolve(strict=False) for r in roots]


def _is_reparse_or_symlink(path: Path) -> bool:
    """Checks for POSIX symlinks or Windows reparse points (junctions/symlinks)."""
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False

    if stat.S_ISLNK(st.st_mode):
        return True

    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    if attrs & reparse_flag:
        return True

    return False


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def validate_download_file(
    raw_path: str,
    allowed_roots: Optional[Iterable[Path]] = None,
) -> tuple[Path, FileIdentity]:
    """
    Independently validates a local downloaded file path before reading or hashing.

    Checks:
    - Non-empty absolute path without null bytes, UNC prefixes, or '..' traversal.
    - Located inside an explicit allowed download root.
    - No symlinks or Windows reparse points on the file or parent components up to root.
    - Exists, is a regular file, and is readable.
    - Captures FileIdentity for TOCTOU verification.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValidationError("INVALID_FILE_PATH", "File path must be a non-empty string.")

    if "\x00" in raw_path:
        raise ValidationError("INVALID_FILE_PATH", "File path contains null bytes.")

    if raw_path.startswith("\\\\") or raw_path.startswith("//"):
        raise ValidationError("UNC_PATH_REJECTED", "Network UNC paths are not permitted.")

    if not os.path.isabs(raw_path):
        raise ValidationError("RELATIVE_PATH_REJECTED", "File path must be absolute.")

    raw_parts = Path(raw_path).parts
    if ".." in raw_parts:
        raise ValidationError("PATH_TRAVERSAL_REJECTED", "Path traversal ('..') is not permitted.")

    raw_p = Path(raw_path)
    if _is_reparse_or_symlink(raw_p):
        raise ValidationError(
            "SYMLINK_REJECTED",
            "Symbolic links and Windows reparse points are not permitted.",
        )

    roots = [r.resolve(strict=False) for r in (allowed_roots or get_default_allowed_roots())]
    canonical = raw_p.resolve(strict=False)

    matched_root: Optional[Path] = None
    for root in roots:
        if _is_within_root(canonical, root):
            matched_root = root
            break

    if matched_root is None:
        raise ValidationError(
            "PATH_OUTSIDE_ALLOWED_ROOTS",
            "File path is outside allowed download directories.",
        )

    # Check intermediate directories between matched_root and raw_p for reparse/symlinks.
    curr = raw_p.parent
    while curr != curr.parent and _is_within_root(curr.resolve(strict=False), matched_root):
        if _is_reparse_or_symlink(curr):
            raise ValidationError(
                "SYMLINK_REJECTED",
                "Parent directory contains a symbolic link or reparse point.",
            )
        if curr.resolve(strict=False) == matched_root:
            break
        curr = curr.parent

    if not canonical.exists():
        raise ValidationError("FILE_NOT_FOUND", "Downloaded file does not exist on disk.")

    try:
        st = os.lstat(canonical)
    except OSError as exc:
        raise ValidationError("FILE_STAT_FAILED", f"Cannot inspect file metadata: {exc}") from exc

    if not stat.S_ISREG(st.st_mode):
        raise ValidationError("NOT_A_REGULAR_FILE", "Target path is not a regular file.")

    if not os.access(canonical, os.R_OK):
        raise ValidationError("PERMISSION_DENIED", "Insufficient permissions to read file.")

    identity = FileIdentity(
        dev=st.st_dev,
        ino=st.st_ino,
        size=st.st_size,
        mtime_ns=st.st_mtime_ns,
    )
    return canonical, identity


def verify_file_identity(canonical: Path, expected: FileIdentity) -> None:
    """Re-checks file identity after scanning to detect file replacement or modification."""
    try:
        st = os.lstat(canonical)
    except OSError as exc:
        raise ValidationError("FILE_REPLACED_DURING_SCAN", "File disappeared during scanning.") from exc

    if not stat.S_ISREG(st.st_mode):
        raise ValidationError("FILE_REPLACED_DURING_SCAN", "File is no longer a regular file.")

    current = FileIdentity(
        dev=st.st_dev,
        ino=st.st_ino,
        size=st.st_size,
        mtime_ns=st.st_mtime_ns,
    )
    if current != expected:
        raise ValidationError(
            "FILE_REPLACED_DURING_SCAN",
            "File identity or size changed during scanning.",
        )
