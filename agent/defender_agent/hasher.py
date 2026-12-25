"""Streaming SHA-256 hashing with chunked reads, timeouts, and TOCTOU checks (Phase 3.4)."""

import hashlib
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from .errors import DefenderAgentError
from .file_security import FileIdentity, verify_file_identity

CHUNK_SIZE = 65536  # 64 KB
DEFAULT_MAX_HASH_BYTES = 512 * 1024 * 1024  # 512 MB
DEFAULT_HASH_TIMEOUT_SEC = 20.0


def compute_sha256_streaming(
    canonical_path: Path,
    expected_identity: FileIdentity,
    *,
    chunk_size: int = CHUNK_SIZE,
    max_bytes: int = DEFAULT_MAX_HASH_BYTES,
    timeout_seconds: float = DEFAULT_HASH_TIMEOUT_SEC,
    cancel_event: Optional[threading.Event] = None,
    progress_callback: Optional[Callable[[int, int], None]] = None,
) -> str:
    """
    Computes SHA-256 in fixed-size chunks without loading the file into memory.
    Verifies file identity before and after hashing.
    """
    if expected_identity.size > max_bytes:
        raise DefenderAgentError(
            "FILE_TOO_LARGE",
            f"File size ({expected_identity.size} bytes) exceeds hashing limit ({max_bytes} bytes).",
        )

    verify_file_identity(canonical_path, expected_identity)

    digest = hashlib.sha256()
    bytes_read = 0
    started = time.monotonic()

    try:
        with open(canonical_path, "rb") as handle:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise DefenderAgentError("HASH_CANCELLED", "File hashing was cancelled.")

                if time.monotonic() - started > timeout_seconds:
                    raise DefenderAgentError("HASH_TIMEOUT", "File hashing exceeded time limit.")

                chunk = handle.read(chunk_size)
                if not chunk:
                    break

                bytes_read += len(chunk)
                if bytes_read > max_bytes:
                    raise DefenderAgentError("FILE_TOO_LARGE", "File exceeded maximum hash size while reading.")

                digest.update(chunk)
                if progress_callback is not None:
                    progress_callback(bytes_read, expected_identity.size)
    except PermissionError as exc:
        raise DefenderAgentError("PERMISSION_DENIED", "Permission denied while reading file.") from exc
    except OSError as exc:
        raise DefenderAgentError("FILE_READ_ERROR", f"Error reading file during hashing: {exc}") from exc

    verify_file_identity(canonical_path, expected_identity)
    return digest.hexdigest()
