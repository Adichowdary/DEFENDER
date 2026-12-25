"""Secure local quarantine vault and file management (Phase 3.5)."""

import ctypes
import errno
import json
import os
import re
import shutil
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from .config import get_quarantine_dir
from .dpapi import dpapi_protect, dpapi_unprotect, is_dpapi_available
from .errors import DefenderAgentError, ValidationError
from .file_security import (
    FileIdentity,
    _is_reparse_or_symlink,
    _is_within_root,
    get_default_allowed_roots,
    validate_download_file,
    verify_file_identity,
)
from .hasher import compute_sha256_streaming
from .vault_crypto import (
    NONCE_BYTES,
    TAG_BYTES,
    VAULT_MAGIC,
    _zero_buffer,
    decrypt_file_streaming,
    encrypt_file_streaming,
    generate_and_wrap_key,
    verify_encrypted_file_streaming,
)

QUARANTINE_ID_RE = re.compile(r"^[a-f0-9]{32}$")
CHUNK_SIZE = 64 * 1024
FILE_ATTRIBUTE_READONLY = 0x01
FILE_ATTRIBUTE_NORMAL = 0x80
FILE_ATTRIBUTE_NOT_CONTENT_INDEXED = 0x2000


def validate_quarantine_id(quarantine_id: Any) -> str:
    """Validates that a quarantine identifier is a strict 32-char lowercase hex UUID."""
    if not isinstance(quarantine_id, str) or not QUARANTINE_ID_RE.match(quarantine_id):
        raise ValidationError(
            "INVALID_QUARANTINE_ID",
            "Quarantine identifier must be a valid 32-character hex ID.",
        )
    return quarantine_id


def _capture_identity(path: Path) -> FileIdentity:
    st = os.lstat(path)
    return FileIdentity(
        dev=st.st_dev,
        ino=st.st_ino,
        size=st.st_size,
        mtime_ns=st.st_mtime_ns,
    )


def _set_vault_file_readonly(path: Path, readonly: bool) -> None:
    """Applies or clears read-only / non-indexed attributes without spawning a shell."""
    try:
        if os.name == "nt" and hasattr(ctypes, "windll"):
            attrs = (
                (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
                if readonly
                else FILE_ATTRIBUTE_NORMAL
            )
            ctypes.windll.kernel32.SetFileAttributesW(str(path), attrs)
        else:
            os.chmod(path, 0o400 if readonly else 0o600)
    except OSError:
        pass


def _ensure_quarantine_layout(q_dir: Path) -> tuple[Path, Path]:
    """Creates Quarantine, vault, and staging directories safely."""
    q_dir = q_dir.resolve(strict=False)
    for d in (q_dir, q_dir / "vault", q_dir / "staging"):
        if d.exists() and _is_reparse_or_symlink(d):
            raise ValidationError("UNSAFE_QUARANTINE_DIR", "Quarantine directory cannot be a symlink or reparse point.")
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return q_dir / "vault", q_dir / "staging"


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    tmp = target.with_name(f".{target.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with open(tmp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    except OSError as exc:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        if exc.errno == errno.ENOSPC:
            raise DefenderAgentError("DISK_FULL", "Insufficient disk space to update quarantine metadata.") from exc
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise DefenderAgentError("PERMISSION_DENIED", "Permission denied while updating quarantine metadata.") from exc
        raise DefenderAgentError("METADATA_WRITE_ERROR", "Failed to write quarantine metadata.") from exc


def _load_index(q_dir: Path, use_dpapi: Optional[bool] = None) -> dict[str, dict[str, Any]]:
    dpapi_enabled = is_dpapi_available() if use_dpapi is None else use_dpapi
    dpapi_file = q_dir / "quarantine_index.dpapi"
    json_file = q_dir / "quarantine_index.json"

    if dpapi_enabled and dpapi_file.is_file():
        try:
            raw = dpapi_unprotect(dpapi_file.read_bytes())
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise DefenderAgentError("METADATA_CORRUPTED", "Quarantine metadata could not be decrypted or parsed.") from exc

    if json_file.is_file():
        try:
            data = json.loads(json_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise DefenderAgentError("METADATA_CORRUPTED", "Quarantine metadata JSON is corrupted.") from exc

    return {}


def _save_index(q_dir: Path, index: dict[str, dict[str, Any]], use_dpapi: Optional[bool] = None) -> None:
    dpapi_enabled = is_dpapi_available() if use_dpapi is None else use_dpapi
    payload = json.dumps(index, indent=2, sort_keys=True).encode("utf-8")

    if dpapi_enabled:
        protected = dpapi_protect(payload)
        _atomic_write_bytes(q_dir / "quarantine_index.dpapi", protected)
    else:
        _atomic_write_bytes(q_dir / "quarantine_index.json", payload)


def _write_journal(q_dir: Path, entry: dict[str, Any]) -> None:
    _atomic_write_bytes(
        q_dir / "quarantine_journal.json",
        json.dumps(entry, sort_keys=True).encode("utf-8"),
    )


def _clear_journal(q_dir: Path) -> None:
    journal = q_dir / "quarantine_journal.json"
    if journal.exists():
        try:
            journal.unlink()
        except OSError:
            pass


def _copy_chunked_fsync(src: Path, dst: Path) -> None:
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            fout.write(chunk)
        fout.flush()
        os.fsync(fout.fileno())


def _check_disk_space(target_dir: Path, required_bytes: int) -> None:
    try:
        usage = shutil.disk_usage(target_dir)
        if usage.free < required_bytes + 4096:
            raise DefenderAgentError("DISK_FULL", "Insufficient disk space for quarantine operation.")
    except OSError:
        pass


def recover_interrupted_operations(
    quarantine_dir: Optional[Path] = None,
    *,
    use_dpapi: Optional[bool] = None,
) -> list[str]:
    """
    Recovers from interrupted quarantine or restore operations recorded in
    quarantine_journal.json without losing or silently deleting user files.
    """
    q_dir = (quarantine_dir or get_quarantine_dir()).resolve(strict=False)
    vault_dir, staging_dir = _ensure_quarantine_layout(q_dir)
    recovered: list[str] = []

    # Clean up any leftover staging temp files.
    for tmp in staging_dir.glob("*.tmp"):
        try:
            tmp.unlink()
            recovered.append(f"cleaned_staging:{tmp.name}")
        except OSError:
            pass

    journal_path = q_dir / "quarantine_journal.json"
    if not journal_path.is_file():
        return recovered

    try:
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        _clear_journal(q_dir)
        return recovered

    op = journal.get("op")
    qid = journal.get("quarantineId")
    if not isinstance(qid, str) or not QUARANTINE_ID_RE.match(qid):
        _clear_journal(q_dir)
        return recovered

    index = _load_index(q_dir, use_dpapi=use_dpapi)
    vault_file = vault_dir / f"{qid}.quarantined"
    expected_sha = journal.get("sha256", "")

    if op == "PENDING_QUARANTINE":
        orig_path = Path(journal.get("originalPath", "")) if journal.get("originalPath") else None
        rec = journal.get("record") or {}
        if vault_file.is_file() and qid not in index:
            if rec.get("encrypted") and rec.get("wrappedKey"):
                try:
                    actual_sha = verify_encrypted_file_streaming(
                        vault_file,
                        rec["wrappedKey"],
                        quarantine_id=qid,
                        expected_sha256=expected_sha,
                        expected_size=rec.get("fileSize", 0),
                        use_dpapi=use_dpapi,
                    )
                except DefenderAgentError:
                    actual_sha = ""
            else:
                vault_id = _capture_identity(vault_file)
                actual_sha = compute_sha256_streaming(vault_file, vault_id)

            if expected_sha and actual_sha == expected_sha and (orig_path is None or not orig_path.exists()):
                # File was moved to vault before crash; complete index entry.
                index[qid] = rec
                _save_index(q_dir, index, use_dpapi=use_dpapi)
                recovered.append(f"finalized_quarantine:{qid}")
            elif orig_path is not None and orig_path.is_file():
                # Original still intact; remove duplicate partial/unindexed vault file.
                _set_vault_file_readonly(vault_file, False)
                vault_file.unlink()
                recovered.append(f"rolled_back_quarantine:{qid}")
        _clear_journal(q_dir)
    elif op == "PENDING_RESTORE":
        dest_path = Path(journal.get("destinationPath", "")) if journal.get("destinationPath") else None
        if dest_path and dest_path.is_file():
            dest_id = _capture_identity(dest_path)
            dest_sha = compute_sha256_streaming(dest_path, dest_id)
            if expected_sha and dest_sha == expected_sha:
                # Restore succeeded before index/vault cleanup.
                if vault_file.is_file():
                    _set_vault_file_readonly(vault_file, False)
                    vault_file.unlink()
                index.pop(qid, None)
                _save_index(q_dir, index, use_dpapi=use_dpapi)
                recovered.append(f"finalized_restore:{qid}")
            elif vault_file.is_file():
                # Partial destination; remove partial copy and preserve vault file.
                dest_path.unlink()
                recovered.append(f"rolled_back_restore:{qid}")
        _clear_journal(q_dir)
    elif op == "PENDING_DELETE":
        if vault_file.is_file():
            _set_vault_file_readonly(vault_file, False)
            vault_file.unlink()
        if qid in index:
            index.pop(qid, None)
            _save_index(q_dir, index, use_dpapi=use_dpapi)
        recovered.append(f"finalized_delete:{qid}")
        _clear_journal(q_dir)

    return recovered


def _validate_restore_destination(raw_path: str, allowed_roots: Optional[Iterable[Path]] = None) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        raise ValidationError("INVALID_DESTINATION", "Restore destination path is invalid.")
    if raw_path.startswith("\\\\") or raw_path.startswith("//"):
        raise ValidationError("INVALID_DESTINATION", "Network UNC paths are not allowed.")

    candidate = Path(raw_path)
    if ".." in candidate.parts or not candidate.is_absolute():
        raise ValidationError("INVALID_DESTINATION", "Restore destination must be a safe absolute path.")

    resolved_parent = candidate.parent.resolve(strict=False)
    roots = list(allowed_roots) if allowed_roots is not None else get_default_allowed_roots()
    if not any(_is_within_root(resolved_parent, r.resolve(strict=False)) for r in roots):
        raise ValidationError("OUTSIDE_ALLOWED_DIRS", "Restore destination is outside allowed user directories.")

    if resolved_parent.exists() and _is_reparse_or_symlink(resolved_parent):
        raise ValidationError("UNSAFE_SYMLINK", "Restore destination directory cannot be a symlink or reparse point.")

    resolved_target = resolved_parent / candidate.name
    if resolved_target.exists():
        raise DefenderAgentError("DESTINATION_EXISTS", f"File '{candidate.name}' already exists at the destination.")

    return resolved_target


def _sanitize_public_record(record: dict[str, Any]) -> dict[str, Any]:
    verdict = record.get("verdict", "UNKNOWN")
    return {
        "quarantineId": record["quarantineId"],
        "downloadId": record.get("downloadId"),
        "filename": record.get("filename", "unknown"),
        "category": record.get("category", "other"),
        "fileSize": record.get("fileSize", 0),
        "sha256": record.get("sha256", ""),
        "verdict": verdict,
        "indicators": record.get("indicators", []),
        "originalDownloadDate": record.get("originalDownloadDate", ""),
        "quarantineDate": record.get("quarantineDate", ""),
        "unresolvedDetection": verdict in {"SUSPICIOUS", "MALICIOUS", "UNKNOWN", "SCAN_FAILED"},
    }


def quarantine_file(
    file_path: str,
    *,
    download_id: Optional[int],
    filename: str,
    expected_sha256: Optional[str] = None,
    verdict: str = "UNKNOWN",
    indicators: Optional[list[dict[str, Any]]] = None,
    category: str = "other",
    original_download_date: str = "",
    quarantine_dir: Optional[Path] = None,
    allowed_roots: Optional[Iterable[Path]] = None,
    use_dpapi: Optional[bool] = None,
    _simulate_crash_after_stage: bool = False,
) -> dict[str, Any]:
    """
    Safely moves a validated local download into the Quarantine vault with
    TOCTOU checks, SHA-256 verification, atomic metadata updates, and crash journaling.
    """
    q_dir = (quarantine_dir or get_quarantine_dir()).resolve(strict=False)
    vault_dir, staging_dir = _ensure_quarantine_layout(q_dir)
    recover_interrupted_operations(q_dir, use_dpapi=use_dpapi)

    canonical_path, identity = validate_download_file(file_path, allowed_roots=allowed_roots)
    actual_sha = compute_sha256_streaming(canonical_path, identity)
    verify_file_identity(canonical_path, identity)

    if expected_sha256 and actual_sha.lower() != expected_sha256.lower():
        raise DefenderAgentError(
            "IDENTITY_MISMATCH",
            "File SHA-256 does not match the scanned file record; quarantine aborted.",
        )

    _check_disk_space(q_dir, identity.size + len(VAULT_MAGIC) + NONCE_BYTES + TAG_BYTES)

    qid = uuid.uuid4().hex
    staged_file = staging_dir / f"{qid}.tmp"
    vault_file = vault_dir / f"{qid}.quarantined"
    now_iso = datetime.now(timezone.utc).isoformat()
    raw_key, wrapped_key = generate_and_wrap_key(use_dpapi=use_dpapi)

    record = {
        "quarantineId": qid,
        "downloadId": download_id,
        "filename": filename,
        "originalPath": str(canonical_path),
        "category": category or "other",
        "fileSize": identity.size,
        "sha256": actual_sha,
        "verdict": verdict or "UNKNOWN",
        "indicators": indicators or [],
        "originalDownloadDate": original_download_date or now_iso,
        "quarantineDate": now_iso,
        "encrypted": True,
        "cipherFormat": "AES-256-GCM",
        "wrappedKey": wrapped_key,
    }

    _write_journal(
        q_dir,
        {
            "op": "PENDING_QUARANTINE",
            "quarantineId": qid,
            "sha256": actual_sha,
            "originalPath": str(canonical_path),
            "record": record,
        },
    )

    try:
        encrypt_file_streaming(
            canonical_path,
            staged_file,
            raw_key,
            quarantine_id=qid,
            original_sha256=actual_sha,
        )
        _zero_buffer(raw_key)

        # Authenticate ciphertext and verify decrypted SHA-256 before removing original.
        verify_encrypted_file_streaming(
            staged_file,
            wrapped_key,
            quarantine_id=qid,
            expected_sha256=actual_sha,
            expected_size=identity.size,
            use_dpapi=use_dpapi,
        )

        if _simulate_crash_after_stage:
            raise RuntimeError("Simulated crash after staging.")

        os.replace(staged_file, vault_file)
        _set_vault_file_readonly(vault_file, True)

        # Verify original identity one last time before removing source.
        verify_file_identity(canonical_path, identity)
        canonical_path.unlink()

        index = _load_index(q_dir, use_dpapi=use_dpapi)
        index[qid] = record
        _save_index(q_dir, index, use_dpapi=use_dpapi)
        _clear_journal(q_dir)
    except OSError as exc:
        if staged_file.exists():
            try:
                staged_file.unlink()
            except OSError:
                pass
        if exc.errno == errno.ENOSPC:
            raise DefenderAgentError("DISK_FULL", "Insufficient disk space during quarantine move.") from exc
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise DefenderAgentError("PERMISSION_DENIED", "Permission denied during quarantine move.") from exc
        raise DefenderAgentError("QUARANTINE_FAILED", f"Quarantine operation failed: {exc}") from exc
    finally:
        _zero_buffer(raw_key)

    return _sanitize_public_record(record)


def list_quarantined_files(
    *,
    quarantine_dir: Optional[Path] = None,
    use_dpapi: Optional[bool] = None,
) -> list[dict[str, Any]]:
    """Lists all quarantined file records after running crash recovery."""
    q_dir = (quarantine_dir or get_quarantine_dir()).resolve(strict=False)
    _ensure_quarantine_layout(q_dir)
    recover_interrupted_operations(q_dir, use_dpapi=use_dpapi)
    index = _load_index(q_dir, use_dpapi=use_dpapi)
    records = [_sanitize_public_record(rec) for rec in index.values()]
    records.sort(key=lambda r: r.get("quarantineDate", ""), reverse=True)
    return records


def restore_quarantined_file(
    quarantine_id: str,
    *,
    quarantine_dir: Optional[Path] = None,
    allowed_roots: Optional[Iterable[Path]] = None,
    use_dpapi: Optional[bool] = None,
) -> dict[str, Any]:
    """
    Restores a verified quarantined file back to its safe original path
    without overwriting existing files.
    """
    qid = validate_quarantine_id(quarantine_id)
    q_dir = (quarantine_dir or get_quarantine_dir()).resolve(strict=False)
    vault_dir, staging_dir = _ensure_quarantine_layout(q_dir)
    recover_interrupted_operations(q_dir, use_dpapi=use_dpapi)

    index = _load_index(q_dir, use_dpapi=use_dpapi)
    record = index.get(qid)
    if not record:
        raise DefenderAgentError("QUARANTINE_NOT_FOUND", "Quarantine record not found.")

    vault_file = vault_dir / f"{qid}.quarantined"
    if not vault_file.is_file() or _is_reparse_or_symlink(vault_file):
        raise DefenderAgentError("QUARANTINE_FILE_MISSING", "Quarantined file is missing or unsafe.")

    expected_sha = record.get("sha256", "")
    expected_size = record.get("fileSize", 0)
    dest_path = _validate_restore_destination(record.get("originalPath", ""), allowed_roots=allowed_roots)
    _check_disk_space(dest_path.parent, expected_size)

    _write_journal(
        q_dir,
        {
            "op": "PENDING_RESTORE",
            "quarantineId": qid,
            "sha256": expected_sha,
            "destinationPath": str(dest_path),
        },
    )

    restore_tmp = staging_dir / f"{qid}.restore.tmp"
    lock_file = q_dir / f".restore_{qid}.lock"
    try:
        lock_fd = os.open(lock_file, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(lock_fd)
    except FileExistsError as exc:
        raise DefenderAgentError(
            "RESTORE_IN_PROGRESS",
            "A restore operation for this quarantined file is already in progress.",
        ) from exc

    try:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        if _is_reparse_or_symlink(dest_path.parent):
            raise ValidationError("UNSAFE_SYMLINK", "Restore destination directory cannot be a symlink or reparse point.")

        if record.get("encrypted"):
            restored_sha = decrypt_file_streaming(
                vault_file,
                restore_tmp,
                record.get("wrappedKey", ""),
                quarantine_id=qid,
                expected_sha256=expected_sha,
                expected_size=expected_size,
                use_dpapi=use_dpapi,
            )
            source_for_dest = restore_tmp
        else:
            vault_identity = _capture_identity(vault_file)
            vault_sha = compute_sha256_streaming(vault_file, vault_identity)
            if vault_sha != expected_sha or vault_identity.size != expected_size:
                raise DefenderAgentError("IDENTITY_MISMATCH", "Quarantined file failed integrity verification.")
            restored_sha = vault_sha
            source_for_dest = vault_file

        # Atomic exclusive file creation (CREATE_NEW / O_CREAT|O_EXCL):
        # never overwrites an existing destination and never follows an existing symlink.
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
        try:
            dest_fd = os.open(dest_path, flags, 0o600)
        except FileExistsError as exc:
            raise DefenderAgentError(
                "DESTINATION_EXISTS",
                f"File '{dest_path.name}' already exists at the destination.",
            ) from exc

        try:
            with os.fdopen(dest_fd, "wb") as fout, open(source_for_dest, "rb") as fin:
                while True:
                    chunk = fin.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    fout.write(chunk)
                fout.flush()
                os.fsync(fout.fileno())
        except Exception:
            if dest_path.exists() and not _is_reparse_or_symlink(dest_path):
                dest_path.unlink(missing_ok=True)
            raise

        if _is_reparse_or_symlink(dest_path):
            raise ValidationError("UNSAFE_SYMLINK", "Restored destination resolved to an unsafe symlink.")

        dest_id = _capture_identity(dest_path)
        verified_sha = compute_sha256_streaming(dest_path, dest_id)
        if verified_sha != expected_sha:
            dest_path.unlink(missing_ok=True)
            raise DefenderAgentError("VERIFICATION_FAILED", "Restored file failed SHA-256 verification.")

        if restore_tmp.exists():
            restore_tmp.unlink(missing_ok=True)

        _set_vault_file_readonly(vault_file, False)
        vault_file.unlink()

        index.pop(qid, None)
        _save_index(q_dir, index, use_dpapi=use_dpapi)
        _clear_journal(q_dir)
    except OSError as exc:
        if restore_tmp.exists():
            try:
                restore_tmp.unlink()
            except OSError:
                pass
        if exc.errno == errno.ENOSPC:
            raise DefenderAgentError("DISK_FULL", "Insufficient disk space to restore file.") from exc
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise DefenderAgentError("PERMISSION_DENIED", "Permission denied while restoring file.") from exc
        raise DefenderAgentError("RESTORE_FAILED", f"Restore operation failed: {exc}") from exc
    finally:
        if restore_tmp.exists():
            try:
                restore_tmp.unlink()
            except OSError:
                pass
        if lock_file.exists():
            try:
                lock_file.unlink()
            except OSError:
                pass

    return {
        "restored": True,
        "quarantineId": qid,
        "filename": record.get("filename", dest_path.name),
        "sha256": restored_sha,
        "unresolvedDetection": record.get("verdict") in {"SUSPICIOUS", "MALICIOUS", "UNKNOWN", "SCAN_FAILED"},
    }


def delete_quarantined_file(
    quarantine_id: str,
    *,
    quarantine_dir: Optional[Path] = None,
    use_dpapi: Optional[bool] = None,
) -> dict[str, Any]:
    """Permanently deletes a verified quarantined file and removes its metadata."""
    qid = validate_quarantine_id(quarantine_id)
    q_dir = (quarantine_dir or get_quarantine_dir()).resolve(strict=False)
    vault_dir, _ = _ensure_quarantine_layout(q_dir)
    recover_interrupted_operations(q_dir, use_dpapi=use_dpapi)

    index = _load_index(q_dir, use_dpapi=use_dpapi)
    record = index.get(qid)
    if not record:
        raise DefenderAgentError("QUARANTINE_NOT_FOUND", "Quarantine record not found.")

    vault_file = vault_dir / f"{qid}.quarantined"
    if not vault_file.is_file() or _is_reparse_or_symlink(vault_file):
        raise DefenderAgentError("QUARANTINE_FILE_MISSING", "Quarantined file is missing or unsafe.")

    vault_identity = _capture_identity(vault_file)
    expected_sha = record.get("sha256", "")
    if record.get("encrypted"):
        expected_enc_size = record.get("fileSize", 0) + len(VAULT_MAGIC) + NONCE_BYTES + TAG_BYTES
        if vault_identity.size != expected_enc_size:
            raise DefenderAgentError("IDENTITY_MISMATCH", "Encrypted quarantined file size mismatch before deletion.")
    else:
        vault_sha = compute_sha256_streaming(vault_file, vault_identity)
        if vault_sha != expected_sha or vault_identity.size != record.get("fileSize"):
            raise DefenderAgentError("IDENTITY_MISMATCH", "Quarantined file failed integrity verification before deletion.")

    _write_journal(
        q_dir,
        {
            "op": "PENDING_DELETE",
            "quarantineId": qid,
            "sha256": expected_sha,
        },
    )

    try:
        _set_vault_file_readonly(vault_file, False)
        vault_file.unlink()
        index.pop(qid, None)
        _save_index(q_dir, index, use_dpapi=use_dpapi)
        _clear_journal(q_dir)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            raise DefenderAgentError("PERMISSION_DENIED", "Permission denied while deleting quarantined file.") from exc
        raise DefenderAgentError("DELETE_FAILED", f"Permanent deletion failed: {exc}") from exc

    return {
        "deleted": True,
        "quarantineId": qid,
        "filename": record.get("filename", "unknown"),
        "sha256": expected_sha,
    }
