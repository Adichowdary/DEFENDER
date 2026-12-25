"""Streaming AES-256-GCM quarantine vault encryption with Windows DPAPI key wrapping."""

import base64
import hashlib
import os
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .dpapi import dpapi_protect, dpapi_unprotect, is_dpapi_available
from .errors import DefenderAgentError

VAULT_MAGIC = b"DFNDQ001"  # 8-byte magic + format version 001
NONCE_BYTES = 12
TAG_BYTES = 16
KEY_BYTES = 32
STREAM_CHUNK_BYTES = 64 * 1024  # 64 KB bounded streaming buffer


def _zero_buffer(buf: bytearray) -> None:
    """Overwrites mutable key material in memory."""
    for i in range(len(buf)):
        buf[i] = 0


def generate_and_wrap_key(use_dpapi: Optional[bool] = None) -> tuple[bytearray, str]:
    """
    Generates a random 256-bit key via os.urandom and wraps it with Windows DPAPI.
    Returns (mutable_key_bytearray, base64_wrapped_key).
    """
    dpapi_enabled = is_dpapi_available() if use_dpapi is None else use_dpapi
    if not dpapi_enabled:
        raise DefenderAgentError(
            "DPAPI_UNAVAILABLE",
            "Windows DPAPI is required to protect per-file quarantine keys.",
        )

    raw_key = bytearray(os.urandom(KEY_BYTES))
    try:
        wrapped = dpapi_protect(bytes(raw_key), description="DEFENDER Quarantine File Key")
        return raw_key, base64.b64encode(wrapped).decode("ascii")
    except Exception as exc:
        _zero_buffer(raw_key)
        raise DefenderAgentError("KEY_WRAP_FAILED", "Failed to protect quarantine encryption key via DPAPI.") from exc


def unwrap_key(wrapped_key_b64: str, use_dpapi: Optional[bool] = None) -> bytearray:
    """Recovers a per-file AES-256 key from its DPAPI-protected base64 blob."""
    dpapi_enabled = is_dpapi_available() if use_dpapi is None else use_dpapi
    if not dpapi_enabled:
        raise DefenderAgentError(
            "DPAPI_UNAVAILABLE",
            "Windows DPAPI is required to decrypt quarantine keys.",
        )

    if not isinstance(wrapped_key_b64, str) or not wrapped_key_b64:
        raise DefenderAgentError("INVALID_KEY_METADATA", "Missing DPAPI-protected file key.")

    try:
        cipher_blob = base64.b64decode(wrapped_key_b64, validate=True)
        plain = dpapi_unprotect(cipher_blob)
        if len(plain) != KEY_BYTES:
            raise DefenderAgentError("INVALID_KEY_METADATA", "Unwrapped key has invalid length.")
        return bytearray(plain)
    except DefenderAgentError:
        raise
    except Exception as exc:
        raise DefenderAgentError("KEY_UNWRAP_FAILED", "Failed to unwrap quarantine key via DPAPI.") from exc


def _build_aad(quarantine_id: str, original_sha256: str) -> bytes:
    return f"{quarantine_id}:{original_sha256.lower()}".encode("utf-8")


def encrypt_file_streaming(
    src_path: Path,
    dst_path: Path,
    key: bytearray,
    *,
    quarantine_id: str,
    original_sha256: str,
) -> dict[str, object]:
    """
    Stream-encrypts src_path to dst_path using AES-256-GCM in 64 KB chunks.
    Format: MAGIC (8B) || NONCE (12B) || CIPHERTEXT || GCM_TAG (16B).
    """
    if len(key) != KEY_BYTES:
        raise DefenderAgentError("INVALID_KEY_METADATA", "Encryption key must be 32 bytes.")

    nonce = os.urandom(NONCE_BYTES)
    aad = _build_aad(quarantine_id, original_sha256)
    cipher = Cipher(algorithms.AES(bytes(key)), modes.GCM(nonce))
    encryptor = cipher.encryptor()
    encryptor.authenticate_additional_data(aad)

    total_plain = 0
    with open(src_path, "rb") as fin, open(dst_path, "wb") as fout:
        fout.write(VAULT_MAGIC)
        fout.write(nonce)
        while True:
            chunk = fin.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            total_plain += len(chunk)
            fout.write(encryptor.update(chunk))
        fout.write(encryptor.finalize())
        fout.write(encryptor.tag)
        fout.flush()
        os.fsync(fout.fileno())

    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "tag": base64.b64encode(encryptor.tag).decode("ascii"),
        "plaintextBytes": total_plain,
    }


def verify_encrypted_file_streaming(
    enc_path: Path,
    wrapped_key_b64: str,
    *,
    quarantine_id: str,
    expected_sha256: str,
    expected_size: int,
    use_dpapi: Optional[bool] = None,
) -> str:
    """
    Authenticates and stream-decrypts enc_path in memory (without writing plaintext
    to disk), verifying GCM tag and original SHA-256.
    """
    key = unwrap_key(wrapped_key_b64, use_dpapi=use_dpapi)
    try:
        return _stream_decrypt_internal(
            enc_path,
            None,
            key,
            quarantine_id=quarantine_id,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
        )
    finally:
        _zero_buffer(key)


def decrypt_file_streaming(
    enc_path: Path,
    dst_path: Path,
    wrapped_key_b64: str,
    *,
    quarantine_id: str,
    expected_sha256: str,
    expected_size: int,
    use_dpapi: Optional[bool] = None,
) -> str:
    """
    Authenticates and stream-decrypts enc_path to dst_path in 64 KB chunks.
    Deletes dst_path immediately if authentication or SHA-256 verification fails.
    """
    key = unwrap_key(wrapped_key_b64, use_dpapi=use_dpapi)
    try:
        return _stream_decrypt_internal(
            enc_path,
            dst_path,
            key,
            quarantine_id=quarantine_id,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
        )
    except Exception:
        if dst_path.exists():
            try:
                dst_path.unlink()
            except OSError:
                pass
        raise
    finally:
        _zero_buffer(key)


def _stream_decrypt_internal(
    enc_path: Path,
    dst_path: Optional[Path],
    key: bytearray,
    *,
    quarantine_id: str,
    expected_sha256: str,
    expected_size: int,
) -> str:
    file_size = enc_path.stat().st_size
    min_size = len(VAULT_MAGIC) + NONCE_BYTES + TAG_BYTES
    if file_size < min_size:
        raise DefenderAgentError("CIPHERTEXT_CORRUPTED", "Encrypted quarantine file is truncated.")

    ciphertext_len = file_size - min_size
    if ciphertext_len != expected_size:
        raise DefenderAgentError("CIPHERTEXT_CORRUPTED", "Encrypted quarantine size does not match metadata.")

    aad = _build_aad(quarantine_id, expected_sha256)
    digest = hashlib.sha256()

    with open(enc_path, "rb") as fin:
        magic = fin.read(len(VAULT_MAGIC))
        if magic != VAULT_MAGIC:
            raise DefenderAgentError("CIPHERTEXT_CORRUPTED", "Invalid encrypted quarantine header.")
        nonce = fin.read(NONCE_BYTES)
        fin.seek(file_size - TAG_BYTES)
        tag = fin.read(TAG_BYTES)
        fin.seek(len(VAULT_MAGIC) + NONCE_BYTES)

        cipher = Cipher(algorithms.AES(bytes(key)), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
        decryptor.authenticate_additional_data(aad)

        fout = open(dst_path, "wb") if dst_path is not None else None
        try:
            remaining = ciphertext_len
            while remaining > 0:
                to_read = min(STREAM_CHUNK_BYTES, remaining)
                chunk = fin.read(to_read)
                if not chunk:
                    raise DefenderAgentError("CIPHERTEXT_CORRUPTED", "Unexpected EOF in encrypted file.")
                plain_chunk = decryptor.update(chunk)
                digest.update(plain_chunk)
                if fout is not None:
                    fout.write(plain_chunk)
                remaining -= len(chunk)

            try:
                tail = decryptor.finalize()
            except InvalidTag as exc:
                raise DefenderAgentError(
                    "AUTHENTICATION_FAILED",
                    "Encrypted quarantine file failed AES-256-GCM authentication.",
                ) from exc

            if tail:
                digest.update(tail)
                if fout is not None:
                    fout.write(tail)

            if fout is not None:
                fout.flush()
                os.fsync(fout.fileno())
        finally:
            if fout is not None:
                fout.close()

    actual_sha = digest.hexdigest()
    if actual_sha.lower() != expected_sha256.lower():
        raise DefenderAgentError(
            "IDENTITY_MISMATCH",
            "Decrypted file SHA-256 does not match original quarantine record.",
        )
    return actual_sha
