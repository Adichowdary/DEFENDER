"""Chrome Native Messaging binary framing protocol (4-byte native-endian length + UTF-8 JSON)."""

import json
import struct
from typing import Any, BinaryIO, Optional

from .config import MAX_MESSAGE_BYTES, MAX_RESPONSE_BYTES
from .errors import MessageTooLargeError, ProtocolError


def _read_exact(stream: BinaryIO, num_bytes: int) -> bytes:
    """Reads exactly num_bytes, handling partial reads cleanly."""
    chunks: list[bytes] = []
    remaining = num_bytes
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            if not chunks:
                return b""
            raise ProtocolError("TRUNCATED_MESSAGE", "Unexpected EOF while reading message.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_message(
    stdin_stream: BinaryIO,
    max_bytes: int = MAX_MESSAGE_BYTES,
) -> Optional[dict[str, Any]]:
    """
    Reads one Native Messaging frame from stdin_stream.
    Returns None on clean EOF before the 4-byte header.
    """
    header = _read_exact(stdin_stream, 4)
    if not header:
        return None
    if len(header) < 4:
        raise ProtocolError("TRUNCATED_HEADER", "Incomplete 4-byte message length header.")

    (length,) = struct.unpack("=I", header)
    if length == 0:
        raise ProtocolError("INVALID_LENGTH", "Message length must be greater than zero.")
    if length > max_bytes:
        raise MessageTooLargeError(
            "MESSAGE_TOO_LARGE",
            f"Incoming message length ({length} bytes) exceeds limit ({max_bytes} bytes).",
        )

    raw_payload = _read_exact(stdin_stream, length)
    if len(raw_payload) != length:
        raise ProtocolError("TRUNCATED_MESSAGE", "Incomplete message payload.")

    try:
        text = raw_payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ProtocolError("INVALID_UTF8", "Message payload is not valid UTF-8.") from exc

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProtocolError("INVALID_JSON", "Message payload is not valid JSON.") from exc

    if not isinstance(parsed, dict):
        raise ProtocolError("INVALID_PAYLOAD", "Top-level JSON message must be an object.")

    return parsed


def write_message(stdout_stream: BinaryIO, payload: dict[str, Any]) -> None:
    """Writes one Native Messaging frame to stdout_stream and flushes."""
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_RESPONSE_BYTES:
        raise ProtocolError(
            "RESPONSE_TOO_LARGE",
            f"Outgoing message ({len(encoded)} bytes) exceeds Chrome limit.",
        )
    header = struct.pack("=I", len(encoded))
    stdout_stream.write(header)
    stdout_stream.write(encoded)
    stdout_stream.flush()
