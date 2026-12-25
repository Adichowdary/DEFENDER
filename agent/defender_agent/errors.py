"""Structured errors and safe error response helpers."""

from typing import Any, Optional


class DefenderAgentError(Exception):
    """Base error for DEFENDER Native Messaging agent."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


class ProtocolError(DefenderAgentError):
    """Raised when Native Messaging framing or UTF-8/JSON decoding fails."""


class MessageTooLargeError(ProtocolError):
    """Raised when an incoming message exceeds MAX_MESSAGE_BYTES."""


class ValidationError(DefenderAgentError):
    """Raised when a decoded JSON message violates the strict schema."""


def make_error_response(
    error_code: str,
    message: str,
    request_id: Optional[str] = None,
) -> dict[str, Any]:
    """Builds a structured JSON error payload."""
    payload: dict[str, Any] = {
        "ok": False,
        "errorCode": error_code,
        "error": message,
    }
    if request_id is not None:
        payload["requestId"] = request_id
    return payload
