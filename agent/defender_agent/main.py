"""Main entrypoint and dispatcher for the DEFENDER Python Native Messaging agent."""

import logging
import os
import platform
import sys
from datetime import datetime, timezone
from typing import Any, BinaryIO, Optional

from .av_coordinator import coordinate_scan_verdict
from .clamav_scanner import get_clamav_status
from .config import AGENT_VERSION, HOST_NAME, PROTOCOL_VERSION, get_log_dir
from .microsoft_defender_scanner import get_defender_status
from .errors import DefenderAgentError, make_error_response
from .file_inspector import evaluate_scan_policy, inspect_file_static
from .file_security import validate_download_file, verify_file_identity
from .hasher import compute_sha256_streaming
from .message_validator import validate_message
from .protocol import read_message, write_message
from .quarantine import (
    delete_quarantined_file,
    list_quarantined_files,
    quarantine_file,
    restore_quarantined_file,
)


def configure_logger() -> logging.Logger:
    """Configures diagnostics to stderr / local log file (never stdout)."""
    logger = logging.getLogger("defender_agent")
    if logger.handlers:
        return logger

    logger.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setFormatter(formatter)
    logger.addHandler(stderr_handler)

    try:
        log_dir = get_log_dir()
        log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_dir / "defender_agent.log", encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
    except OSError:
        # Continue with stderr logging if file log path is unavailable.
        pass

    return logger


def dispatch_message(validated: dict[str, Any]) -> dict[str, Any]:
    """Handles validated Stage 3.2 control messages."""
    msg_type = validated["type"]
    request_id = validated.get("requestId")

    if msg_type == "PING":
        data = {
            "pong": True,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    elif msg_type == "GET_AGENT_STATUS":
        data = {
            "status": "READY",
            "hostName": HOST_NAME,
            "platform": platform.system(),
            "pythonVersion": platform.python_version(),
            "capabilities": [
                "PING",
                "GET_AGENT_STATUS",
                "GET_AGENT_VERSION",
                "GET_CLAMAV_STATUS",
                "GET_DEFENDER_STATUS",
                "SCAN_REQUEST",
                "QUARANTINE_FILE",
                "LIST_QUARANTINE",
                "RESTORE_QUARANTINE",
                "DELETE_QUARANTINE",
            ],
            "clamav": get_clamav_status(),
            "microsoftDefender": get_defender_status(),
        }
    elif msg_type == "GET_CLAMAV_STATUS":
        data = get_clamav_status()
    elif msg_type == "GET_DEFENDER_STATUS":
        data = get_defender_status()
    elif msg_type == "GET_AGENT_VERSION":
        data = {
            "version": AGENT_VERSION,
            "protocolVersion": PROTOCOL_VERSION,
        }
    elif msg_type == "SCAN_REQUEST":
        file_path = validated.get("filePath")
        scan_ts = datetime.now(timezone.utc).isoformat()
        if not file_path:
            data = {
                "downloadId": validated["downloadId"],
                "filename": validated["filename"],
                "scanState": "SCAN_RESULT_AVAILABLE",
                "verdict": "UNKNOWN",
                "scanTimestamp": scan_ts,
                "indicators": [],
                "explanation": "No local file path was provided for deep inspection."
            }
        else:
            canonical_path, identity = validate_download_file(file_path)
            policy = evaluate_scan_policy(
                canonical_path,
                validated["filename"],
                scan_preferences=validated.get("scanPreferences"),
            )
            if policy["shouldSkip"]:
                verify_file_identity(canonical_path, identity)
                data = {
                    "downloadId": validated["downloadId"],
                    "filename": validated["filename"],
                    "detectedFormat": policy["detectedFormat"],
                    "category": policy["category"],
                    "fileSize": identity.size,
                    "scanTimestamp": scan_ts,
                    "indicators": [],
                    "scanState": "SCAN_RESULT_AVAILABLE",
                    "verdict": "SKIPPED_BY_POLICY",
                    "explanation": (
                        f"Scanning was skipped by category policy ({policy['category']} scanning is disabled)."
                    ),
                }
            else:
                sha256 = compute_sha256_streaming(canonical_path, identity)
                inspection = inspect_file_static(
                    canonical_path,
                    validated["filename"],
                    identity.size,
                    is_unexpected=bool(validated.get("isUnexpected", False)),
                    header_override=policy["header"],
                )
                scan_prefs = validated.get("scanPreferences") or {}
                clamav_enabled = bool(scan_prefs.get("clamavEnabled", True))
                coordinated = coordinate_scan_verdict(
                    canonical_path,
                    identity,
                    inspection,
                    clamav_enabled=clamav_enabled,
                )
                verify_file_identity(canonical_path, identity)
                data = {
                    "downloadId": validated["downloadId"],
                    "filename": validated["filename"],
                    "sha256": sha256,
                    "detectedFormat": inspection["detectedFormat"],
                    "category": policy["category"],
                    "fileSize": identity.size,
                    "scanTimestamp": scan_ts,
                    "indicators": coordinated["indicators"],
                    "scanState": "SCAN_RESULT_AVAILABLE",
                    "verdict": coordinated["verdict"],
                    "explanation": coordinated["explanation"],
                    "avEngines": coordinated["avEngines"],
                }
    elif msg_type == "QUARANTINE_FILE":
        data = quarantine_file(
            validated["filePath"],
            download_id=validated.get("downloadId"),
            filename=validated["filename"],
            expected_sha256=validated.get("expectedSha256"),
            verdict=validated.get("verdict", "UNKNOWN"),
            indicators=validated.get("indicators", []),
            category=validated.get("category", "other"),
            original_download_date=validated.get("originalDownloadDate", ""),
        )
    elif msg_type == "LIST_QUARANTINE":
        data = {
            "items": list_quarantined_files(),
        }
    elif msg_type == "RESTORE_QUARANTINE":
        data = restore_quarantined_file(validated["quarantineId"])
    elif msg_type == "DELETE_QUARANTINE":
        data = delete_quarantined_file(validated["quarantineId"])
    else:
        return make_error_response("UNSUPPORTED_OPERATION", f"Unsupported operation '{msg_type}'.", request_id)

    response: dict[str, Any] = {
        "ok": True,
        "type": msg_type,
        "data": data,
    }
    if request_id is not None:
        response["requestId"] = request_id
    return response


def run_loop(
    stdin_stream: BinaryIO,
    stdout_stream: BinaryIO,
    logger: Optional[logging.Logger] = None,
) -> int:
    """Processes Native Messaging frames until EOF or fatal protocol framing error."""
    log = logger or configure_logger()
    log.info("DEFENDER Native Messaging agent started (version %s).", AGENT_VERSION)

    while True:
        request_id: Optional[str] = None
        try:
            raw_msg = read_message(stdin_stream)
            if raw_msg is None:
                log.info("Received EOF on stdin; shutting down gracefully.")
                break

            if isinstance(raw_msg, dict) and isinstance(raw_msg.get("requestId"), str):
                request_id = raw_msg.get("requestId")

            validated = validate_message(raw_msg)
            response = dispatch_message(validated)
            write_message(stdout_stream, response)
        except DefenderAgentError as exc:
            log.warning("Agent error (%s): %s", exc.error_code, exc.message)
            write_message(stdout_stream, make_error_response(exc.error_code, exc.message, request_id))
            # Fatal framing errors leave stream boundary unknown; exit cleanly.
            if exc.error_code in {"TRUNCATED_HEADER", "TRUNCATED_MESSAGE", "MESSAGE_TOO_LARGE", "INVALID_LENGTH"}:
                return 1
        except Exception as exc:  # pragma: no cover - defensive guard
            log.exception("Unexpected error in agent loop: %s", exc)
            write_message(stdout_stream, make_error_response("INTERNAL_ERROR", "Internal agent error.", request_id))
            return 1

    return 0


def main() -> int:
    """Entrypoint for Chrome Native Messaging stdio execution."""
    if os.name == "nt":
        import msvcrt

        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)

    return run_loop(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    raise SystemExit(main())
