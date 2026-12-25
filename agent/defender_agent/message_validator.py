"""Strict message schema validator for Stage 3.2 Native Messaging."""

from typing import Any

from .config import MAX_STRING_LENGTH
from .errors import ValidationError
from .file_inspector import DEFAULT_SCAN_PREFERENCES

SUPPORTED_OPERATIONS = frozenset({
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
})

ALLOWED_FIELDS = frozenset({
    "type",
    "requestId",
    "downloadId",
    "filename",
    "filePath",
    "mime",
    "fileSize",
    "sourceDomain",
    "isUnexpected",
    "initiationClass",
    "scanPreferences",
    "quarantineId",
    "expectedSha256",
    "verdict",
    "indicators",
    "category",
    "originalDownloadDate",
    "confirm",
})


def validate_message(message: Any) -> dict[str, Any]:
    """
    Validates an incoming Native Messaging JSON object against the strict Stage 3.2 schema.
    Rejects unknown operations, unknown fields, invalid types, and oversized strings.
    """
    if not isinstance(message, dict):
        raise ValidationError("INVALID_MESSAGE", "Message must be a JSON object.")

    extra_fields = set(message.keys()) - ALLOWED_FIELDS
    if extra_fields:
        raise ValidationError(
            "UNKNOWN_FIELDS",
            f"Unsupported message field(s): {', '.join(sorted(extra_fields))}.",
        )

    msg_type = message.get("type")
    if not isinstance(msg_type, str) or not msg_type:
        raise ValidationError("MISSING_TYPE", "Message must include a non-empty string 'type'.")

    if len(msg_type) > MAX_STRING_LENGTH:
        raise ValidationError("STRING_TOO_LONG", "Message 'type' exceeds maximum length.")

    if msg_type not in SUPPORTED_OPERATIONS:
        raise ValidationError(
            "UNSUPPORTED_OPERATION",
            f"Unsupported operation '{msg_type}'.",
        )

    request_id = message.get("requestId")
    if request_id is not None:
        if not isinstance(request_id, str) or not request_id:
            raise ValidationError("INVALID_REQUEST_ID", "'requestId' must be a non-empty string.")
        if len(request_id) > MAX_STRING_LENGTH:
            raise ValidationError("STRING_TOO_LONG", "'requestId' exceeds maximum length.")

    if msg_type == "SCAN_REQUEST":
        download_id = message.get("downloadId")
        if not isinstance(download_id, int) or isinstance(download_id, bool) or download_id < 0:
            raise ValidationError("INVALID_DOWNLOAD_ID", "'downloadId' must be a non-negative integer.")

        filename = message.get("filename")
        if not isinstance(filename, str) or not filename.strip() or len(filename) > MAX_STRING_LENGTH:
            raise ValidationError("INVALID_FILENAME", "'filename' must be a non-empty bounded string.")
        if "/" in filename or "\\" in filename or ".." in filename:
            raise ValidationError("UNSAFE_FILENAME", "'filename' must be a basename without path separators.")

        mime = message.get("mime")
        if mime is not None and (not isinstance(mime, str) or len(mime) > MAX_STRING_LENGTH):
            raise ValidationError("INVALID_MIME", "'mime' must be a bounded string.")

        file_size = message.get("fileSize")
        if file_size is not None and (
            not isinstance(file_size, int) or isinstance(file_size, bool) or file_size < -1
        ):
            raise ValidationError("INVALID_FILE_SIZE", "'fileSize' must be an integer >= -1.")

        source_domain = message.get("sourceDomain")
        if source_domain is not None and (
            not isinstance(source_domain, str) or len(source_domain) > MAX_STRING_LENGTH
        ):
            raise ValidationError("INVALID_SOURCE_DOMAIN", "'sourceDomain' must be a bounded string.")

        file_path = message.get("filePath")
        if file_path is not None and (
            not isinstance(file_path, str) or not file_path.strip() or len(file_path) > 1024
        ):
            raise ValidationError("INVALID_FILE_PATH", "'filePath' must be a non-empty bounded string.")

        is_unexpected = message.get("isUnexpected", False)
        if not isinstance(is_unexpected, bool):
            raise ValidationError("INVALID_IS_UNEXPECTED", "'isUnexpected' must be a boolean.")

        initiation_class = message.get("initiationClass")
        if initiation_class is not None and (
            not isinstance(initiation_class, str) or len(initiation_class) > MAX_STRING_LENGTH
        ):
            raise ValidationError("INVALID_INITIATION_CLASS", "'initiationClass' must be a bounded string.")

        scan_preferences = message.get("scanPreferences")
        if scan_preferences is not None:
            if not isinstance(scan_preferences, dict):
                raise ValidationError("INVALID_SCAN_PREFERENCES", "'scanPreferences' must be an object.")
            allowed_pref_keys = set(DEFAULT_SCAN_PREFERENCES.keys()) | {
                "downloadNotifications",
                "suspiciousWarnings",
                "clamavEnabled",
            }
            unknown_prefs = set(scan_preferences.keys()) - allowed_pref_keys
            if unknown_prefs:
                raise ValidationError(
                    "INVALID_SCAN_PREFERENCES",
                    f"Unknown scan preference key(s): {', '.join(sorted(unknown_prefs))}.",
                )
            for k, v in scan_preferences.items():
                if not isinstance(v, bool):
                    raise ValidationError("INVALID_SCAN_PREFERENCES", f"Preference '{k}' must be boolean.")

        return {
            "type": msg_type,
            "requestId": request_id,
            "downloadId": download_id,
            "filename": filename.strip(),
            "filePath": file_path,
            "mime": mime,
            "fileSize": file_size,
            "sourceDomain": source_domain,
            "isUnexpected": is_unexpected,
            "initiationClass": initiation_class,
            "scanPreferences": scan_preferences,
        }

    if msg_type == "QUARANTINE_FILE":
        download_id = message.get("downloadId")
        if download_id is not None and (
            not isinstance(download_id, int) or isinstance(download_id, bool) or download_id < 0
        ):
            raise ValidationError("INVALID_DOWNLOAD_ID", "'downloadId' must be a non-negative integer.")

        filename = message.get("filename")
        if not isinstance(filename, str) or not filename.strip() or len(filename) > MAX_STRING_LENGTH:
            raise ValidationError("INVALID_FILENAME", "'filename' must be a non-empty bounded string.")
        if "/" in filename or "\\" in filename or ".." in filename:
            raise ValidationError("UNSAFE_FILENAME", "'filename' must be a basename without path separators.")

        file_path = message.get("filePath")
        if not isinstance(file_path, str) or not file_path.strip() or len(file_path) > 1024:
            raise ValidationError("INVALID_FILE_PATH", "'filePath' must be a non-empty bounded string.")

        expected_sha256 = message.get("expectedSha256")
        if expected_sha256 is not None and (
            not isinstance(expected_sha256, str) or len(expected_sha256) > 64
        ):
            raise ValidationError("INVALID_SHA256", "'expectedSha256' must be a valid SHA-256 hex string.")

        verdict = message.get("verdict", "UNKNOWN")
        if not isinstance(verdict, str) or verdict not in {
            "CLEAN", "SUSPICIOUS", "MALICIOUS", "UNKNOWN", "SCAN_FAILED", "SKIPPED_BY_POLICY"
        }:
            raise ValidationError("INVALID_VERDICT", "'verdict' must be a valid scan verdict.")

        if verdict == "SKIPPED_BY_POLICY":
            raise ValidationError(
                "POLICY_SKIPPED_NOT_QUARANTINABLE",
                "Ordinary media skipped by policy cannot be quarantined automatically.",
            )

        category = message.get("category", "other")
        if not isinstance(category, str) or len(category) > 64:
            raise ValidationError("INVALID_CATEGORY", "'category' must be a bounded string.")

        indicators = message.get("indicators", [])
        if not isinstance(indicators, list) or len(indicators) > 50:
            raise ValidationError("INVALID_INDICATORS", "'indicators' must be a bounded list.")

        orig_date = message.get("originalDownloadDate", "")
        if not isinstance(orig_date, str) or len(orig_date) > 64:
            raise ValidationError("INVALID_DATE", "'originalDownloadDate' must be a bounded string.")

        return {
            "type": msg_type,
            "requestId": request_id,
            "downloadId": download_id,
            "filename": filename.strip(),
            "filePath": file_path,
            "expectedSha256": expected_sha256,
            "verdict": verdict,
            "indicators": indicators,
            "category": category,
            "originalDownloadDate": orig_date,
        }

    if msg_type in {"RESTORE_QUARANTINE", "DELETE_QUARANTINE"}:
        from .quarantine import validate_quarantine_id

        allowed_op_fields = {"type", "requestId", "quarantineId", "confirm"}
        disallowed = set(message.keys()) - allowed_op_fields
        if disallowed:
            raise ValidationError(
                "UNKNOWN_FIELDS",
                f"Field(s) not allowed for {msg_type}: {', '.join(sorted(disallowed))}.",
            )

        qid = validate_quarantine_id(message.get("quarantineId"))
        confirm = message.get("confirm")
        if confirm is not True:
            raise ValidationError(
                "CONFIRMATION_REQUIRED",
                f"'{msg_type}' requires explicit confirmation (confirm: true).",
            )
        return {
            "type": msg_type,
            "requestId": request_id,
            "quarantineId": qid,
            "confirm": True,
        }

    allowed_ctrl_fields = {"type", "requestId"}
    disallowed_ctrl = set(message.keys()) - allowed_ctrl_fields
    if disallowed_ctrl:
        raise ValidationError(
            "UNKNOWN_FIELDS",
            f"Field(s) not allowed for {msg_type}: {', '.join(sorted(disallowed_ctrl))}.",
        )

    return {
        "type": msg_type,
        "requestId": request_id,
    }
