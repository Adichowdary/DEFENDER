import unittest

from defender_agent.errors import ValidationError
from defender_agent.message_validator import validate_message


class ValidatorTests(unittest.TestCase):
    def test_valid_operations(self) -> None:
        for op in ("PING", "GET_AGENT_STATUS", "GET_AGENT_VERSION"):
            res = validate_message({"type": op, "requestId": "req-1"})
            self.assertEqual(res["type"], op)
            self.assertEqual(res["requestId"], "req-1")

    def test_unknown_operation_rejected(self) -> None:
        with self.assertRaises(ValidationError) as ctx:
            validate_message({"type": "RUN_SHELL"})
        self.assertEqual(ctx.exception.error_code, "UNSUPPORTED_OPERATION")

    def test_unknown_fields_rejected(self) -> None:
        with self.assertRaises(ValidationError) as ctx:
            validate_message({"type": "PING", "command": "whoami"})
        self.assertEqual(ctx.exception.error_code, "UNKNOWN_FIELDS")

    def test_oversized_string_rejected(self) -> None:
        with self.assertRaises(ValidationError) as ctx:
            validate_message({"type": "PING", "requestId": "x" * 600})
        self.assertEqual(ctx.exception.error_code, "STRING_TOO_LONG")

    def test_invalid_request_id_type_rejected(self) -> None:
        with self.assertRaises(ValidationError) as ctx:
            validate_message({"type": "PING", "requestId": 12345})
        self.assertEqual(ctx.exception.error_code, "INVALID_REQUEST_ID")

    def test_scan_request_valid_and_rejects_path_traversal(self) -> None:
        ok = validate_message({
            "type": "SCAN_REQUEST",
            "downloadId": 42,
            "filename": "installer.exe",
            "fileSize": 1024,
            "sourceDomain": "example.com"
        })
        self.assertEqual(ok["filename"], "installer.exe")

        for bad_name in ("../evil.exe", "C:\\temp\\evil.exe", "/etc/passwd"):
            with self.assertRaises(ValidationError) as ctx:
                validate_message({"type": "SCAN_REQUEST", "downloadId": 1, "filename": bad_name})
            self.assertEqual(ctx.exception.error_code, "UNSAFE_FILENAME")


if __name__ == "__main__":
    unittest.main()
