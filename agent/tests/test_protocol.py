import io
import json
import struct
import unittest

from defender_agent.errors import MessageTooLargeError, ProtocolError
from defender_agent.protocol import read_message, write_message


class PartialReadStream(io.BytesIO):
    """Simulates OS pipe returning small chunks (e.g. 2 bytes at a time)."""

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            return super().read(size)
        return super().read(min(size, 2))


class ProtocolTests(unittest.TestCase):
    def _frame(self, data: bytes) -> bytes:
        return struct.pack("=I", len(data)) + data

    def test_roundtrip_single_and_multiple_messages(self) -> None:
        buf = io.BytesIO()
        write_message(buf, {"type": "PING", "requestId": "1"})
        write_message(buf, {"type": "GET_AGENT_VERSION", "requestId": "2"})
        buf.seek(0)

        m1 = read_message(buf)
        m2 = read_message(buf)
        m3 = read_message(buf)
        self.assertEqual(m1, {"type": "PING", "requestId": "1"})
        self.assertEqual(m2, {"type": "GET_AGENT_VERSION", "requestId": "2"})
        self.assertIsNone(m3)

    def test_partial_reads(self) -> None:
        payload = json.dumps({"type": "PING"}).encode("utf-8")
        stream = PartialReadStream(self._frame(payload))
        self.assertEqual(read_message(stream), {"type": "PING"})

    def test_zero_length_rejected(self) -> None:
        stream = io.BytesIO(struct.pack("=I", 0))
        with self.assertRaises(ProtocolError) as ctx:
            read_message(stream)
        self.assertEqual(ctx.exception.error_code, "INVALID_LENGTH")

    def test_oversized_message_rejected(self) -> None:
        stream = io.BytesIO(struct.pack("=I", 128 * 1024))
        with self.assertRaises(MessageTooLargeError) as ctx:
            read_message(stream, max_bytes=1024)
        self.assertEqual(ctx.exception.error_code, "MESSAGE_TOO_LARGE")

    def test_invalid_json_rejected(self) -> None:
        stream = io.BytesIO(self._frame(b"{not-json"))
        with self.assertRaises(ProtocolError) as ctx:
            read_message(stream)
        self.assertEqual(ctx.exception.error_code, "INVALID_JSON")

    def test_truncated_payload_rejected(self) -> None:
        stream = io.BytesIO(struct.pack("=I", 20) + b"short")
        with self.assertRaises(ProtocolError) as ctx:
            read_message(stream)
        self.assertEqual(ctx.exception.error_code, "TRUNCATED_MESSAGE")


if __name__ == "__main__":
    unittest.main()
