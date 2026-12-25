import io
import json
import logging
import struct
import unittest

from defender_agent.main import run_loop
from defender_agent.protocol import read_message, write_message


class MainLoopTests(unittest.TestCase):
    def test_multiple_messages_and_graceful_eof_shutdown(self) -> None:
        in_buf = io.BytesIO()
        out_buf = io.BytesIO()

        write_message(in_buf, {"type": "PING", "requestId": "r1"})
        write_message(in_buf, {"type": "GET_AGENT_STATUS", "requestId": "r2"})
        write_message(in_buf, {"type": "GET_AGENT_VERSION", "requestId": "r3"})
        in_buf.seek(0)

        logger = logging.getLogger("test_agent_null")
        logger.handlers = [logging.NullHandler()]

        exit_code = run_loop(in_buf, out_buf, logger=logger)
        self.assertEqual(exit_code, 0)

        out_buf.seek(0)
        r1 = read_message(out_buf)
        r2 = read_message(out_buf)
        r3 = read_message(out_buf)
        self.assertTrue(r1["ok"])
        self.assertTrue(r1["data"]["pong"])
        self.assertEqual(r2["data"]["status"], "READY")
        self.assertEqual(r3["data"]["protocolVersion"], "1.0")
        self.assertIsNone(read_message(out_buf))

    def test_unknown_operation_returns_structured_error_without_crash(self) -> None:
        in_buf = io.BytesIO()
        out_buf = io.BytesIO()
        write_message(in_buf, {"type": "DELETE_ALL", "requestId": "bad-1"})
        write_message(in_buf, {"type": "PING", "requestId": "good-2"})
        in_buf.seek(0)

        logger = logging.getLogger("test_agent_null")
        logger.handlers = [logging.NullHandler()]

        exit_code = run_loop(in_buf, out_buf, logger=logger)
        self.assertEqual(exit_code, 0)

        out_buf.seek(0)
        err_resp = read_message(out_buf)
        ok_resp = read_message(out_buf)
        self.assertFalse(err_resp["ok"])
        self.assertEqual(err_resp["errorCode"], "UNSUPPORTED_OPERATION")
        self.assertEqual(err_resp["requestId"], "bad-1")
        self.assertTrue(ok_resp["ok"])

    def test_oversized_frame_exits_cleanly_with_error_frame(self) -> None:
        in_buf = io.BytesIO(struct.pack("=I", 5_000_000))
        out_buf = io.BytesIO()
        logger = logging.getLogger("test_agent_null")
        logger.handlers = [logging.NullHandler()]

        exit_code = run_loop(in_buf, out_buf, logger=logger)
        self.assertEqual(exit_code, 1)
        out_buf.seek(0)
        resp = read_message(out_buf)
        self.assertFalse(resp["ok"])
        self.assertEqual(resp["errorCode"], "MESSAGE_TOO_LARGE")


if __name__ == "__main__":
    unittest.main()
