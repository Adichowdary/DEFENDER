import io
import logging
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from defender_agent.errors import ValidationError
from defender_agent.main import run_loop
from defender_agent.message_validator import validate_message
from defender_agent.protocol import read_message, write_message


class CategoryFilterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _scan_via_agent(self, filename: str, content: bytes, prefs: dict | None = None) -> dict:
        target = self.root / filename
        target.write_bytes(content)

        req: dict = {
            "type": "SCAN_REQUEST",
            "requestId": "cat-1",
            "downloadId": 1,
            "filename": filename,
            "filePath": str(target),
            "fileSize": len(content),
        }
        if prefs is not None:
            req["scanPreferences"] = prefs

        in_buf = io.BytesIO()
        out_buf = io.BytesIO()
        write_message(in_buf, req)
        in_buf.seek(0)

        logger = logging.getLogger("test_cat_null")
        logger.handlers = [logging.NullHandler()]

        with mock.patch("defender_agent.file_security.get_default_allowed_roots", return_value=[self.root]):
            with mock.patch(
                "defender_agent.av_coordinator.scan_file_with_defender",
                return_value={
                    "status": "AV_CLEAN",
                    "defenderStatus": "OPERATIONAL",
                    "signatureOutdated": False,
                    "signature": None,
                    "error": None,
                },
            ):
                code = run_loop(in_buf, out_buf, logger=logger)
        self.assertEqual(code, 0)
        out_buf.seek(0)
        resp = read_message(out_buf)
        self.assertTrue(resp["ok"], resp)
        return resp["data"]

    def test_sensitive_categories_are_scanned_with_sha256(self) -> None:
        pdf = self._scan_via_agent("doc.pdf", b"%PDF-1.7\n%ok\n")
        self.assertEqual(pdf["verdict"], "CLEAN")
        self.assertEqual(len(pdf["sha256"]), 64)

        zip_path = self.root / "arc.zip"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("readme.txt", b"hello")
        zip_res = self._scan_via_agent("arc.zip", zip_path.read_bytes())
        self.assertEqual(zip_res["verdict"], "CLEAN")
        self.assertEqual(len(zip_res["sha256"]), 64)

        exe = self._scan_via_agent("setup.exe", b"MZ" + b"\x00" * 64)
        self.assertEqual(exe["verdict"], "CLEAN")
        self.assertEqual(len(exe["sha256"]), 64)

    def test_ordinary_media_skipped_by_policy_without_sha256_or_clean_verdict(self) -> None:
        jpg = self._scan_via_agent("photo.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF")
        self.assertEqual(jpg["verdict"], "SKIPPED_BY_POLICY")
        self.assertNotIn("sha256", jpg)
        self.assertNotEqual(jpg["verdict"], "CLEAN")

        mp3 = self._scan_via_agent("song.mp3", b"ID3\x04\x00\x00\x00\x00\x00\x00")
        self.assertEqual(mp3["verdict"], "SKIPPED_BY_POLICY")
        self.assertNotIn("sha256", mp3)

        mp4 = self._scan_via_agent("video.mp4", b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00")
        self.assertEqual(mp4["verdict"], "SKIPPED_BY_POLICY")
        self.assertNotIn("sha256", mp4)

    def test_disguised_media_double_extension_and_rtlo_are_never_skipped(self) -> None:
        exe_as_jpg = self._scan_via_agent("photo.jpg", b"MZ" + b"\x00" * 64)
        self.assertEqual(exe_as_jpg["verdict"], "SUSPICIOUS")
        self.assertEqual(len(exe_as_jpg["sha256"]), 64)
        self.assertTrue(any(i["id"] == "EXECUTABLE_DISGUISED_AS_MEDIA" for i in exe_as_jpg["indicators"]))

        script_as_mp4 = self._scan_via_agent("video.mp4", b"<script>alert(1)</script>")
        self.assertEqual(script_as_mp4["verdict"], "SUSPICIOUS")
        self.assertEqual(len(script_as_mp4["sha256"]), 64)
        self.assertTrue(any(i["id"] == "SCRIPT_DISGUISED_AS_MEDIA" for i in script_as_mp4["indicators"]))

        double_ext = self._scan_via_agent("photo.jpg.exe", b"MZ" + b"\x00" * 32)
        self.assertEqual(double_ext["verdict"], "SUSPICIOUS")
        self.assertTrue(any(i["id"] == "DOUBLE_EXTENSION" for i in double_ext["indicators"]))

        rtlo = self._scan_via_agent("photo\u202Egpj.exe", b"MZ" + b"\x00" * 32)
        self.assertEqual(rtlo["verdict"], "SUSPICIOUS")
        self.assertTrue(any(i["id"] == "RTLO_FILENAME_SPOOFING" for i in rtlo["indicators"]))

    def test_unknown_binary_remains_unknown_and_preferences_override_defaults(self) -> None:
        unk = self._scan_via_agent("mystery.bin", b"\x00\x01\x02\x03\x99\x88")
        self.assertEqual(unk["verdict"], "UNKNOWN")
        self.assertEqual(len(unk["sha256"]), 64)

        # User disables documents -> real PDF skipped
        pdf_skipped = self._scan_via_agent("doc.pdf", b"%PDF-1.7\n", prefs={"documents": False})
        self.assertEqual(pdf_skipped["verdict"], "SKIPPED_BY_POLICY")
        self.assertNotIn("sha256", pdf_skipped)

        # User enables images -> real PNG scanned with SHA-256
        png_scanned = self._scan_via_agent(
            "pic.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", prefs={"images": True}
        )
        self.assertEqual(png_scanned["verdict"], "CLEAN")
        self.assertEqual(len(png_scanned["sha256"]), 64)

    def test_invalid_scan_preferences_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            validate_message({
                "type": "SCAN_REQUEST",
                "downloadId": 1,
                "filename": "a.pdf",
                "scanPreferences": {"unknownCat": True},
            })


if __name__ == "__main__":
    unittest.main()
