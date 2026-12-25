import hashlib
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from defender_agent.errors import DefenderAgentError, ValidationError
from defender_agent.file_inspector import inspect_file_static
from defender_agent.file_security import (
    FileIdentity,
    validate_download_file,
    verify_file_identity,
)
from defender_agent.hasher import compute_sha256_streaming


class FileIntelligenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_file(self, name: str, content: bytes) -> Path:
        p = self.root / name
        p.write_bytes(content)
        return p

    def test_harmless_pdf_and_png_return_clean_with_exact_sha256(self) -> None:
        pdf_bytes = b"%PDF-1.7\n%harmless test fixture\n"
        pdf_path = self._write_file("guide.pdf", pdf_bytes)
        canonical, identity = validate_download_file(str(pdf_path), allowed_roots=[self.root])
        digest = compute_sha256_streaming(canonical, identity)
        self.assertEqual(digest, hashlib.sha256(pdf_bytes).hexdigest())

        res = inspect_file_static(canonical, "guide.pdf", identity.size)
        self.assertEqual(res["detectedFormat"], "pdf_document")
        self.assertEqual(res["verdict"], "CLEAN")

        png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        png_path = self._write_file("icon.png", png_bytes)
        c2, id2 = validate_download_file(str(png_path), allowed_roots=[self.root])
        res2 = inspect_file_static(c2, "icon.png", id2.size)
        self.assertEqual(res2["detectedFormat"], "png_image")
        self.assertEqual(res2["verdict"], "CLEAN")

    def test_extension_mismatches_double_extension_and_rtlo(self) -> None:
        # Harmless MZ header disguised as PDF
        fake_pdf = self._write_file("invoice.pdf", b"MZ" + b"\x00" * 64)
        c1, id1 = validate_download_file(str(fake_pdf), allowed_roots=[self.root])
        r1 = inspect_file_static(c1, "invoice.pdf", id1.size)
        self.assertEqual(r1["verdict"], "SUSPICIOUS")
        self.assertTrue(any(i["id"] == "EXECUTABLE_DISGUISED_AS_DOCUMENT" for i in r1["indicators"]))

        # Script disguised as PNG
        fake_png = self._write_file("avatar.png", b"<script>alert(1)</script>")
        c2, id2 = validate_download_file(str(fake_png), allowed_roots=[self.root])
        r2 = inspect_file_static(c2, "avatar.png", id2.size)
        self.assertEqual(r2["verdict"], "SUSPICIOUS")
        self.assertTrue(any(i["id"] == "SCRIPT_DISGUISED_AS_MEDIA" for i in r2["indicators"]))

        # Double extension & RTLO
        mz_file = self._write_file("invoice.pdf.exe", b"MZ" + b"\x00" * 32)
        c3, id3 = validate_download_file(str(mz_file), allowed_roots=[self.root])
        r3 = inspect_file_static(c3, "invoice.pdf.exe", id3.size)
        self.assertEqual(r3["verdict"], "SUSPICIOUS")
        self.assertTrue(any(i["id"] == "DOUBLE_EXTENSION" for i in r3["indicators"]))

        r4 = inspect_file_static(c3, "report\u202Efdp.exe", id3.size)
        self.assertTrue(any(i["id"] == "RTLO_FILENAME_SPOOFING" for i in r4["indicators"]))

    def test_executable_not_marked_malicious_solely_for_being_exe(self) -> None:
        exe_path = self._write_file("setup.exe", b"MZ" + b"\x00" * 64)
        c, ident = validate_download_file(str(exe_path), allowed_roots=[self.root])
        user_exe = inspect_file_static(c, "setup.exe", ident.size, is_unexpected=False)
        self.assertNotEqual(user_exe["verdict"], "MALICIOUS")
        self.assertEqual(user_exe["verdict"], "CLEAN")

        unexp_exe = inspect_file_static(c, "setup.exe", ident.size, is_unexpected=True)
        self.assertEqual(unexp_exe["verdict"], "SUSPICIOUS")

    def test_empty_file_and_corrupted_archive(self) -> None:
        empty_pdf = self._write_file("empty.pdf", b"")
        c1, id1 = validate_download_file(str(empty_pdf), allowed_roots=[self.root])
        r1 = inspect_file_static(c1, "empty.pdf", id1.size)
        self.assertEqual(r1["verdict"], "UNKNOWN")

        bad_zip = self._write_file("broken.zip", b"not-a-zip-header")
        c2, id2 = validate_download_file(str(bad_zip), allowed_roots=[self.root])
        r2 = inspect_file_static(c2, "broken.zip", id2.size)
        self.assertEqual(r2["verdict"], "SUSPICIOUS")
        self.assertTrue(any(i["id"] == "MALFORMED_ARCHIVE" for i in r2["indicators"]))

    def test_zip_bomb_and_archive_path_traversal_protection(self) -> None:
        # Synthetic safe zip bomb: 2 MB of zeros compressed with DEFLATE
        bomb_path = self.root / "bomb.zip"
        with zipfile.ZipFile(bomb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
        c1, id1 = validate_download_file(str(bomb_path), allowed_roots=[self.root])
        r1 = inspect_file_static(c1, "bomb.zip", id1.size)
        self.assertEqual(r1["verdict"], "SUSPICIOUS")
        self.assertTrue(
            any(i["id"] in {"SUSPICIOUS_COMPRESSION_RATIO", "ZIP_BOMB_RISK"} for i in r1["indicators"])
        )

        # Archive entry path traversal
        trav_path = self.root / "trav.zip"
        with zipfile.ZipFile(trav_path, "w") as zf:
            zf.writestr("../../evil.bat", b"@echo off")
        c2, id2 = validate_download_file(str(trav_path), allowed_roots=[self.root])
        r2 = inspect_file_static(c2, "trav.zip", id2.size)
        self.assertEqual(r2["verdict"], "SUSPICIOUS")
        self.assertTrue(any(i["id"] == "ARCHIVE_PATH_TRAVERSAL" for i in r2["indicators"]))

    def test_large_streaming_hash_progress_timeout_and_cancel(self) -> None:
        big_data = b"A" * (1024 * 1024)  # 1 MB
        big_path = self._write_file("big.bin", big_data)
        c, ident = validate_download_file(str(big_path), allowed_roots=[self.root])

        progress_calls = []
        digest = compute_sha256_streaming(
            c, ident, chunk_size=65536, progress_callback=lambda r, t: progress_calls.append((r, t))
        )
        self.assertEqual(digest, hashlib.sha256(big_data).hexdigest())
        self.assertEqual(len(progress_calls), 16)

        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(DefenderAgentError) as ctx_cancel:
            compute_sha256_streaming(c, ident, cancel_event=cancel)
        self.assertEqual(ctx_cancel.exception.error_code, "HASH_CANCELLED")

        with self.assertRaises(DefenderAgentError) as ctx_timeout:
            compute_sha256_streaming(c, ident, timeout_seconds=-1.0)
        self.assertEqual(ctx_timeout.exception.error_code, "HASH_TIMEOUT")

    def test_path_traversal_outside_roots_symlink_and_file_replacement(self) -> None:
        with self.assertRaises(ValidationError) as ctx_trav:
            validate_download_file(str(self.root / ".." / "secret.txt"), allowed_roots=[self.root])
        self.assertEqual(ctx_trav.exception.error_code, "PATH_TRAVERSAL_REJECTED")

        with self.assertRaises(ValidationError) as ctx_unc:
            validate_download_file("\\\\server\\share\\file.exe", allowed_roots=[self.root])
        self.assertEqual(ctx_unc.exception.error_code, "UNC_PATH_REJECTED")

        with self.assertRaises(ValidationError) as ctx_out:
            validate_download_file("C:\\Windows\\System32\\notepad.exe", allowed_roots=[self.root])
        self.assertEqual(ctx_out.exception.error_code, "PATH_OUTSIDE_ALLOWED_ROOTS")

        # Reparse/symlink rejection
        target = self._write_file("real.txt", b"hello")
        with mock.patch("defender_agent.file_security._is_reparse_or_symlink", return_value=True):
            with self.assertRaises(ValidationError) as ctx_sym:
                validate_download_file(str(target), allowed_roots=[self.root])
            self.assertEqual(ctx_sym.exception.error_code, "SYMLINK_REJECTED")

        # TOCTOU file replacement check
        c, ident = validate_download_file(str(target), allowed_roots=[self.root])
        altered = FileIdentity(dev=ident.dev, ino=ident.ino, size=ident.size + 10, mtime_ns=ident.mtime_ns)
        with self.assertRaises(ValidationError) as ctx_rep:
            verify_file_identity(c, altered)
        self.assertEqual(ctx_rep.exception.error_code, "FILE_REPLACED_DURING_SCAN")

        # Permission denied during hash
        with mock.patch("builtins.open", side_effect=PermissionError("denied")):
            with self.assertRaises(DefenderAgentError) as ctx_perm:
                compute_sha256_streaming(c, ident)
            self.assertEqual(ctx_perm.exception.error_code, "PERMISSION_DENIED")

    def test_unsupported_formats_never_return_clean_and_txt_is_clean(self) -> None:
        txt_path = self._write_file("notes.txt", b"hello defender")
        c_txt, id_txt = validate_download_file(str(txt_path), allowed_roots=[self.root])
        r_txt = inspect_file_static(c_txt, "notes.txt", id_txt.size)
        self.assertEqual(r_txt["verdict"], "CLEAN")

        bin_path = self._write_file("blob.bin", b"\x00\x01\x02\x03\xff\xfe")
        c_bin, id_bin = validate_download_file(str(bin_path), allowed_roots=[self.root])
        r_bin = inspect_file_static(c_bin, "blob.bin", id_bin.size)
        self.assertEqual(r_bin["verdict"], "UNKNOWN")

        rar_path = self._write_file("bundle.rar", b"Rar!\x1a\x07\x00\x00")
        c_rar, id_rar = validate_download_file(str(rar_path), allowed_roots=[self.root])
        r_rar = inspect_file_static(c_rar, "bundle.rar", id_rar.size)
        self.assertEqual(r_rar["verdict"], "UNKNOWN")

    def test_empty_zip_nested_depth_limit_entry_limit_and_exact_size_boundary(self) -> None:
        # Empty file SHA-256 verification
        empty_bin = self._write_file("empty.txt", b"")
        c_emp, id_emp = validate_download_file(str(empty_bin), allowed_roots=[self.root])
        self.assertEqual(
            compute_sha256_streaming(c_emp, id_emp),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )

        # Exact max_bytes accepted, 1 byte over rejected
        exact_path = self._write_file("exact.txt", b"X" * 100)
        c_ex, id_ex = validate_download_file(str(exact_path), allowed_roots=[self.root])
        self.assertEqual(len(compute_sha256_streaming(c_ex, id_ex, max_bytes=100)), 64)
        with self.assertRaises(DefenderAgentError) as ctx_over:
            compute_sha256_streaming(c_ex, id_ex, max_bytes=99)
        self.assertEqual(ctx_over.exception.error_code, "FILE_TOO_LARGE")

        # Empty valid ZIP
        empty_zip = self.root / "empty.zip"
        with zipfile.ZipFile(empty_zip, "w"):
            pass
        c_ez, id_ez = validate_download_file(str(empty_zip), allowed_roots=[self.root])
        self.assertEqual(inspect_file_static(c_ez, "empty.zip", id_ez.size)["verdict"], "CLEAN")

        # Depth 3 nested ZIP -> ARCHIVE_NESTING_LIMIT_EXCEEDED
        import io as _io
        lvl3_buf = _io.BytesIO()
        with zipfile.ZipFile(lvl3_buf, "w") as z3:
            z3.writestr("inner.txt", b"hi")
        lvl2_buf = _io.BytesIO()
        with zipfile.ZipFile(lvl2_buf, "w") as z2:
            z2.writestr("lvl3.zip", lvl3_buf.getvalue())
        deep_zip = self.root / "deep.zip"
        with zipfile.ZipFile(deep_zip, "w") as z1:
            z1.writestr("lvl2.zip", lvl2_buf.getvalue())
        c_dz, id_dz = validate_download_file(str(deep_zip), allowed_roots=[self.root])
        r_dz = inspect_file_static(c_dz, "deep.zip", id_dz.size)
        self.assertEqual(r_dz["verdict"], "SUSPICIOUS")
        self.assertTrue(any(i["id"] == "ARCHIVE_NESTING_LIMIT_EXCEEDED" for i in r_dz["indicators"]))

        # Excessive entry count (> 500)
        many_zip = self.root / "many.zip"
        with zipfile.ZipFile(many_zip, "w") as zm:
            for idx in range(505):
                zm.writestr(f"f{idx}.txt", b"a")
        c_mz, id_mz = validate_download_file(str(many_zip), allowed_roots=[self.root])
        r_mz = inspect_file_static(c_mz, "many.zip", id_mz.size)
        self.assertEqual(r_mz["verdict"], "SUSPICIOUS")
        self.assertTrue(any(i["id"] == "ARCHIVE_ENTRY_LIMIT_EXCEEDED" for i in r_mz["indicators"]))


if __name__ == "__main__":
    unittest.main()
