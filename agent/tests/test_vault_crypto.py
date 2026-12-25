"""Tests for Phase 3.5 streaming AES-256-GCM quarantine encryption and DPAPI key management."""

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from defender_agent.dpapi import is_dpapi_available
from defender_agent.errors import DefenderAgentError
from defender_agent.quarantine import (
    _load_index,
    _save_index,
    list_quarantined_files,
    quarantine_file,
    restore_quarantined_file,
)
from defender_agent.vault_crypto import (
    VAULT_MAGIC,
    _zero_buffer,
    generate_and_wrap_key,
    unwrap_key,
)


class VaultCryptoTests(unittest.TestCase):
    def setUp(self):
        if not is_dpapi_available():
            self.skipTest("Windows DPAPI is required for vault encryption tests")
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.downloads_dir = self.base / "downloads"
        self.downloads_dir.mkdir()
        self.q_dir = self.base / "quarantine"
        self.roots = [self.downloads_dir]

    def tearDown(self):
        for p in self.base.rglob("*"):
            if p.is_file():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass
        self.tmp_dir.cleanup()

    def _create_sample(self, name: str, content: bytes) -> tuple[Path, str]:
        p = self.downloads_dir / name
        p.write_bytes(content)
        return p, hashlib.sha256(content).hexdigest()

    def test_empty_small_binary_and_large_streaming_encryption_roundtrip(self):
        cases = [
            ("empty.txt", b""),
            ("small.ps1", b"Write-Output 'DEFENDER_SECRET_PLAINTEXT'\n"),
            ("binary.exe", b"MZ\x90\x00" + bytes(range(256)) * 4),
            ("large.bin", os.urandom(300 * 1024)),  # > 4x 64 KB chunks
        ]
        for name, content in cases:
            sample, sha = self._create_sample(name, content)
            rec = quarantine_file(
                str(sample),
                download_id=1,
                filename=name,
                expected_sha256=sha,
                verdict="SUSPICIOUS",
                quarantine_dir=self.q_dir,
                allowed_roots=self.roots,
            )
            qid = rec["quarantineId"]
            vault_file = self.q_dir / "vault" / f"{qid}.quarantined"
            raw_vault = vault_file.read_bytes()
            self.assertTrue(raw_vault.startswith(VAULT_MAGIC))
            if b"DEFENDER_SECRET_PLAINTEXT" in content:
                self.assertNotIn(b"DEFENDER_SECRET_PLAINTEXT", raw_vault)

            res = restore_quarantined_file(qid, quarantine_dir=self.q_dir, allowed_roots=self.roots)
            self.assertEqual(res["sha256"], sha)
            self.assertEqual(sample.read_bytes(), content)

    def test_tampered_ciphertext_and_tag_rejected_without_restoring_plaintext(self):
        content = b"SENSITIVE_TEST_DATA_" * 100
        sample, sha = self._create_sample("tamper.txt", content)
        rec = quarantine_file(
            str(sample),
            download_id=2,
            filename="tamper.txt",
            expected_sha256=sha,
            verdict="SUSPICIOUS",
            quarantine_dir=self.q_dir,
            allowed_roots=self.roots,
        )
        qid = rec["quarantineId"]
        vault_file = self.q_dir / "vault" / f"{qid}.quarantined"

        # Tamper with ciphertext body (byte 25)
        os.chmod(vault_file, 0o600)
        blob = bytearray(vault_file.read_bytes())
        blob[25] ^= 0xFF
        vault_file.write_bytes(bytes(blob))

        with self.assertRaises(DefenderAgentError) as ctx1:
            restore_quarantined_file(qid, quarantine_dir=self.q_dir, allowed_roots=self.roots)
        self.assertEqual(ctx1.exception.error_code, "AUTHENTICATION_FAILED")
        self.assertFalse(sample.exists())

        # Restore ciphertext byte, tamper with last byte (GCM tag)
        blob[25] ^= 0xFF
        blob[-1] ^= 0xFF
        vault_file.write_bytes(bytes(blob))

        with self.assertRaises(DefenderAgentError) as ctx2:
            restore_quarantined_file(qid, quarantine_dir=self.q_dir, allowed_roots=self.roots)
        self.assertEqual(ctx2.exception.error_code, "AUTHENTICATION_FAILED")
        self.assertFalse(sample.exists())

        # Truncated file
        vault_file.write_bytes(bytes(blob[:10]))
        with self.assertRaises(DefenderAgentError) as ctx3:
            restore_quarantined_file(qid, quarantine_dir=self.q_dir, allowed_roots=self.roots)
        self.assertEqual(ctx3.exception.error_code, "CIPHERTEXT_CORRUPTED")

    def test_wrong_key_corrupted_wrapped_key_and_dpapi_unavailable(self):
        sample, sha = self._create_sample("keytest.ps1", b"Write-Host 'key'")
        rec = quarantine_file(
            str(sample),
            download_id=3,
            filename="keytest.ps1",
            expected_sha256=sha,
            verdict="SUSPICIOUS",
            quarantine_dir=self.q_dir,
            allowed_roots=self.roots,
        )
        qid = rec["quarantineId"]

        # Swap wrappedKey with a different valid DPAPI-wrapped key -> AUTHENTICATION_FAILED
        other_key, other_wrapped = generate_and_wrap_key()
        _zero_buffer(other_key)
        index = _load_index(self.q_dir)
        index[qid]["wrappedKey"] = other_wrapped
        _save_index(self.q_dir, index)

        with self.assertRaises(DefenderAgentError) as ctx1:
            restore_quarantined_file(qid, quarantine_dir=self.q_dir, allowed_roots=self.roots)
        self.assertEqual(ctx1.exception.error_code, "AUTHENTICATION_FAILED")
        self.assertFalse(sample.exists())

        # Corrupt wrappedKey -> KEY_UNWRAP_FAILED
        index[qid]["wrappedKey"] = "bm90LWRwYXBp"
        _save_index(self.q_dir, index)
        with self.assertRaises(DefenderAgentError) as ctx2:
            restore_quarantined_file(qid, quarantine_dir=self.q_dir, allowed_roots=self.roots)
        self.assertEqual(ctx2.exception.error_code, "KEY_UNWRAP_FAILED")

        # DPAPI unavailable fails safely
        with self.assertRaises(DefenderAgentError) as ctx3:
            unwrap_key(other_wrapped, use_dpapi=False)
        self.assertEqual(ctx3.exception.error_code, "DPAPI_UNAVAILABLE")

    def test_key_memory_zeroing(self):
        key, wrapped = generate_and_wrap_key()
        self.assertEqual(len(key), 32)
        self.assertTrue(any(b != 0 for b in key))
        _zero_buffer(key)
        self.assertTrue(all(b == 0 for b in key))
        recovered = unwrap_key(wrapped)
        self.assertEqual(len(recovered), 32)
        _zero_buffer(recovered)


if __name__ == "__main__":
    unittest.main()
