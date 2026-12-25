"""Comprehensive security, TOCTOU, crash recovery, and DPAPI tests for Phase 3.5 Quarantine."""

import errno
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from defender_agent.dpapi import dpapi_protect, dpapi_unprotect, is_dpapi_available
from defender_agent.errors import DefenderAgentError, ValidationError
from defender_agent.message_validator import validate_message
from defender_agent.quarantine import (
    delete_quarantined_file,
    list_quarantined_files,
    quarantine_file,
    recover_interrupted_operations,
    restore_quarantined_file,
    validate_quarantine_id,
)


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.downloads_dir = self.base / "downloads"
        self.downloads_dir.mkdir()
        self.q_dir = self.base / "quarantine"
        self.roots = [self.downloads_dir]

    def tearDown(self):
        # Clear any read-only attributes before TemporaryDirectory cleanup on Windows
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
        sha = hashlib.sha256(content).hexdigest()
        return p, sha

    def test_quarantine_list_restore_and_prevent_overwrite(self):
        sample, sha = self._create_sample("suspect.ps1", b"Write-Output 'test'\n")
        rec = quarantine_file(
            str(sample),
            download_id=1,
            filename="suspect.ps1",
            expected_sha256=sha,
            verdict="SUSPICIOUS",
            indicators=[{"id": "OBFUSCATED_SCRIPT_PATTERNS", "severity": "moderate", "explanation": "test"}],
            category="scripts",
            quarantine_dir=self.q_dir,
            allowed_roots=self.roots,
        )
        self.assertFalse(sample.exists())
        self.assertRegex(rec["quarantineId"], r"^[a-f0-9]{32}$")
        self.assertEqual(rec["sha256"], sha)
        self.assertTrue(rec["unresolvedDetection"])

        items = list_quarantined_files(quarantine_dir=self.q_dir)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["quarantineId"], rec["quarantineId"])

        # Prevent overwriting existing file at destination
        sample.write_bytes(b"existing-user-file")
        with self.assertRaises(DefenderAgentError) as ctx:
            restore_quarantined_file(rec["quarantineId"], quarantine_dir=self.q_dir, allowed_roots=self.roots)
        self.assertEqual(ctx.exception.error_code, "DESTINATION_EXISTS")
        sample.unlink()

        # Restore succeeds when destination is clear
        res = restore_quarantined_file(rec["quarantineId"], quarantine_dir=self.q_dir, allowed_roots=self.roots)
        self.assertTrue(res["restored"])
        self.assertEqual(res["sha256"], sha)
        self.assertTrue(res["unresolvedDetection"])
        self.assertTrue(sample.is_file())
        self.assertEqual(list_quarantined_files(quarantine_dir=self.q_dir), [])

    def test_permanent_delete_removes_only_selected_file(self):
        s1, sha1 = self._create_sample("a.exe", b"MZ\x00\x01")
        s2, sha2 = self._create_sample("b.exe", b"MZ\x00\x02")
        r1 = quarantine_file(str(s1), download_id=1, filename="a.exe", expected_sha256=sha1, verdict="SUSPICIOUS", quarantine_dir=self.q_dir, allowed_roots=self.roots)
        r2 = quarantine_file(str(s2), download_id=2, filename="b.exe", expected_sha256=sha2, verdict="SUSPICIOUS", quarantine_dir=self.q_dir, allowed_roots=self.roots)

        deleted = delete_quarantined_file(r1["quarantineId"], quarantine_dir=self.q_dir)
        self.assertTrue(deleted["deleted"])
        remaining = list_quarantined_files(quarantine_dir=self.q_dir)
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0]["quarantineId"], r2["quarantineId"])

    def test_filename_collisions_use_unique_internal_ids(self):
        p1, sha1 = self._create_sample("payload.exe", b"MZ\x00first")
        r1 = quarantine_file(str(p1), download_id=1, filename="payload.exe", expected_sha256=sha1, verdict="SUSPICIOUS", quarantine_dir=self.q_dir, allowed_roots=self.roots)
        p2, sha2 = self._create_sample("payload.exe", b"MZ\x00second")
        r2 = quarantine_file(str(p2), download_id=2, filename="payload.exe", expected_sha256=sha2, verdict="SUSPICIOUS", quarantine_dir=self.q_dir, allowed_roots=self.roots)

        self.assertNotEqual(r1["quarantineId"], r2["quarantineId"])
        items = list_quarantined_files(quarantine_dir=self.q_dir)
        self.assertEqual(len(items), 2)

    def test_dpapi_protection_roundtrip_on_windows(self):
        if not is_dpapi_available():
            self.skipTest("DPAPI only available on Windows")
        secret = b'{"test":"metadata"}'
        cipher = dpapi_protect(secret)
        self.assertNotIn(b"metadata", cipher)
        self.assertEqual(dpapi_unprotect(cipher), secret)

    def test_path_traversal_and_invalid_quarantine_ids_rejected(self):
        with self.assertRaises(ValidationError):
            quarantine_file(str(self.downloads_dir / ".." / "evil.exe"), download_id=1, filename="evil.exe", quarantine_dir=self.q_dir, allowed_roots=self.roots)

        for bad_id in ("", "../etc/passwd", "not-hex", "a" * 31, "A" * 32, "a" * 33):
            with self.assertRaises(ValidationError):
                validate_quarantine_id(bad_id)

    def test_symlink_and_reparse_point_rejected(self):
        target = self.downloads_dir / "real.txt"
        target.write_bytes(b"hello")
        link = self.downloads_dir / "link.txt"
        try:
            os.symlink(target, link)
        except OSError:
            self.skipTest("Symlink creation requires elevated privileges on this Windows host")

        with self.assertRaises(ValidationError) as ctx:
            quarantine_file(str(link), download_id=1, filename="link.txt", quarantine_dir=self.q_dir, allowed_roots=self.roots)
        self.assertIn(ctx.exception.error_code, {"UNSAFE_SYMLINK", "OUTSIDE_ALLOWED_DIRS"})

    def test_toctou_and_sha256_mismatch_aborted(self):
        sample, _ = self._create_sample("swap.exe", b"MZ\x00original")
        wrong_sha = "0" * 64
        with self.assertRaises(DefenderAgentError) as ctx:
            quarantine_file(str(sample), download_id=1, filename="swap.exe", expected_sha256=wrong_sha, verdict="SUSPICIOUS", quarantine_dir=self.q_dir, allowed_roots=self.roots)
        self.assertEqual(ctx.exception.error_code, "IDENTITY_MISMATCH")
        self.assertTrue(sample.is_file())

    def test_missing_file_and_missing_quarantine_id(self):
        with self.assertRaises(ValidationError):
            quarantine_file(str(self.downloads_dir / "missing.exe"), download_id=1, filename="missing.exe", quarantine_dir=self.q_dir, allowed_roots=self.roots)

        with self.assertRaises(DefenderAgentError) as ctx:
            delete_quarantined_file("a" * 32, quarantine_dir=self.q_dir)
        self.assertEqual(ctx.exception.error_code, "QUARANTINE_NOT_FOUND")

    def test_disk_full_and_permission_error_handling(self):
        sample, sha = self._create_sample("big.exe", b"MZ\x00data")
        with patch("defender_agent.quarantine.encrypt_file_streaming", side_effect=OSError(errno.ENOSPC, "No space left")):
            with self.assertRaises(DefenderAgentError) as ctx:
                quarantine_file(str(sample), download_id=1, filename="big.exe", expected_sha256=sha, verdict="SUSPICIOUS", quarantine_dir=self.q_dir, allowed_roots=self.roots)
            self.assertEqual(ctx.exception.error_code, "DISK_FULL")
        self.assertTrue(sample.is_file())

        with patch("defender_agent.quarantine.encrypt_file_streaming", side_effect=OSError(errno.EACCES, "Access denied")):
            with self.assertRaises(DefenderAgentError) as ctx:
                quarantine_file(str(sample), download_id=1, filename="big.exe", expected_sha256=sha, verdict="SUSPICIOUS", quarantine_dir=self.q_dir, allowed_roots=self.roots)
            self.assertEqual(ctx.exception.error_code, "PERMISSION_DENIED")

    def test_crash_recovery_from_interrupted_quarantine_and_restore(self):
        sample, sha = self._create_sample("crash.ps1", b"Write-Host 'hi'")
        with self.assertRaises(RuntimeError):
            quarantine_file(
                str(sample),
                download_id=9,
                filename="crash.ps1",
                expected_sha256=sha,
                verdict="SUSPICIOUS",
                quarantine_dir=self.q_dir,
                allowed_roots=self.roots,
                _simulate_crash_after_stage=True,
            )

        # Staging temp file exists and original is still intact; recovery cleans staging safely.
        actions = recover_interrupted_operations(self.q_dir)
        self.assertTrue(any(a.startswith("cleaned_staging:") for a in actions))
        self.assertTrue(sample.is_file())
        self.assertEqual(list_quarantined_files(quarantine_dir=self.q_dir), [])

    def test_metadata_corruption_detected(self):
        self.q_dir.mkdir(parents=True, exist_ok=True)
        (self.q_dir / "quarantine_index.dpapi").write_bytes(b"corrupted-not-dpapi")
        if not is_dpapi_available():
            (self.q_dir / "quarantine_index.json").write_text("{bad json", encoding="utf-8")
        with self.assertRaises(DefenderAgentError) as ctx:
            list_quarantined_files(quarantine_dir=self.q_dir)
        self.assertEqual(ctx.exception.error_code, "METADATA_CORRUPTED")

    def test_validator_rejects_unconfirmed_restore_delete_and_policy_skipped_quarantine(self):
        with self.assertRaises(ValidationError) as ctx1:
            validate_message({
                "type": "QUARANTINE_FILE",
                "filename": "photo.png",
                "filePath": str(self.downloads_dir / "photo.png"),
                "verdict": "SKIPPED_BY_POLICY",
            })
        self.assertEqual(ctx1.exception.error_code, "POLICY_SKIPPED_NOT_QUARANTINABLE")

        with self.assertRaises(ValidationError) as ctx2:
            validate_message({
                "type": "RESTORE_QUARANTINE",
                "quarantineId": "a" * 32,
                "confirm": False,
            })
        self.assertEqual(ctx2.exception.error_code, "CONFIRMATION_REQUIRED")

        with self.assertRaises(ValidationError) as ctx3:
            validate_message({
                "type": "DELETE_QUARANTINE",
                "quarantineId": "a" * 32,
            })
        self.assertEqual(ctx3.exception.error_code, "CONFIRMATION_REQUIRED")

    def test_windows_junction_reparse_point_rejected(self):
        if os.name != "nt":
            self.skipTest("Windows NTFS junction test only applies on Windows")
        import subprocess
        target_dir = self.base / "outside_target"
        target_dir.mkdir()
        secret = target_dir / "secret.txt"
        secret.write_bytes(b"sensitive")
        junction_dir = self.downloads_dir / "junc_dir"
        try:
            subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction_dir), str(target_dir)],
                check=True,
                capture_output=True,
            )
        except (OSError, subprocess.CalledProcessError):
            # Verify reparse-point rejection directly via FILE_ATTRIBUTE_REPARSE_POINT if sandbox blocks mklink
            sample, _ = self._create_sample("reparse.txt", b"data")
            from defender_agent.file_security import validate_download_file
            fake_stat = os.stat_result((0o100644, 1, 1, 1, 0, 0, 4, 0, 0, 0))
            with patch("defender_agent.file_security.os.lstat") as mock_lstat:
                class _FakeStat:
                    st_mode = fake_stat.st_mode
                    st_file_attributes = 0x0400  # FILE_ATTRIBUTE_REPARSE_POINT
                mock_lstat.return_value = _FakeStat()
                with self.assertRaises(ValidationError) as ctx:
                    validate_download_file(str(sample), allowed_roots=self.roots)
                self.assertIn(ctx.exception.error_code, {"SYMLINK_REJECTED", "UNSAFE_SYMLINK"})
            return
        try:
            with self.assertRaises(ValidationError) as ctx:
                quarantine_file(
                    str(junction_dir / "secret.txt"),
                    download_id=11,
                    filename="secret.txt",
                    quarantine_dir=self.q_dir,
                    allowed_roots=self.roots,
                )
            self.assertIn(ctx.exception.error_code, {"UNSAFE_SYMLINK", "OUTSIDE_ALLOWED_DIRS"})
        finally:
            if junction_dir.exists():
                os.rmdir(junction_dir)

    def test_live_file_replacement_toctou_aborts_quarantine(self):
        sample, sha = self._create_sample("live_swap.exe", b"MZ\x00original_bytes")
        from defender_agent.file_security import verify_file_identity as real_verify

        call_count = {"n": 0}

        def swap_during_scan(path, expected_identity):
            call_count["n"] += 1
            if call_count["n"] == 2:
                # Simulate attacker replacing file content before unlink
                Path(path).write_bytes(b"MZ\x00attacker_replaced_longer_payload")
            return real_verify(path, expected_identity)

        with patch("defender_agent.quarantine.verify_file_identity", side_effect=swap_during_scan):
            with self.assertRaises(DefenderAgentError) as ctx:
                quarantine_file(
                    str(sample),
                    download_id=12,
                    filename="live_swap.exe",
                    expected_sha256=sha,
                    verdict="SUSPICIOUS",
                    quarantine_dir=self.q_dir,
                    allowed_roots=self.roots,
                )
            self.assertEqual(ctx.exception.error_code, "FILE_REPLACED_DURING_SCAN")

    def test_crash_recovery_pending_restore_pending_delete_and_corrupted_journal(self):
        # 1. Interrupted restore with partial destination -> rolls back partial dest, keeps vault intact
        sample, sha = self._create_sample("recover_me.ps1", b"Write-Output 'ok'")
        rec = quarantine_file(
            str(sample),
            download_id=13,
            filename="recover_me.ps1",
            expected_sha256=sha,
            verdict="SUSPICIOUS",
            quarantine_dir=self.q_dir,
            allowed_roots=self.roots,
        )
        qid = rec["quarantineId"]
        sample.write_bytes(b"partial-corrupt")
        (self.q_dir / "quarantine_journal.json").write_text(
            json.dumps({
                "op": "PENDING_RESTORE",
                "quarantineId": qid,
                "sha256": sha,
                "destinationPath": str(sample),
            }),
            encoding="utf-8",
        )
        actions = recover_interrupted_operations(self.q_dir)
        self.assertTrue(any(a == f"rolled_back_restore:{qid}" for a in actions))
        self.assertFalse(sample.exists())
        self.assertEqual(len(list_quarantined_files(quarantine_dir=self.q_dir)), 1)

        # 2. Interrupted delete after vault unlink -> finalizes index cleanup
        vault_file = self.q_dir / "vault" / f"{qid}.quarantined"
        os.chmod(vault_file, 0o600)
        vault_file.unlink()
        (self.q_dir / "quarantine_journal.json").write_text(
            json.dumps({"op": "PENDING_DELETE", "quarantineId": qid, "sha256": sha}),
            encoding="utf-8",
        )
        del_actions = recover_interrupted_operations(self.q_dir)
        self.assertTrue(any(a == f"finalized_delete:{qid}" for a in del_actions))
        self.assertEqual(list_quarantined_files(quarantine_dir=self.q_dir), [])

        # 3. Corrupted journal JSON -> cleared safely without losing vault
        (self.q_dir / "quarantine_journal.json").write_text("{corrupt_json", encoding="utf-8")
        recover_interrupted_operations(self.q_dir)
        self.assertFalse((self.q_dir / "quarantine_journal.json").exists())

    def test_native_messaging_path_and_shell_injection_rejected(self):
        # Arbitrary path injection in RESTORE_QUARANTINE / DELETE_QUARANTINE rejected
        with self.assertRaises(ValidationError) as ctx1:
            validate_message({
                "type": "RESTORE_QUARANTINE",
                "quarantineId": "a" * 32,
                "confirm": True,
                "filePath": "C:\\Windows\\System32\\cmd.exe",
            })
        self.assertEqual(ctx1.exception.error_code, "UNKNOWN_FIELDS")

        # Invalid message structures
        for bad_msg in ("not-a-dict", {}, {"type": "DROP_TABLE"}):
            with self.assertRaises(ValidationError):
                validate_message(bad_msg)

        # Shell metacharacters in filename/path are never executed; traversal is rejected
        with self.assertRaises(ValidationError):
            validate_message({
                "type": "QUARANTINE_FILE",
                "filename": "..\\calc.exe",
                "filePath": str(self.downloads_dir / "calc.exe"),
            })

    def test_restore_destination_creation_race_aborts_without_overwrite(self):
        sample, sha = self._create_sample("race_target.ps1", b"Write-Output 'quarantined'")
        rec = quarantine_file(
            str(sample),
            download_id=21,
            filename="race_target.ps1",
            expected_sha256=sha,
            verdict="SUSPICIOUS",
            quarantine_dir=self.q_dir,
            allowed_roots=self.roots,
        )
        qid = rec["quarantineId"]

        from defender_agent.quarantine import _validate_restore_destination as real_validate_dest

        def create_during_race(raw_path, allowed_roots=None):
            dest = real_validate_dest(raw_path, allowed_roots=allowed_roots)
            # Attacker creates destination file AFTER validation check succeeds
            dest.write_bytes(b"EXISTING_USER_DATA_DO_NOT_OVERWRITE")
            return dest

        with patch("defender_agent.quarantine._validate_restore_destination", side_effect=create_during_race):
            with self.assertRaises(DefenderAgentError) as ctx:
                restore_quarantined_file(qid, quarantine_dir=self.q_dir, allowed_roots=self.roots)
            self.assertEqual(ctx.exception.error_code, "DESTINATION_EXISTS")

        # Existing destination was not overwritten, and encrypted vault file remains intact
        self.assertEqual(sample.read_bytes(), b"EXISTING_USER_DATA_DO_NOT_OVERWRITE")
        self.assertEqual(len(list_quarantined_files(quarantine_dir=self.q_dir)), 1)

    def test_concurrent_restore_rejected_safely(self):
        sample, sha = self._create_sample("concurrent.ps1", b"Write-Output 'concurrent'")
        rec = quarantine_file(
            str(sample),
            download_id=22,
            filename="concurrent.ps1",
            expected_sha256=sha,
            verdict="SUSPICIOUS",
            quarantine_dir=self.q_dir,
            allowed_roots=self.roots,
        )
        qid = rec["quarantineId"]
        lock_file = self.q_dir / f".restore_{qid}.lock"
        lock_file.write_text("", encoding="utf-8")
        try:
            with self.assertRaises(DefenderAgentError) as ctx:
                restore_quarantined_file(qid, quarantine_dir=self.q_dir, allowed_roots=self.roots)
            self.assertEqual(ctx.exception.error_code, "RESTORE_IN_PROGRESS")
            self.assertFalse(sample.exists())
            self.assertEqual(len(list_quarantined_files(quarantine_dir=self.q_dir)), 1)
        finally:
            lock_file.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
