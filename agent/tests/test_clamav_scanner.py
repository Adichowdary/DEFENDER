"""Tests for Phase 3.6 ClamAV adapter, AV coordinator, and quarantine integration."""

import concurrent.futures
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from defender_agent.av_coordinator import coordinate_scan_verdict
from defender_agent.clamav_scanner import (
    ClamAVInstallation,
    _validate_exe_path,
    get_clamav_status,
    scan_file_with_clamav,
)
from defender_agent.dpapi import is_dpapi_available
from defender_agent.file_security import validate_download_file
from defender_agent.quarantine import quarantine_file, restore_quarantined_file

# Official harmless 68-byte EICAR standard antivirus test string (never real malware).
EICAR_TEST_STRING = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


class ClamAVScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.downloads_dir = self.base / "downloads"
        self.downloads_dir.mkdir()
        self.clam_dir = self.base / "clamav"
        self.clam_dir.mkdir()
        self.db_dir = self.clam_dir / "database"
        self.db_dir.mkdir()
        (self.db_dir / "main.cvd").write_bytes(b"ClamAV-VDB")
        self.clamscan = self.clam_dir / "clamscan.exe"
        self.clamscan.write_bytes(b"MZ")
        self.clamdscan = self.clam_dir / "clamdscan.exe"
        self.clamdscan.write_bytes(b"MZ")
        self.inst = ClamAVInstallation(
            base_dir=self.clam_dir,
            clamscan_exe=self.clamscan,
            clamdscan_exe=self.clamdscan,
            freshclam_exe=None,
            db_dir=self.db_dir,
            freshclam_auto_update=False,
        )

    def tearDown(self):
        for p in self.base.rglob("*"):
            if p.is_file():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass
        self.tmp_dir.cleanup()

    def _make_file(self, name: str, content: bytes) -> tuple[Path, object]:
        p = self.downloads_dir / name
        p.write_bytes(content)
        return validate_download_file(str(p), allowed_roots=[self.downloads_dir])

    def test_clamav_absent_returns_unavailable_and_requires_active_av_for_clean(self):
        canonical, identity = self._make_file("doc.pdf", b"%PDF-1.7\nharmless\n")
        with patch("defender_agent.clamav_scanner.find_clamav_installation", return_value=None):
            res = scan_file_with_clamav(canonical, identity)
        self.assertEqual(res["status"], "AV_UNAVAILABLE")

        # Decision A: When both Defender and ClamAV are unavailable, return UNKNOWN (never CLEAN).
        coord = coordinate_scan_verdict(
            canonical,
            identity,
            {"verdict": "CLEAN", "indicators": [], "explanation": "ok"},
            defender_result={"status": "AV_UNAVAILABLE", "defenderStatus": "UNAVAILABLE", "signature": None, "error": None},
            clamav_result_override=res,
        )
        self.assertEqual(coord["verdict"], "UNKNOWN")
        self.assertTrue(any(i["id"] == "NO_ACTIVE_AV_ENGINE" for i in coord["indicators"]))
        self.assertEqual(coord["avEngines"]["clamav"]["status"], "AV_UNAVAILABLE")

    def test_clean_file_and_eicar_infected_verdict_with_argument_array(self):
        clean_path, clean_id = self._make_file("clean.txt", b"hello world")
        eicar_path, eicar_id = self._make_file("eicar.txt", EICAR_TEST_STRING)

        def fake_run(cmd, **kwargs):
            self.assertEqual(kwargs.get("shell"), False)
            self.assertIn("--", cmd)
            target = cmd[-1]
            if target.endswith("eicar.txt"):
                return subprocess.CompletedProcess(
                    cmd, 1, stdout=f"{target}: Win.Test.EICAR_HDB-1 FOUND\n", stderr=""
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch("defender_agent.clamav_scanner._is_clamd_healthy", return_value=False):
            with patch("defender_agent.clamav_scanner.subprocess.run", side_effect=fake_run):
                clean_res = scan_file_with_clamav(clean_path, clean_id, installation=self.inst)
                eicar_res = scan_file_with_clamav(eicar_path, eicar_id, installation=self.inst)

        self.assertEqual(clean_res["status"], "AV_CLEAN")
        self.assertEqual(eicar_res["status"], "AV_INFECTED")
        self.assertEqual(eicar_res["signature"], "Win.Test.EICAR_HDB-1")

        coord = coordinate_scan_verdict(
            eicar_path,
            eicar_id,
            {"verdict": "CLEAN", "indicators": [], "explanation": "static clean"},
            clamav_result_override=eicar_res,
        )
        self.assertEqual(coord["verdict"], "MALICIOUS")
        self.assertTrue(any(i["id"] == "CLAMAV_DETECTION" for i in coord["indicators"]))

    def test_clamdscan_preferred_when_healthy(self):
        canonical, identity = self._make_file("fast.pdf", b"%PDF-1.7\nok\n")
        seen_cmds = []

        def fake_run(cmd, **kwargs):
            seen_cmds.append(cmd)
            if "--ping" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="PONG\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch("defender_agent.clamav_scanner.subprocess.run", side_effect=fake_run):
            res = scan_file_with_clamav(canonical, identity, installation=self.inst)

        self.assertEqual(res["status"], "AV_CLEAN")
        self.assertEqual(res["mode"], "clamdscan")
        self.assertTrue(any("clamdscan.exe" in c[0] for c in seen_cmds))

    def test_scanner_error_timeout_and_corrupted_output_never_return_clean(self):
        canonical, identity = self._make_file("test.exe", b"MZ\x00\x00")

        with patch("defender_agent.clamav_scanner._is_clamd_healthy", return_value=False):
            # Exit code 2 -> AV_ERROR -> SCAN_FAILED
            with patch(
                "defender_agent.clamav_scanner.subprocess.run",
                return_value=subprocess.CompletedProcess([], 2, stdout="", stderr="Can't open DB"),
            ):
                err_res = scan_file_with_clamav(canonical, identity, installation=self.inst)
            self.assertEqual(err_res["status"], "AV_ERROR")
            coord_err = coordinate_scan_verdict(
                canonical, identity, {"verdict": "CLEAN", "indicators": []}, clamav_result_override=err_res
            )
            self.assertEqual(coord_err["verdict"], "SCAN_FAILED")

            # Timeout -> AV_ERROR -> SCAN_FAILED
            with patch(
                "defender_agent.clamav_scanner.subprocess.run",
                side_effect=subprocess.TimeoutExpired(["clamscan.exe"], 30),
            ):
                to_res = scan_file_with_clamav(canonical, identity, installation=self.inst)
            self.assertEqual(to_res["status"], "AV_ERROR")
            self.assertIn("timed out", to_res["error"].lower())

            # Exit code 1 with corrupted/empty output -> AV_ERROR
            with patch(
                "defender_agent.clamav_scanner.subprocess.run",
                return_value=subprocess.CompletedProcess([], 1, stdout="GARBAGE_NO_FOUND", stderr=""),
            ):
                bad_out = scan_file_with_clamav(canonical, identity, installation=self.inst)
            self.assertEqual(bad_out["status"], "AV_ERROR")

    def test_invalid_executable_path_and_large_file_cap(self):
        non_exe = self.clam_dir / "clamscan.bat"
        non_exe.write_text("@echo off", encoding="utf-8")
        if os.name == "nt":
            self.assertIsNone(_validate_exe_path(non_exe))
        self.assertIsNone(_validate_exe_path(self.clam_dir / "missing.exe"))

        canonical, identity = self._make_file("large.bin", b"A" * 2048)
        res = scan_file_with_clamav(canonical, identity, installation=self.inst, max_file_bytes=1024)
        self.assertEqual(res["status"], "AV_ERROR")
        self.assertIn("exceeds", res["error"])

    def test_path_flag_injection_safely_isolated_behind_double_dash(self):
        canonical, identity = self._make_file("--remove.txt", b"safe")
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["shell"] = kwargs.get("shell")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch("defender_agent.clamav_scanner._is_clamd_healthy", return_value=False):
            with patch("defender_agent.clamav_scanner.subprocess.run", side_effect=fake_run):
                res = scan_file_with_clamav(canonical, identity, installation=self.inst)

        self.assertEqual(res["status"], "AV_CLEAN")
        self.assertFalse(captured["shell"])
        dash_idx = captured["cmd"].index("--")
        self.assertEqual(captured["cmd"][dash_idx + 1], str(canonical))

    def test_concurrent_scanning_and_disagreement_with_microsoft_defender(self):
        files = [self._make_file(f"f{i}.txt", f"payload-{i}".encode()) for i in range(4)]

        def fake_run(cmd, **kwargs):
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with patch("defender_agent.clamav_scanner._is_clamd_healthy", return_value=False):
            with patch("defender_agent.clamav_scanner.subprocess.run", side_effect=fake_run):
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    results = list(
                        pool.map(
                            lambda item: scan_file_with_clamav(item[0], item[1], installation=self.inst),
                            files,
                        )
                    )
        self.assertTrue(all(r["status"] == "AV_CLEAN" for r in results))

        # Disagreement: ClamAV clean, Microsoft Defender infected -> MALICIOUS (never downgraded)
        coord = coordinate_scan_verdict(
            files[0][0],
            files[0][1],
            {"verdict": "CLEAN", "indicators": []},
            clamav_result_override={"status": "AV_CLEAN", "mode": "clamscan", "signature": None, "error": None},
            defender_result={"status": "AV_INFECTED", "signature": "Trojan:Win32/Test!ml", "error": None},
        )
        self.assertEqual(coord["verdict"], "MALICIOUS")
        self.assertTrue(any(i["id"] == "DEFENDER_DETECTION" for i in coord["indicators"]))

    def test_status_parsing_and_eicar_quarantine_integration(self):
        with patch(
            "defender_agent.clamav_scanner.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, stdout="ClamAV 1.4.2/27500/Wed Dec 25 2026\n", stderr=""),
        ):
            status = get_clamav_status(installation=self.inst)
        self.assertTrue(status["installed"])
        self.assertEqual(status["engineVersion"], "1.4.2")
        self.assertEqual(status["databaseVersion"], "27500")
        self.assertTrue(status["databasePresent"])

        if not is_dpapi_available():
            self.skipTest("DPAPI required for quarantine integration")

        fixture_bytes = b"SYNTHETIC_CLAMAV_MALICIOUS_FIXTURE"
        eicar_path, eicar_id = self._make_file("infected_q.txt", fixture_bytes)
        eicar_sha = hashlib.sha256(fixture_bytes).hexdigest()
        coord = coordinate_scan_verdict(
            eicar_path,
            eicar_id,
            {"verdict": "CLEAN", "indicators": []},
            clamav_result_override={"status": "AV_INFECTED", "signature": "Eicar-Test-Signature"},
        )
        self.assertEqual(coord["verdict"], "MALICIOUS")

        q_dir = self.base / "quarantine"
        rec = quarantine_file(
            str(eicar_path),
            download_id=99,
            filename="infected_q.txt",
            expected_sha256=eicar_sha,
            verdict=coord["verdict"],
            indicators=coord["indicators"],
            quarantine_dir=q_dir,
            allowed_roots=[self.downloads_dir],
        )
        self.assertFalse(eicar_path.exists())
        restored = restore_quarantined_file(rec["quarantineId"], quarantine_dir=q_dir, allowed_roots=[self.downloads_dir])
        self.assertEqual(restored["sha256"], eicar_sha)
        self.assertEqual(eicar_path.read_bytes(), fixture_bytes)

    def test_audit_unc_paths_crash_codes_defender_error_and_validator_strictness(self):
        from defender_agent.clamav_scanner import find_clamav_installation
        from defender_agent.errors import ValidationError
        from defender_agent.message_validator import validate_message

        # 1. UNC path in config.json must be rejected
        self.assertIsNone(find_clamav_installation(config_override={"clamavDir": r"\\attacker\share\clamav"}))

        # 2. Unexpected/crash exit codes and empty output on exit code 1 -> AV_ERROR
        canonical, identity = self._make_file("audit.exe", b"MZ\x00\x00")
        with patch("defender_agent.clamav_scanner._is_clamd_healthy", return_value=False):
            for rc in (-11, 3, 3221225477):
                with patch(
                    "defender_agent.clamav_scanner.subprocess.run",
                    return_value=subprocess.CompletedProcess([], rc, stdout="", stderr="crash"),
                ):
                    r = scan_file_with_clamav(canonical, identity, installation=self.inst)
                self.assertEqual(r["status"], "AV_ERROR")

            with patch(
                "defender_agent.clamav_scanner.subprocess.run",
                return_value=subprocess.CompletedProcess([], 1, stdout="", stderr=""),
            ):
                r_empty = scan_file_with_clamav(canonical, identity, installation=self.inst)
            self.assertEqual(r_empty["status"], "AV_ERROR")

        # 3. Microsoft Defender AV_ERROR -> SCAN_FAILED (never CLEAN)
        coord_def_err = coordinate_scan_verdict(
            canonical,
            identity,
            {"verdict": "CLEAN", "indicators": []},
            clamav_result_override={"status": "AV_UNAVAILABLE", "signature": None, "error": None},
            defender_result={"status": "AV_ERROR", "signature": None, "error": "MpCmdRun timed out"},
        )
        self.assertEqual(coord_def_err["verdict"], "SCAN_FAILED")
        self.assertTrue(any(i["id"] == "DEFENDER_SCAN_ERROR" for i in coord_def_err["indicators"]))

        # 4. Single weak heuristic + both AVs unavailable never becomes MALICIOUS or CLEAN -> UNKNOWN
        coord_weak = coordinate_scan_verdict(
            canonical,
            identity,
            {
                "verdict": "CLEAN",
                "indicators": [{"id": "STARTUP_FILENAME_PATTERN", "severity": "weak", "explanation": "name"}],
            },
            defender_result={"status": "AV_UNAVAILABLE", "defenderStatus": "UNAVAILABLE", "signature": None, "error": None},
            clamav_result_override={"status": "AV_UNAVAILABLE", "signature": None, "error": None},
        )
        self.assertEqual(coord_weak["verdict"], "UNKNOWN")

        # 5. Control operations reject unexpected fields
        with self.assertRaises(ValidationError) as ctx:
            validate_message({"type": "GET_CLAMAV_STATUS", "filePath": str(canonical)})
        self.assertEqual(ctx.exception.error_code, "UNKNOWN_FIELDS")


if __name__ == "__main__":
    unittest.main()
