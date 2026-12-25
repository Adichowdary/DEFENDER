"""Tests for Phase 4.1 Microsoft Defender adapter and updated AV coordinator."""

import concurrent.futures
import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from defender_agent.av_coordinator import coordinate_scan_verdict
from defender_agent.errors import ValidationError
from defender_agent.file_inspector import evaluate_scan_policy
from defender_agent.file_security import validate_download_file
from defender_agent.microsoft_defender_scanner import (
    DefenderInstallation,
    _validate_mpcmdrun_path,
    find_defender_installation,
    get_defender_status,
    scan_file_with_defender,
)


class MicrosoftDefenderScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.downloads_dir = self.base / "downloads"
        self.downloads_dir.mkdir()
        self.plat_root = self.base / "Platform"
        self.plat_root.mkdir()
        v1 = self.plat_root / "4.18.24080.9-0"
        v2 = self.plat_root / "4.18.25010.1-0"
        v1.mkdir()
        v2.mkdir()
        (v1 / "MpCmdRun.exe").write_bytes(b"MZ")
        (v2 / "MpCmdRun.exe").write_bytes(b"MZ")
        self.latest_exe = (v2 / "MpCmdRun.exe").resolve()
        self.inst = DefenderInstallation(mpcmdrun_exe=self.latest_exe, source="platform")

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _make_file(self, name: str, content: bytes):
        p = self.downloads_dir / name
        p.write_bytes(content)
        return validate_download_file(str(p), allowed_roots=[self.downloads_dir])

    def test_defender_discovery_prefers_latest_platform_and_rejects_invalid_unc_and_reparse(self):
        found = find_defender_installation(platform_root=self.plat_root, inbox_root=self.base / "Inbox")
        self.assertIsNotNone(found)
        self.assertEqual(found.source, "platform")
        self.assertEqual(found.mpcmdrun_exe, self.latest_exe)

        # Inbox fallback
        inbox = self.base / "Inbox"
        inbox.mkdir()
        (inbox / "MpCmdRun.exe").write_bytes(b"MZ")
        found_inbox = find_defender_installation(platform_root=self.base / "MissingPlat", inbox_root=inbox)
        self.assertIsNotNone(found_inbox)
        self.assertEqual(found_inbox.source, "inbox")

        # Invalid executable name & UNC path rejected
        bad_name = self.base / "evil.exe"
        bad_name.write_bytes(b"MZ")
        self.assertIsNone(_validate_mpcmdrun_path(bad_name))
        self.assertIsNone(_validate_mpcmdrun_path(Path(r"\\attacker\share\MpCmdRun.exe")))

        # Reparse point rejected
        with patch("defender_agent.microsoft_defender_scanner._is_reparse_or_symlink", return_value=True):
            self.assertIsNone(_validate_mpcmdrun_path(self.latest_exe))

    def test_status_detection_states_and_caching(self):
        fresh_iso = (datetime.now(timezone.utc) - timedelta(hours=6)).isoformat()
        old_iso = (datetime.now(timezone.utc) - timedelta(days=14)).isoformat()

        cases = [
            (
                {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "AMRunningMode": "Normal", "AntivirusSignatureVersion": "1.421.1.0", "AntivirusSignatureLastUpdated": fresh_iso},
                "OPERATIONAL",
                True,
                False,
            ),
            (
                {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": False, "AMRunningMode": "Passive Mode", "AntivirusSignatureVersion": "1.421.1.0", "AntivirusSignatureLastUpdated": fresh_iso},
                "PASSIVE_MODE",
                True,
                False,
            ),
            (
                {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": False, "AMRunningMode": "Normal", "AntivirusSignatureVersion": "1.421.1.0", "AntivirusSignatureLastUpdated": fresh_iso},
                "REALTIME_DISABLED",
                True,
                False,
            ),
            (
                {"AMServiceEnabled": True, "AntivirusEnabled": True, "RealTimeProtectionEnabled": True, "AMRunningMode": "Normal", "AntivirusSignatureVersion": "1.400.0.0", "AntivirusSignatureLastUpdated": old_iso},
                "SIGNATURE_OUTDATED",
                True,
                True,
            ),
            (
                {"AMServiceEnabled": False, "AntivirusEnabled": False, "RealTimeProtectionEnabled": False, "AMRunningMode": "Disabled", "AntivirusSignatureVersion": None, "AntivirusSignatureLastUpdated": None},
                "UNAVAILABLE",
                False,
                False,
            ),
        ]

        for payload, exp_status, exp_op, exp_outdated in cases:
            with patch(
                "defender_agent.microsoft_defender_scanner.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, stdout=json.dumps(payload), stderr=""),
            ):
                st = get_defender_status(installation=self.inst)
            self.assertEqual(st["status"], exp_status)
            self.assertEqual(st["operational"], exp_op)
            self.assertEqual(st["signatureOutdated"], exp_outdated)

        # Verify 60s status cache avoids re-spawning PowerShell
        with patch("defender_agent.microsoft_defender_scanner.find_defender_installation", return_value=self.inst):
            with patch(
                "defender_agent.microsoft_defender_scanner.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, stdout=json.dumps(cases[0][0]), stderr=""),
            ) as mock_run:
                st1 = get_defender_status(force_refresh=True)
                st2 = get_defender_status()
                self.assertEqual(st1["status"], "OPERATIONAL")
                self.assertEqual(st2["status"], "OPERATIONAL")
                self.assertEqual(mock_run.call_count, 1)

    def test_scan_clean_malware_exit2_locked_timeout_failure_and_large_file(self):
        canonical, identity = self._make_file("sample.pdf", b"%PDF-1.7\nok\n")
        op_status = {"status": "OPERATIONAL", "runningMode": "Normal", "realtimeEnabled": True, "signatureOutdated": False}

        # Clean scan (exit 0)
        with patch(
            "defender_agent.microsoft_defender_scanner.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, stdout="Scan finished.\n", stderr=""),
        ) as mock_run:
            res_clean = scan_file_with_defender(canonical, identity, installation=self.inst, status_override=op_status)
            self.assertFalse(mock_run.call_args.kwargs.get("shell"))
            self.assertIn("-DisableRemediation", mock_run.call_args.args[0])
        self.assertEqual(res_clean["status"], "AV_CLEAN")

        # Malware detected (exit 2 with Threat output)
        with patch(
            "defender_agent.microsoft_defender_scanner.subprocess.run",
            return_value=subprocess.CompletedProcess([], 2, stdout="Threat Trojan:Win32/EicarTest found\n", stderr=""),
        ):
            res_inf = scan_file_with_defender(canonical, identity, installation=self.inst, status_override=op_status)
        self.assertEqual(res_inf["status"], "AV_INFECTED")
        self.assertEqual(res_inf["signature"], "Trojan:Win32/EicarTest")

        # Locked file / scan error (exit 2 without threat -> AV_ERROR)
        with patch(
            "defender_agent.microsoft_defender_scanner.subprocess.run",
            return_value=subprocess.CompletedProcess([], 2, stdout="", stderr="ERROR: File is locked"),
        ):
            res_err = scan_file_with_defender(canonical, identity, installation=self.inst, status_override=op_status)
        self.assertEqual(res_err["status"], "AV_ERROR")

        # Timeout & OSError -> AV_ERROR
        with patch(
            "defender_agent.microsoft_defender_scanner.subprocess.run",
            side_effect=subprocess.TimeoutExpired(["MpCmdRun.exe"], 30),
        ):
            res_to = scan_file_with_defender(canonical, identity, installation=self.inst, status_override=op_status)
        self.assertEqual(res_to["status"], "AV_ERROR")

        with patch(
            "defender_agent.microsoft_defender_scanner.subprocess.run",
            side_effect=OSError("Access denied"),
        ):
            res_os = scan_file_with_defender(canonical, identity, installation=self.inst, status_override=op_status)
        self.assertEqual(res_os["status"], "AV_ERROR")

        # Large file exceeding cap -> AV_ERROR
        res_large = scan_file_with_defender(canonical, identity, installation=self.inst, status_override=op_status, max_file_bytes=2)
        self.assertEqual(res_large["status"], "AV_ERROR")

        # On-demand scan still runs when REALTIME_DISABLED or PASSIVE_MODE
        with patch(
            "defender_agent.microsoft_defender_scanner.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, stdout="Scan finished.\n", stderr=""),
        ):
            res_passive = scan_file_with_defender(
                canonical,
                identity,
                installation=self.inst,
                status_override={"status": "PASSIVE_MODE", "runningMode": "Passive Mode", "realtimeEnabled": False, "signatureOutdated": False},
            )
        self.assertEqual(res_passive["status"], "AV_CLEAN")
        self.assertEqual(res_passive["defenderStatus"], "PASSIVE_MODE")

    def test_concurrent_defender_scans_and_symlink_rejection(self):
        files = [self._make_file(f"d{i}.txt", f"data-{i}".encode()) for i in range(4)]
        op_status = {"status": "OPERATIONAL", "runningMode": "Normal", "realtimeEnabled": True, "signatureOutdated": False}

        with patch(
            "defender_agent.microsoft_defender_scanner.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, stdout="Scan finished.\n", stderr=""),
        ):
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(
                    pool.map(
                        lambda item: scan_file_with_defender(
                            item[0], item[1], installation=self.inst, status_override=op_status
                        ),
                        files,
                    )
                )
        self.assertTrue(all(r["status"] == "AV_CLEAN" for r in results))

        with patch("defender_agent.microsoft_defender_scanner._is_reparse_or_symlink", return_value=True):
            with self.assertRaises(ValidationError):
                scan_file_with_defender(files[0][0], files[0][1], installation=self.inst, status_override=op_status)

    def test_verdict_matrix_decisions_a_and_b_and_media_policy(self):
        canonical, identity = self._make_file("app.pdf", b"%PDF-1.7\nok\n")
        clean_static = {"verdict": "CLEAN", "indicators": [], "explanation": "ok"}
        sus_static = {"verdict": "SUSPICIOUS", "indicators": [{"id": "EXECUTABLE_DISGUISED_AS_DOCUMENT", "severity": "strong", "explanation": "disguise"}], "explanation": "suspicious"}
        unk_static = {"verdict": "UNKNOWN", "indicators": [], "explanation": "unknown binary"}

        # 1. Decision B: Outdated signatures -> UNKNOWN + SIGNATURE_OUTDATED + preserved AV_CLEAN
        coord_outdated = coordinate_scan_verdict(
            canonical,
            identity,
            clean_static,
            defender_result={"status": "AV_CLEAN", "defenderStatus": "SIGNATURE_OUTDATED", "signatureOutdated": True, "signature": None, "error": None},
            clamav_result_override={"status": "AV_UNAVAILABLE", "signature": None, "error": None},
        )
        self.assertEqual(coord_outdated["verdict"], "UNKNOWN")
        self.assertTrue(any(i["id"] == "SIGNATURE_OUTDATED" for i in coord_outdated["indicators"]))
        self.assertEqual(coord_outdated["avEngines"]["microsoftDefender"]["status"], "AV_CLEAN")

        # 2. Decision A: Both engines unavailable -> UNKNOWN + NO_ACTIVE_AV_ENGINE
        coord_unavail = coordinate_scan_verdict(
            canonical,
            identity,
            clean_static,
            defender_result={"status": "AV_UNAVAILABLE", "defenderStatus": "UNAVAILABLE", "signature": None, "error": None},
            clamav_result_override={"status": "AV_UNAVAILABLE", "signature": None, "error": None},
        )
        self.assertEqual(coord_unavail["verdict"], "UNKNOWN")
        self.assertTrue(any(i["id"] == "NO_ACTIVE_AV_ENGINE" for i in coord_unavail["indicators"]))

        # 3. Defender clean + ClamAV unavailable -> CLEAN
        coord_def_clean = coordinate_scan_verdict(
            canonical,
            identity,
            clean_static,
            defender_result={"status": "AV_CLEAN", "defenderStatus": "OPERATIONAL", "signatureOutdated": False, "signature": None, "error": None},
            clamav_result_override={"status": "AV_UNAVAILABLE", "signature": None, "error": None},
        )
        self.assertEqual(coord_def_clean["verdict"], "CLEAN")

        # 4. Defender infected + ClamAV clean -> MALICIOUS
        coord_def_inf = coordinate_scan_verdict(
            canonical,
            identity,
            clean_static,
            defender_result={"status": "AV_INFECTED", "defenderStatus": "OPERATIONAL", "signature": "Trojan:Win32/Test", "error": None},
            clamav_result_override={"status": "AV_CLEAN", "signature": None, "error": None},
        )
        self.assertEqual(coord_def_inf["verdict"], "MALICIOUS")

        # 5. Static high-risk SUSPICIOUS even when Defender clean -> SUSPICIOUS
        coord_sus = coordinate_scan_verdict(
            canonical,
            identity,
            sus_static,
            defender_result={"status": "AV_CLEAN", "defenderStatus": "OPERATIONAL", "signatureOutdated": False, "signature": None, "error": None},
            clamav_result_override={"status": "AV_UNAVAILABLE", "signature": None, "error": None},
        )
        self.assertEqual(coord_sus["verdict"], "SUSPICIOUS")

        # 6. Unsupported binary UNKNOWN -> UNKNOWN
        coord_unk = coordinate_scan_verdict(
            canonical,
            identity,
            unk_static,
            defender_result={"status": "AV_CLEAN", "defenderStatus": "OPERATIONAL", "signatureOutdated": False, "signature": None, "error": None},
            clamav_result_override={"status": "AV_UNAVAILABLE", "signature": None, "error": None},
        )
        self.assertEqual(coord_unk["verdict"], "UNKNOWN")

        # 7. Media SKIPPED_BY_POLICY preserved
        png_path, _ = self._make_file("pic.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
        pol = evaluate_scan_policy(png_path, "pic.png")
        self.assertTrue(pol["shouldSkip"])


if __name__ == "__main__":
    unittest.main()
