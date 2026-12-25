# DEFENDER Windows Distribution & Defender Test Plan

**Parent Blueprint:** [DEFENDER_WINDOWS_DISTRIBUTION_BLUEPRINT.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/DEFENDER_WINDOWS_DISTRIBUTION_BLUEPRINT.md)

---

## 1. Test Status Classification

### Already Passed (Current Verified Baseline)
- **Python Agent Unit Tests:** `64 passed, 1 skipped` (`test_symlink_and_reparse_point_rejected` skipped on non-elevated Windows host).
- **Node.js Extension Tests:** `103 / 103 passed` across 17 suites.
- **Live Chrome `159.0.8154.113` E2E:** URL checks, single-notification lifecycle, AES-256-GCM + DPAPI quarantine, restore, permanent delete (`0` console errors).

### Automated Unit Tests to Implement (Mocked Binaries)
- `microsoft_defender_scanner.py`: `MpCmdRun.exe` discovery, UNC/symlink/reparse rejection, `OPERATIONAL` / `REALTIME_DISABLED` / `PASSIVE_MODE` / `UNAVAILABLE` / `SIGNATURE_OUTDATED` / `SCAN_FAILED` status parsing, exit code `0` vs `2` (threat vs error), timeout termination, large-file cap, locked file handling.
- `av_coordinator.py`: All 9 matrix combinations (Defender + static + optional ClamAV), ensuring `AV_ERROR` -> `SCAN_FAILED` and `SKIPPED_BY_POLICY` preserved.

### Real Windows 11 + Microsoft Defender Tests (Not Yet Performed)
- Live `MpCmdRun.exe -Scan -ScanType 3 -File <harmless.pdf> -DisableRemediation` -> `CLEAN`.
- Live `MpCmdRun.exe` against harmless 68-byte EICAR standard test file -> `MALICIOUS` -> user-confirmed AES-256-GCM quarantine -> restore & delete.
- Real `Get-MpComputerStatus` readout under active Defender.

### Real Windows 11 Installer & Upgrade Tests (Not Yet Performed)
- Fresh per-user install (`DEFENDER-Setup.exe`) on clean Windows 11 without Python installed -> post-install `PING` + Chrome Native Messaging connection.
- Upgrade preserving `%LOCALAPPDATA%\DEFENDER\Quarantine` and `config.json`.
- Standard uninstall removing `bin\` and `HKCU` key while preserving `Quarantine\`.
- Opt-in uninstall with explicit quarantine deletion confirmation.

### Optional ClamAV Tests (Not Yet Performed on Live Binary)
- Live `clamscan.exe` / `clamdscan.exe` EICAR test when ClamAV is manually installed by the user.
