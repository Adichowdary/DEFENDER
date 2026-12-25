# DEFENDER — Phase 3.6 ClamAV Implementation Report

**Status:** COMPLETE (Verified in Automated Tests and Real Windows 11 + Chrome `159.0.8154.113`)  
**Budget:** ₹0 (Free & open-source; ClamAV optional local engine)  
**Phase Boundary:** Phase 3.6 only; Phase 3.7 has not been started.

---

## 1. Files Created & Modified

### Created
- `agent/defender_agent/clamav_scanner.py` — Optional local ClamAV discovery, version/DB inspection, `clamdscan` + `clamscan` subprocess adapter (`shell=False`, `--` flag isolation, timeouts, `0/1/2` exit-code mapping, output sanitization).
- `agent/defender_agent/av_coordinator.py` — Deterministic verdict coordinator combining Phase 3.4 static intelligence, SHA-256, ClamAV, and optional Microsoft Defender.
- `agent/tests/test_clamav_scanner.py` — 8 automated tests covering ClamAV absent, clean/EICAR detection, `clamdscan` preference, error/timeout/corrupted output, invalid exe paths, large-file caps, `--` path isolation, concurrency, Microsoft Defender disagreement, and encrypted quarantine integration.
- `docs/PHASE_3_6_CLAMAV_IMPLEMENTATION_REPORT.md` — This implementation report.

### Modified
- `agent/defender_agent/main.py` — Integrated `coordinate_scan_verdict` into `SCAN_REQUEST` and added `GET_CLAMAV_STATUS` + `clamav` status in `GET_AGENT_STATUS`.
- `agent/defender_agent/message_validator.py` — Added `GET_CLAMAV_STATUS` operation and `clamavEnabled` boolean preference in `scanPreferences`.
- `extension/storage/downloads.js` — Added `clamavEnabled: true` to `DEFAULT_SCAN_PREFERENCES`.
- `extension/pages/settings.html` & `extension/pages/settings.js` — Added `clamavEnabled` checkbox and live `#clamav-status-text` readout via `GET_CLAMAV_STATUS`.
- `extension/scripts/i18n/translations.js` — Added `en`, `hi`, and `te` translations for ClamAV settings & status.

---

## 2. Architecture & Priority Rules

- `SCAN_REQUEST` preserves Phase 3.4 `SKIPPED_BY_POLICY` for verified ordinary media (never invokes ClamAV or SHA-256).
- For scanned files, `coordinate_scan_verdict()` enforces:
  1. Either ClamAV or Microsoft Defender `AV_INFECTED` -> **`MALICIOUS`** (never downgraded to `CLEAN`).
  2. Static `SUSPICIOUS` -> **`SUSPICIOUS`**.
  3. Enabled ClamAV `AV_ERROR` / timeout / corrupted output -> **`SCAN_FAILED`** (never `CLEAN`).
  4. Static `UNKNOWN` -> **`UNKNOWN`**.
  5. Static `CLEAN` + no AV error/infection -> **`CLEAN`**.

---

## 3. Manual Windows 11 Installation & Configuration

DEFENDER never installs ClamAV automatically. Users who wish to enable local ClamAV scanning can:
1. Download the official free ClamAV Windows Portable ZIP or MSI installer from `https://www.clamav.net/downloads`.
2. Extract/install to `%LOCALAPPDATA%\DEFENDER\ClamAV` or `C:\Program Files\ClamAV` (or configure `clamavDir` / `clamavDbDir` in `%LOCALAPPDATA%\DEFENDER\config.json`).
3. Copy `conf_examples\freshclam.conf.sample` -> `freshclam.conf` and `clamd.conf.sample` -> `clamd.conf`, remove the `Example` line, and run `freshclam.exe` once to download `main.cvd`, `daily.cvd`, and `bytecode.cvd`.
4. **Network Disclosure:** Only `freshclam` connects to `database.clamav.net` over HTTPS to download public signature definitions; no downloaded files or user data are ever uploaded. Automatic updates are disabled by default (`freshclamAutoUpdate: false`).

---

## 4. Test & Verification Results

| Check | Scope / Command | Result |
| :--- | :--- | :--- |
| **Python Agent Tests** | `python -m unittest discover -s agent/tests -v` | **63 passed, 1 skipped** (`test_symlink_and_reparse_point_rejected` skipped on non-elevated Windows host; 0 failed, `2.126s`) |
| **Node.js Extension Tests** | `node --test tests/*.test.js` | **103 / 103 passed** across 17 suites (`499.85ms`, 0 failed) |
| **Static Security Audit** | `Select-String` on `extension/` (`*.js`, `*.html`) | **0 matches** (`innerHTML`, `eval(`, `new Function`, `document.write`, `fetch(`, `XMLHttpRequest`) |
| **Real Windows 11 + Chrome E2E** | Non-headless `Chrome/159.0.8154.113` | **PASS** (`CANDIDATES_INITIAL: 2`, `VAULT_AFTER_QUARANTINE: 2`, `ORIGINALS_REMOVED_ON_QUARANTINE: true`, `RESTORED_EXISTS_AND_SHA_OK: true`, `VAULT_AFTER_RESTORE_AND_DELETE: 0`, `DELETED_ABSENT: true`, `CONSOLE_ERRORS: 0`) |

---

## 5. Performance & Security Observations

- Concurrency for standalone `clamscan` is bounded by `_CLAMSCAN_SEMAPHORE` (`MAX_CONCURRENT_CLAMSCAN = 2`) with `100 MB` file size caps and `30s`/`15s` timeouts.
- All subprocess calls use explicit argument arrays (`shell=False`) with `--` before file paths.
- **Known Limitations:** ClamAV is not pre-installed on this test host, so live `clamscan.exe` execution was verified via mocked subprocesses in `test_clamav_scanner.py`; real `clamscan.exe` execution requires a user-installed ClamAV binary and `3–4 GiB+` available RAM.
