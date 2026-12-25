# DEFENDER — Phase 3.4 Final Acceptance Report

**Final Acceptance Status:** **PASS**  
**Date:** 2026-12-25  
**Phase Boundary:** Phase 3.4 stabilization & acceptance only. Phase 3.5 (ClamAV, Microsoft Defender, quarantine, restore, auto-deletion) was **not** started.

---

## 1. Environment & Versions

- **Operating System:** Windows 11
- **Google Chrome:** `Chrome/159.0.8154.113` (non-headless live browser window with unpacked extension + registered Native Messaging host `com.defender.native_host`)
- **Python:** `3.14.3`
- **Node.js:** `v24.14.0`
- **Budget & Dependencies:** ₹0, zero external APIs, zero third-party packages.

---

## 2. Automated Test Totals & Static Security Audit

| Check | Command | Result |
| :--- | :--- | :--- |
| **Python Agent Unit Tests** | `python -m unittest discover -s agent/tests -v` | **34 / 34 passed** (`0.446s`, 0 failed, 0 skipped) |
| **Node.js Extension Unit Tests** | `node --test tests/*.test.js` | **101 / 101 passed** across 16 suites (`475.23ms`, 0 failed, 0 skipped) |
| **Static Security Audit** | `Select-String` across `extension/` (`*.js`, `*.html`) for `innerHTML\|eval(\|new Function\|document\.write\|fetch(\|XMLHttpRequest` | **0 matches** (exit code `0`) |

---

## 3. Single Notification Lifecycle Evidence (Step 1)

Verified both in unit tests (`tests/phase34-advanced-download-intelligence.test.js`) and in live non-headless Chrome (`14` concurrent/burst downloads including a cancelled download):
- Every download received **exactly one** notification ID in the format `defender-dl-${downloadId}`.
- Live Chrome `chrome.notifications.getAll()` returned exactly 14 keys (`defender-dl-1` through `defender-dl-14`) for 14 downloads — zero duplicate completion popups.
- `notificationCreated: true` was recorded on `onCreated`, and `onChanged` updated the same `defender-dl-${downloadId}` in-place for `SKIPPED_BY_POLICY`, inspected risk verdicts, and `CANCELLED` (`defender-dl-14`).
- Unit tests verified `createdLog.length === 1` and `updatedLog.every(u => u.id === "defender-dl-101")` even when duplicate `onCreated` events fired.

---

## 4. Download Category & Disguised-File Verification (Step 2)

Tested in live non-headless Chrome (`127.0.0.1` local fixture server + real Python Native Messaging agent):

| Fixture | Category | State | Verdict | Detected Format | SHA-256 Computed? | Risk Level |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `normal.pdf` | Document | `SCAN_RESULT_AVAILABLE` | `CLEAN` | `pdf_document` | Yes | `LOW` (`15`) |
| `setup_installer.exe` | Executable | `SCAN_RESULT_AVAILABLE` | `SUSPICIOUS` | `pe_executable` | Yes | `MEDIUM` (`40`) |
| `normal.zip` | Archive | `SCAN_RESULT_AVAILABLE` | `CLEAN` | `zip_archive` | Yes | `LOW` (`15`) |
| `harmless.ps1` | Script | `SCAN_RESULT_AVAILABLE` | `SUSPICIOUS` | `unknown_or_text` | Yes | `MEDIUM` (`40`) |
| `app.apk` | Android Package | `SCAN_RESULT_AVAILABLE` | `CLEAN` | `zip_archive` | Yes | `LOW` (`15`) |
| `photo.png` | Image (Policy Skip) | `SCAN_RESULT_AVAILABLE` | `SKIPPED_BY_POLICY` | `png_image` | **No** (`false`) | `null` |
| `photo.jpg` | Image (Policy Skip) | `SCAN_RESULT_AVAILABLE` | `SKIPPED_BY_POLICY` | `jpeg_image` | **No** (`false`) | `null` |
| `track.mp3` | Audio (Policy Skip) | `SCAN_RESULT_AVAILABLE` | `SKIPPED_BY_POLICY` | `mp3_audio` | **No** (`false`) | `null` |
| `clip.mp4` | Video (Policy Skip) | `SCAN_RESULT_AVAILABLE` | `SKIPPED_BY_POLICY` | `mp4_video` | **No** (`false`) | `null` |
| `disguised.jpg` (`MZ` PE) | Executable Disguised as Media | `SCAN_RESULT_AVAILABLE` | `SUSPICIOUS` | `pe_executable` | Yes | `HIGH` (`80`) |
| `cancelled.exe` | Interrupted / Cancelled | `CANCELLED` | `UNKNOWN` | `null` | **No** (`false`) | `null` |

- `SKIPPED_BY_POLICY` files (`photo.png`, `photo.jpg`, `track.mp3`, `clip.mp4`) were **never** SHA-256 hashed and **never** labeled `CLEAN`.
- `disguised.jpg` (a harmless PE `MZ` header with `.jpg` extension) bypassed the image skip policy and was flagged `EXECUTABLE_DISGUISED_AS_MEDIA`.

---

## 5. Suspicious File Intelligence & False-Positive Results (Steps 3 & 4)

### Suspicious Intelligence Verification
- `startup_persistence.ps1` (live Chrome): `SUSPICIOUS`, `CRITICAL` (`100`), detected `UNEXPECTED_EXECUTABLE_DOWNLOAD`, `OBFUSCATED_SCRIPT_PATTERNS`, `DOWNLOAD_AND_EXECUTE_PATTERN`, `REGISTRY_PERSISTENCE_REFERENCE`, `STARTUP_FOLDER_REFERENCE`, `SCHEDULED_TASK_COMMAND`, `SERVICE_OR_WMI_PERSISTENCE`, and `STARTUP_FILENAME_PATTERN`.
- `startup_archive.zip` (live Chrome): `SUSPICIOUS`, `CRITICAL` (`100`), detected `STARTUP_FILENAME_PATTERN`, `ARCHIVE_STARTUP_SCRIPT`, `DANGEROUS_ARCHIVE_CONTENTS`, and `ARCHIVE_DOUBLE_EXTENSION` (without extracting to disk).
- RTLO filename spoofing, double extensions, and executables disguised as documents/media are verified in `agent/tests/test_file_intelligence.py` and `agent/tests/test_category_filter.py`.

### False-Positive Results
- **Unit-level (`file_inspector.py` & `download-intelligence.js`):**
  - `startup_installer.exe` (PE header + `"startup"` in filename): `CLEAN` / `LOW` (single weak `STARTUP_FILENAME_PATTERN` never triggers `SUSPICIOUS`, `HIGH`, or `CRITICAL`).
  - `installer.exe` alone: `LOW`.
  - Automatic download alone (`isUnexpected: true`): `LOW`.
- **Live Chrome (`127.0.0.1` programmatic `chrome.downloads.download`):**
  - `normal.pdf`, `normal.zip`, `app.apk`: `CLEAN` / `LOW` (`15`).
  - `photo.png`, `photo.jpg`, `track.mp3`, `clip.mp4`: `SKIPPED_BY_POLICY` (no false-positive scan).
  - `setup_installer.exe`, `startup_helper.exe`, `harmless.ps1`: `MEDIUM` (`40`–`50`) due to programmatic `127.0.0.1` origin (`UNEXPECTED_EXECUTABLE_DOWNLOAD`), confirming that a single weak/moderate indicator does **not** produce `HIGH` or `CRITICAL`.

---

## 6. Real Windows + Chrome UI & Persistence Check (Step 6)

- **Settings Persistence (`pages/settings.html`):** Toggled `input[data-pref-key="images"]` to `true`, reloaded the page, and verified `checked === true` persisted via `chrome.storage.local`.
- **Console Errors:** `0` runtime exceptions or console errors across `popup.html`, `settings.html`, and service worker execution.

---

## 7. Failed Tests, Fixes & Known Limitations

- **Failed Tests & Fixes:** No production code bugs were discovered during acceptance testing. All 34 Python tests, 101 Node.js tests, static security checks, and 14 live Chrome download scenarios passed on the current codebase.
- **Known Limitations:**
  - Static script inspection is capped at `65,536` bytes (`64 KB`) per file.
  - Password-protected/encrypted archives cannot be inspected internally.
  - Heuristic scoring and static signatures do not replace full antivirus engines (planned for Phase 3.5).
