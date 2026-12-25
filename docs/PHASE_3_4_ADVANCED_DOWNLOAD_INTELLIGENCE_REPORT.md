# DEFENDER — Phase 3.4 Advanced Download Intelligence, Suspicious File Prediction & Unified Notification System Report

**Status:** COMPLETE (Verified in Automated Tests and Live Google Chrome on Windows 11)  
**Budget:** ₹0 (Zero external APIs, zero third-party packages, 100% local processing)  
**Phase Boundary:** No ClamAV, Microsoft Defender, antivirus signature databases, quarantine, restore, or automatic file deletion implemented (reserved for Phase 3.5).

---

## 1. Architecture Overview

DEFENDER upgrades its Phase 3.4 download protection pipeline across the Manifest V3 service worker, local storage, settings UI, and Python Native Messaging agent:

- **Universal Download Monitoring (`extension/background.js`)**: Observes `chrome.downloads.onCreated`, `chrome.downloads.onChanged`, and `chrome.downloads.onErased` for all downloads regardless of file type, tracking origin download bursts (`BURST_WINDOW_MS = 10_000`) and executable+script combinations (`burstHasExeAndScript`).
- **Single-Notification Lifecycle (`upsertDownloadNotification`)**: Enforces strictly **one** notification per `downloadId` (`defender-dl-${downloadId}`) by calling `chrome.notifications.create` once on `onCreated` and updating the same notification in-place via `chrome.notifications.update` upon completion, interruption, or cancellation.
- **Selective Category Policy (`agent/defender_agent/file_inspector.py`)**: Ordinary media (`jpg`, `jpeg`, `png`, `gif`, `webp`, `mp4`, `mkv`, `avi`, `mov`, `webm`, `mp3`, `wav`, `aac`, `flac`, `ogg`, etc.) are assigned `SKIPPED_BY_POLICY` without SHA-256 hashing or `CLEAN` labeling, while security-sensitive categories (executables, archives, scripts, documents, Android APKs) undergo full SHA-256 and static inspection. Disguised headers, RTLO spoofing, and double extensions bypass the skip policy.
- **Suspicious Download Prediction Engine (`extension/scripts/download-intelligence.js`, `file_inspector.py`, `archive_inspector.py`)**: Combines static file/archive indicators with download metadata to compute explainable `LOW | MEDIUM | HIGH | CRITICAL` risk predictions.

---

## 2. Download Classification & Selective Processing Rules

| Classification / Category | Examples | Processing Behavior | Verdict / Outcome |
| :--- | :--- | :--- | :--- |
| **Initiation** | `USER_INITIATED`, `AUTOMATIC_OR_UNEXPECTED`, `UNKNOWN` | Conservative metadata heuristics; never claims Chrome provides a direct user-gesture boolean | Recorded locally |
| **Notification-Only Media** | `JPG`, `PNG`, `GIF`, `WEBP`, `MP4`, `MKV`, `MP3`, `WAV`, etc. (with matching magic bytes) | Monitored, single notification created and updated on completion; SHA-256 skipped | `SKIPPED_BY_POLICY` (never `CLEAN`) |
| **Security-Sensitive Files** | `EXE`, `DLL`, `MSI`, `PS1`, `BAT`, `CMD`, `JS`, `PDF`, `DOCX`, `ZIP`, `APK`, etc. | Full Phase 3.4 SHA-256 streaming hash, magic-byte inspection, static script/archive heuristics | `CLEAN`, `SUSPICIOUS`, `UNKNOWN`, or `SCAN_FAILED` |
| **Disguised Media / Spoofing** | `photo.jpg` with `MZ` header, `video.mp4` with script text, RTLO, double extensions | Critical security exception prevents skipping; full inspection runs | `SUSPICIOUS` |
| **Unknown Binary Formats** | Unrecognized binary headers | Never auto-skipped or labeled `CLEAN` | `UNKNOWN` |

---

## 3. Startup, Persistence & Archive Indicators

### Static Script & Filename Indicators (`agent/defender_agent/file_inspector.py`, 64 KB bounded inspection)
- `STARTUP_FOLDER_REFERENCE`: References to Windows Startup folders (`Start Menu\Programs\Startup`, `shell:startup`).
- `REGISTRY_PERSISTENCE_REFERENCE`: References to `CurrentVersion\Run` or `CurrentVersion\RunOnce` registry keys.
- `SCHEDULED_TASK_COMMAND`: References to `schtasks /create`, `Register-ScheduledTask`, or `New-ScheduledTask`.
- `SERVICE_OR_WMI_PERSISTENCE`: References to `sc create`, `New-Service`, `__EventFilter`, or `Register-CimIndicationEvent`.
- `OBFUSCATED_SCRIPT_PATTERNS`: `-EncodedCommand`, `-WindowStyle Hidden`, `Invoke-Expression`, `FromBase64String`, `WScript.Shell`, `fromCharCode`.
- `DOWNLOAD_AND_EXECUTE_PATTERN`: `Invoke-WebRequest`, `Start-BitsTransfer`, `bitsadmin /transfer`, `certutil -urlcache`, `Net.WebClient`, `DownloadString(`, `DownloadFile(`.
- `STARTUP_FILENAME_PATTERN`: Weak informational indicator for `"startup"`/`"autorun"` filenames; never triggers `SUSPICIOUS` or `HIGH` alone.

### Archive Indicators (`agent/defender_agent/archive_inspector.py`, metadata-only, zero extraction)
- `ARCHIVE_STARTUP_SCRIPT`: Script entry inside a ZIP archive whose name contains startup/autorun/logon/scheduled tokens.
- `ARCHIVE_DOUBLE_EXTENSION`: Archive entry using a decoy document/media extension followed by a dangerous executable/script extension (e.g., `invoice.pdf.exe`).
- Existing protections preserved: `DANGEROUS_ARCHIVE_CONTENTS`, `ARCHIVE_PATH_TRAVERSAL`, `ZIP_BOMB_RISK`, `ARCHIVE_NESTED_DEPTH_EXCEEDED`, `ARCHIVE_ENTRY_LIMIT_EXCEEDED`.

### Behavioral Indicators (`extension/scripts/download-intelligence.js`)
- `BURST_EXE_AND_SCRIPT`: Emitted when both executable and script files are downloaded from the same origin within `10_000` ms.

---

## 4. Explainable Risk Scoring & False-Positive Safeguards

`assessDownloadRisk(input)` in `extension/scripts/download-intelligence.js` uses deterministic severity weights (`weak: 10`, `moderate: 25`, `strong: 40`, capped at `100`) and produces:
- `LOW`: No significant suspicious indicators (e.g., ordinary executable alone, automatic download alone, or a single weak `STARTUP_FILENAME_PATTERN`).
- `MEDIUM`: At least one meaningful (`moderate`/`strong`) indicator or 2+ weak indicators (`score >= 25`).
- `HIGH`: `score >= 55`, 2+ strong indicators, or startup/persistence or severe disguise corroborated with 2+ meaningful indicators.
- `CRITICAL`: `score >= 85`, 2+ strong + 1+ moderate indicators, or startup/persistence corroborated with 3+ meaningful indicators.

**Anti-False-Positive Guarantees:**
- Never assigns `HIGH` or `CRITICAL` merely because a file is an executable, installer, contains `"startup"` in its name (`startup_installer.exe` stays `CLEAN` / `LOW`), is automatic, or is large.
- Never presents heuristic predictions as confirmed malware detection.

---

## 5. Single-Notification Lifecycle & Multilingual Preferences

- **Notification Identity:** `defender-dl-${downloadId}` stored in `record.notificationId` and `notificationIdByDownload`.
- **Lifecycle:**
  1. `onCreated`: Creates notification once (`DEFENDER — Download started`). Duplicate `onCreated` events update rather than re-creating.
  2. `onChanged` (`complete` -> `SKIPPED_BY_POLICY`): Updates the same notification to `"Download completed — notification only. Security scanning was skipped by policy."`
  3. `onChanged` (`complete` -> inspected): Updates the same notification with the risk level or startup/persistence warning.
  4. `onChanged` (`interrupted` / `USER_CANCELED`): Updates the same notification to cancelled/interrupted status.
  5. `onErased`: Removes the `downloadId` mapping from `notificationIdByDownload` and marks the record `CANCELLED` / `UNKNOWN`.
- **Settings & Translations (`extension/pages/settings.html`, `extension/storage/downloads.js`, `extension/scripts/i18n/translations.js`):**
  - Added `downloadNotifications` and `suspiciousWarnings` boolean preferences (default `true`) with `en`, `hi`, and `te` translations.
  - Serialized `saveDownloadRecord` via a Promise queue (`writeQueue`) to prevent concurrent read-modify-write races during download bursts.

---

## 6. Verification & Test Results

| Check | Command / Scope | Result |
| :--- | :--- | :--- |
| **Python Agent Unit Tests** | `python -m unittest discover -s agent/tests -v` | **34 / 34 passed** (`0.445s`) |
| **Node.js Extension Unit Tests** | `node --test tests/*.test.js` | **101 / 101 passed** across 16 suites (`436.24ms`) |
| **Static Security Scan** | `Select-String` on `extension/` (`*.js`, `*.html`) for `innerHTML`, `eval(`, `new Function`, `document.write`, `fetch(`, `XMLHttpRequest` | **0 matches** |
| **Live Chrome E2E (Windows 11)** | Chrome `159.0.8154.113` with unpacked extension + registered Native Messaging host | **4/4 downloads verified, 0 console errors** |

### Live Chrome E2E Observed Records
- `guide.pdf`: `state: "SCAN_RESULT_AVAILABLE"`, `scanVerdict: "CLEAN"`, `detectedFormat: "pdf_document"`, `shaMatch: true`, `riskLevel: "LOW"`, `notificationCreated: true` (`defender-dl-1`).
- `disguised.pdf` (`MZ` header): `state: "SCAN_RESULT_AVAILABLE"`, `scanVerdict: "SUSPICIOUS"`, `detectedFormat: "pe_executable"`, `shaMatch: true`, `indicators: ["EXECUTABLE_DISGUISED_AS_DOCUMENT", "FORMAT_EXTENSION_MISMATCH", "UNEXPECTED_EXECUTABLE_DOWNLOAD"]`, `riskLevel: "CRITICAL"`, `notificationCreated: true` (`defender-dl-2`).
- `photo.png`: `state: "SCAN_RESULT_AVAILABLE"`, `scanVerdict: "SKIPPED_BY_POLICY"`, `detectedFormat: "png_image"`, `category: "images"`, `hasSha256: false`, `notificationCreated: true` (`defender-dl-3`).
- `startup_test.ps1`: `state: "SCAN_RESULT_AVAILABLE"`, `scanVerdict: "SUSPICIOUS"`, `riskLevel: "CRITICAL"`, `riskScore: 100`, `indicators: ["UNEXPECTED_EXECUTABLE_DOWNLOAD", "OBFUSCATED_SCRIPT_PATTERNS", "DOWNLOAD_AND_EXECUTE_PATTERN", "STARTUP_FOLDER_REFERENCE", "STARTUP_FILENAME_PATTERN"]`, `notificationCreated: true` (`defender-dl-4`).

---

## 7. Privacy & Security Guarantees & Known Limitations

- **Local-First & Private:** No file contents, SHA-256 hashes, or URLs are transmitted externally. No downloaded file is ever executed or extracted to disk.
- **Fail-Safe Verdicts:** Native Messaging disconnections or scan errors always produce `SCAN_FAILED` (never `CLEAN`).
- **Known Limitations:** Static script inspection is capped at `65,536` bytes (`64 KB`) for performance; encrypted/password-protected archives cannot be inspected internally; heuristic scoring does not replace signature-based or behavioral AV engines (planned for Phase 3.5).
