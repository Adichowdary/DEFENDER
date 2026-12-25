# DEFENDER — Phase 3 & 3.1 Download Protection Blueprint (Planning Only)

> **Status:** Planning Only (No Phase 3 code implemented; Phase 1–2.6 code untouched)  
> **Primary Target:** Windows 11 + Google Chrome (Manifest V3 + Local Native Messaging Host)  
> **Budget:** ₹0 (100% local, free/open-source tools, zero paid APIs or cloud scanning)

---

## 1. Architecture Overview (Preserving Phase 1–2.6)

Phase 3 extends DEFENDER's local URL protection into **local download protection** without altering Phase 1–2.6 URL analysis, risk scoring, `chrome.storage.local` scan history, or English/Hindi/Telugu localization:

1. **Chrome Extension (`extension/`):**
   - Adds `"downloads"` and `"notifications"` (and `"nativeMessaging"` when the local Windows 11 host is enabled) to `manifest.json`.
   - `background.js` observes `chrome.downloads.onCreated` / `onChanged`, classifies initiation context, runs Phase 2.6 URL checks on the download source URL, and coordinates with the local Windows 11 Native Messaging agent.
2. **Local Windows 11 Native Messaging Agent (`native-host/`, Phase 3 implementation):**
   - Runs locally on the user's machine (no remote server, no paid APIs).
   - Computes SHA-256, inspects magic bytes/PE metadata/script heuristics, invokes Microsoft Defender (`MpCmdRun.exe`) and optional ClamAV (`clamscan`), and manages the recoverable local quarantine vault.

---

## A. Automatic Download Detection

DEFENDER must identify unexpected and automatically initiated browser downloads across these scenarios:
- **Background downloads** triggered without an active tab interaction.
- **JavaScript-triggered downloads** (`<a download>`, `Blob:` / `URL.createObjectURL`, programmatic `.click()`, `fetch` -> blob save).
- **Drive-by downloads** initiated simply by visiting a website.
- **Multiple automatic downloads** (download bursts from the same tab/origin within a short window, e.g. ≥ 2 downloads in 5 seconds).
- **Unexpected executable downloads** (`.exe`, `.msi`, `.dll`, `.scr`, `.bat`, `.ps1`, `.vbs`, `.hta`, `.iso`, `.lnk`).
- **Suspicious redirect-related downloads** (source URL triggers Phase 2.6 external redirect, IP, `@`, or Punycode rules).
- **Misleading extensions** (double extensions like `invoice.pdf.exe`, trailing spaces/dots, or Unicode Right-to-Left Override `\u202e` filename spoofing).
- **Downloads initiated without obvious user action.**

### Chrome `downloads` API & Explicit Limitations
- **APIs Used:** `chrome.downloads.onCreated`, `chrome.downloads.onChanged`, `chrome.downloads.onDeterminingFilename`, and `DownloadItem` metadata (`url`, `finalUrl`, `referrer`, `mime`, `fileSize`, `danger`, `byExtensionId`, `incognito`).
- **API Limitations (Important):**
  - Chrome's `chrome.downloads` API **does not** provide a direct `isUserGesture` boolean on `DownloadItem`.
  - `blob:` and `data:` downloads mask the underlying server payload, leaving only the originating `referrer` / tab origin and filename.
  - Therefore, DEFENDER uses **heuristic initiation classification** (`User-Initiated Likely`, `Automatic / Background Suspected`, `Uncertain`) combining: (1) `blob:`/`data:` source, (2) cross-origin `finalUrl` vs `referrer`, (3) burst frequency from the same origin, (4) unexpected executable/script MIME/extension, and (5) URL risk score from Phase 2.6.
  - **Honesty rule:** DEFENDER will never claim that every automatic download can be distinguished with 100% certainty.

---

## B. User Notifications

When an unexpected or high-risk download starts or completes, DEFENDER notifies the user via `chrome.notifications` and an in-extension review card (localized in `en`, `hi`, `te`):

- **Filename:** Sanitized display name (flagging double extensions or RTLO characters).
- **File size:** Formatted size when `fileSize >= 0`, or `"Unknown size"` when streamed/unknown.
- **Download source:** Registrable domain + sanitized path (stripping query tokens/secrets to avoid exposing sensitive full URLs unnecessarily).
- **Download initiation classification:** e.g., `"Automatic / background download suspected"` vs `"Uncertain initiation"`.
- **Scan progress:** `Pending` -> `Scanning locally` -> `Complete` / `Timed out` / `Scanner unavailable`.
- **Scan result & plain-language explanation:** Traffic-light status (`LOW CONCERN`, `MEDIUM CONCERN`, `HIGH CONCERN`) and clear explanation of why it was flagged.

---

## C. User-Controlled File Handling

Users always retain control over their files. DEFENDER **never** silently deletes user files and **never** automatically executes or installs downloaded files.

### Supported Actions
1. **Quarantine:** Moves the file via the local Native Messaging agent into a restricted, non-executable vault (`%LOCALAPPDATA%\DEFENDER\Quarantine\<id>.quarantined` + JSON metadata), neutralizing accidental execution.
2. **Keep after scanning:** Marks the file reviewed and leaves it in the user's Downloads folder.
3. **Remove downloaded file:** Explicitly deletes the file only upon user confirmation (`chrome.downloads.removeFile` / host removal).
4. **Restore quarantined file:** Moves a quarantined file back to its original path (or Downloads) with its original filename upon explicit user confirmation.

### Edge-Case State Machine (Ignored / Closed / Crashed)
- **User ignores notification:** File remains in quarantine (if auto-quarantined by user preference) or flagged `"Pending Review"` in the extension badge/history; never auto-deleted.
- **User closes Chrome mid-scan:** The Native Messaging host completes the in-flight local scan, writes the result/quarantine record to local disk, and surfaces the pending review notification when Chrome reopens.
- **Agent crashes or disconnects:** Chrome `onDisconnect` marks the scan `"Incomplete (Agent unavailable)"`, leaves the file untouched (or safely paused if not yet completed), and offers a `"Retry Scan"` action—never silently failing open as "Safe".

---

## D. Advanced Malware Detection (Layered Local Pipeline)

DEFENDER uses a defense-in-depth local pipeline targeting **RATs, Trojans, Keyloggers, Spyware, Ransomware, Rootkits, Infostealers, Droppers, Malicious scripts, Malicious archives, and Unknown executables**:

1. **SHA-256 Hashing:** Computes cryptographic file hash locally for deduplication and local reputation matching.
2. **File Signature (Magic-Byte) Inspection:** Compares actual file header bytes (e.g., `4D 5A` PE/MZ, `50 4B` ZIP/Office, `25 50 44 46` PDF) against the claimed extension to catch disguised executables (`report.pdf` that is actually an `.exe`).
3. **Metadata & Static Heuristics:**
   - Filename anomalies (double extensions, RTLO `\u202e`, excessive spaces).
   - PE metadata (unsigned executable, high section entropy/packing).
   - Script inspection (`.ps1`, `.vbs`, `.js`, `.bat`, `.hta`) for obfuscated commands (`-EncodedCommand`, `-WindowStyle Hidden`, `Invoke-Expression`, `WScript.Shell`).
   - Archive inspection (`.zip`, `.7z`) for nested `.exe`, `.scr`, `.lnk`, or `.js` payloads without extracting/executing them.
4. **Microsoft Defender (Windows 11):** Invokes built-in `MpCmdRun.exe -Scan -ScanType 3 -File <path>` with strict timeout and structured exit-code handling.
5. **ClamAV (Optional Local Engine):** Invokes local `clamscan` / `clamdscan` if installed on the user's system (₹0 open-source).
6. **Local Reputation Data:** Optional offline hash/domain blocklists where legally permitted (e.g., CC0/open-license feeds).
7. **Future Optional Local ML Analysis:** Reserved interface for a lightweight local ONNX/feature-based classifier in a later phase (not required for Phase 3 MVP).

### Limitations & False-Positive Handling
- **Limitations:** Encrypted/password-protected archives cannot be inspected internally; zero-day packed binaries may evade static signatures; ClamAV is optional and requires user installation. **DEFENDER never promises 100% malware detection.**
- **False Positives:** Unsigned legitimate developer tools or scripts may trigger heuristic notices (`MEDIUM CONCERN`). Users can always inspect the plain-language reasons and choose **Keep after scanning** or **Restore quarantined file**.

---

## E. Browser Support (Windows 11 + Chrome Primary; Firefox Evaluated Separately)

| Capability | Google Chrome (Primary Target) | Mozilla Firefox (Separate Future Evaluation) |
|---|---|---|
| **Downloads API** | `chrome.downloads` (callback + Promise in MV3); supports `onDeterminingFilename` | `browser.downloads` (Promise-based); `onDeterminingFilename` has historically had differing/limited behavior across versions |
| **Manifest V3 Background** | `"service_worker": "background.js", "type": "module"` | Supports `"scripts": [...]` or `"service_worker"` depending on Firefox version; requires `browser_specific_settings.gecko` |
| **Native Messaging Manifest** | `"allowed_origins": ["chrome-extension://<id>/"]`; Registry: `HKCU\Software\Google\Chrome\NativeMessagingHosts\...` | `"allowed_extensions": ["<gecko-id>"]`; Registry: `HKCU\Software\Mozilla\NativeMessagingHosts\...` |
| **Permissions** | `storage`, `contextMenus`, `downloads`, `notifications`, `nativeMessaging` | Same logical permissions, separate store review & manifest validation |

> **Policy:** Firefox support will **not** be claimed until separately implemented and tested in Firefox.

---

## F. Phase 3 Acceptance Test Matrix

Phase 3 implementation will only be accepted when automated and live tests pass for all 11 required scenarios:

| # | Scenario | Expected Behavior |
|---|---|---|
| 1 | **Automatic downloads** | Background / JS-triggered download is classified as `Automatic / Background Suspected` and user is notified. |
| 2 | **Multiple downloads** | Burst of ≥ 2 automatic downloads triggers burst-download warning without dropping items. |
| 3 | **Unexpected executable download** | `.exe`/`.msi`/`.ps1` download triggers elevated warning and local scan before user trusts it. |
| 4 | **Suspicious file extensions** | Double extension (`doc.pdf.exe`), RTLO spoofing, or magic-byte mismatch (`MZ` inside `.pdf`) is flagged `HIGH CONCERN`. |
| 5 | **User declining to keep a file** | User selects Quarantine or Remove; file is safely quarantined or explicitly removed (never silently deleted). |
| 6 | **Quarantine and restoration** | File moves to `.quarantined` vault with metadata and can be cleanly restored to original location on user confirmation. |
| 7 | **Antivirus unavailable** | If Defender/ClamAV is missing or disabled, DEFENDER reports `"Antivirus scanner unavailable"` and falls back to static/hash checks without crashing or falsely claiming "Safe". |
| 8 | **Antivirus timeout** | Scan exceeding timeout (e.g., 15s) terminates cleanly, reports `"Scan timed out"`, and keeps file in pending review. |
| 9 | **Unknown malware** | Unsigned/high-entropy/obfuscated unknown binary or script triggers static heuristic warnings even without known signature. |
| 10 | **False positives** | Legitimate unsigned dev tool / benign archive can be kept or restored by the user with clear explanation. |
| 11 | **Agent crash during scanning** | `onDisconnect` detects crash, marks scan `"Incomplete — retry"`, leaves file safe, and recovers cleanly on next scan. |
