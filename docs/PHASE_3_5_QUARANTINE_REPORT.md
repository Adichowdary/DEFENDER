# DEFENDER — Phase 3.5 Secure Quarantine & File Management Report

**Status:** COMPLETE (Verified in Automated Tests and Real Windows 11 + Chrome `159.0.8154.113`)  
**Budget:** ₹0 (Zero external APIs, zero third-party packages, 100% local processing)  
**Phase Boundary:** Phase 3.5 only; Phase 3.6 has not been started.

---

## 1. Architecture Overview

Phase 3.5 adds a secure, recoverable local quarantine vault and management UI without granting the Chrome extension any direct filesystem permissions or spawning shell processes:

- **Vault Location (`agent/defender_agent/config.py`):** `%LOCALAPPDATA%\DEFENDER\Quarantine` (with `vault/`, `staging/`, DPAPI-protected `quarantine_index.dpapi`, and crash-recovery `quarantine_journal.json`).
- **Windows DPAPI Metadata Protection (`agent/defender_agent/dpapi.py`):** Uses `ctypes.windll.crypt32` (`CryptProtectData` / `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN = 0x01`) to encrypt quarantine metadata under the current Windows user's DPAPI credentials with zero hardcoded encryption keys.
- **Quarantine Engine (`agent/defender_agent/quarantine.py`):**
  - Assigns internal 32-character lowercase hex UUIDs (`^[a-f0-9]{32}$`), never using original filenames as storage paths.
  - Hardens vaulted files with `FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` via `SetFileAttributesW` (`ctypes`) without invoking PowerShell or `cmd.exe`.
  - Validates paths, symlinks, Windows reparse points, TOCTOU file identity (`FileIdentity`), SHA-256 checksums, and free disk space (`shutil.disk_usage`, `errno.ENOSPC`).
- **Strict Native Messaging Operations (`agent/defender_agent/message_validator.py`, `main.py`):**
  - Allowlisted operations: `QUARANTINE_FILE`, `LIST_QUARANTINE`, `RESTORE_QUARANTINE`, `DELETE_QUARANTINE`.
  - `RESTORE_QUARANTINE` and `DELETE_QUARANTINE` accept only a validated `quarantineId` and `confirm: true` (never arbitrary paths from the extension).
  - `QUARANTINE_FILE` rejects `SKIPPED_BY_POLICY` files (`POLICY_SKIPPED_NOT_QUARANTINABLE`).
- **Quarantine UI (`extension/pages/quarantine.html`, `quarantine.css`, `quarantine.js`):**
  - Displays flagged download candidates and vaulted files (filename, category, file size, SHA-256, scan verdict, detection indicators, original download date, quarantine date, Restore and Permanently Delete buttons with explicit confirmation dialogs).
  - Full English, Hindi, and Telugu (`en`, `hi`, `te`) localization in `extension/scripts/i18n/translations.js` and navigation links from `popup.html`, `history.html`, and `settings.html`.

---

## 2. Quarantine, Restore & Permanent Deletion Workflows

### Quarantine Workflow
1. User clicks **Quarantine File** and confirms the inline confirmation prompt.
2. Extension sends `QUARANTINE_FILE` with `downloadId`, `filename`, `filePath`, `expectedSha256`, `verdict`, `indicators`, `category`, and `originalDownloadDate`.
3. Python agent validates `filePath` inside allowed download roots, checks for symlinks/reparse points, computes SHA-256, verifies `FileIdentity` and `expectedSha256`, checks disk space, writes a `PENDING_QUARANTINE` journal entry, copies chunked+`fsync` to `staging/<id>.tmp`, verifies staged SHA-256, atomically replaces to `vault/<id>.quarantined`, applies read-only attributes, re-verifies original `FileIdentity` before unlinking original, atomically updates the DPAPI-protected index, and clears the journal.

### Restore Workflow
1. User clicks **Restore**; if `unresolvedDetection` is true (`SUSPICIOUS`, `MALICIOUS`, `UNKNOWN`, `SCAN_FAILED`), the confirmation box displays an explicit unresolved-detection warning.
2. Extension sends `RESTORE_QUARANTINE` with `quarantineId` and `confirm: true`.
3. Python agent validates `quarantineId`, verifies vaulted file integrity (`sha256` & `fileSize`, no symlinks/reparse points), checks destination safety, refuses to overwrite existing files (`DESTINATION_EXISTS`), writes `PENDING_RESTORE` journal, copies+`fsync` to destination, verifies restored SHA-256, removes vault file and index entry atomically, and clears the journal.

### Permanent Delete Workflow
1. User clicks **Permanently Delete** and confirms the red permanent-deletion warning.
2. Extension sends `DELETE_QUARANTINE` with `quarantineId` and `confirm: true`.
3. Python agent verifies the record and vaulted file SHA-256/size, clears read-only attribute, unlinks only `vault/<id>.quarantined`, and atomically updates the DPAPI index.

---

## 3. Security Protections & Crash Recovery

- **No Execution / No Shell:** Quarantined files are never executed; no PowerShell or `cmd.exe` calls are used.
- **No Overwrites / No Silent Deletion:** Restore aborts with `DESTINATION_EXISTS` if a file already exists at the destination; deletion and restore both require `confirm: true`.
- **Crash Recovery (`recover_interrupted_operations`):**
  - Cleans leftover `staging/*.tmp` files.
  - On `PENDING_QUARANTINE`, finalizes the index entry if the vault file is verified and original was removed, or removes an orphaned vault copy if the original is still intact.
  - On `PENDING_RESTORE`, finalizes vault/index cleanup if the restored file is verified, or cleans up a partial destination while keeping the vault file intact.

---

## 4. Test & Verification Results

| Check | Scope / Command | Result |
| :--- | :--- | :--- |
| **Python Agent Tests** | `python -m unittest discover -s agent/tests -v` | **45 passed, 1 skipped** (`test_symlink_and_reparse_point_rejected` skipped on non-elevated Windows host; 0 failed) |
| **Node.js Extension Tests** | `node --test tests/*.test.js` | **103 / 103 passed** across 17 suites (0 failed, 0 skipped) |
| **Static Security Audit** | `Select-String` on `extension/` (`*.js`, `*.html`) for `innerHTML`, `eval(`, `new Function`, `document.write`, `fetch(`, `XMLHttpRequest` | **0 matches** |
| **Real Windows 11 + Chrome E2E** | Non-headless `Chrome/159.0.8154.113` with unpacked extension + registered Native Messaging host | **PASS (`0` console errors)** |

### Real Chrome E2E Evidence (`Chrome/159.0.8154.113`)
- Downloaded `q_restore.ps1` and `q_delete.ps1` -> both appeared in `quarantine.html` (`CANDIDATES_INITIAL: 2`).
- Quarantined both via UI confirmation -> `VAULT_AFTER_QUARANTINE: 2`, `ORIGINALS_REMOVED_ON_QUARANTINE: true`.
- Restored `q_restore.ps1` via UI confirmation -> `RESTORED_EXISTS_AND_SHA_OK: true`.
- Permanently deleted `q_delete.ps1` via UI confirmation -> `VAULT_AFTER_RESTORE_AND_DELETE: 0`, `DELETED_ABSENT: true`.
- Browser & extension console errors: `0`.

---

## 5. Known Limitations

- Symlink creation for `test_symlink_and_reparse_point_rejected` requires Windows Developer Mode or elevated privileges, so that unit test skips when `os.symlink` raises `OSError` on non-elevated hosts.
- DPAPI metadata protection is tied to the current Windows user account; migrating the vault across different Windows user accounts is not supported.
- Full antivirus scanning (Microsoft Defender / ClamAV) belongs to the next phase and is not part of Phase 3.5.
