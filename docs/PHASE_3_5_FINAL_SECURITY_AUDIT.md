# DEFENDER — Phase 3.5 Final Security Audit

**Audit Result:** **PASS WITH LIMITATIONS**  
**Date:** 2026-12-25  
**Scope:** Phase 3.5 Secure Quarantine & File Management (`agent/defender_agent/quarantine.py`, `dpapi.py`, `message_validator.py`, `main.py`, `config.py`, `extension/pages/quarantine.*`). Phase 3.6 was **not** started.

---

## 1. Security Audit Matrix

| # | Audit Area / Test | Status | Evidence |
| :--- | :--- | :--- | :--- |
| 1a | Path traversal (`../`, UNC, outside allowed roots) | **PASS** | `test_path_traversal_and_invalid_quarantine_ids_rejected`, `test_path_traversal_outside_roots_symlink_and_file_replacement` |
| 1b | Windows symbolic links (`os.symlink`) | **SKIPPED** | `test_symlink_and_reparse_point_rejected` skipped: `Symlink creation requires elevated privileges on this Windows host` |
| 1c | Windows reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`) | **PASS** | `test_windows_junction_reparse_point_rejected` (`cmd /c mklink /J` blocked by sandbox; `FILE_ATTRIBUTE_REPARSE_POINT` `0x0400` verified via `validate_download_file` -> `SYMLINK_REJECTED`) |
| 1d | Live file replacement / TOCTOU attack | **PASS** | `test_live_file_replacement_toctou_aborts_quarantine` (`FILE_REPLACED_DURING_SCAN`) & `test_toctou_and_sha256_mismatch_aborted` (`IDENTITY_MISMATCH`) |
| 2 | Windows ACLs on `%LOCALAPPDATA%\DEFENDER\Quarantine` | **PASS** | Verified via `icacls` (no `Everyone` or `BUILTIN\Users` write access; see Section 2) |
| 3 | DPAPI metadata encryption & corruption rejection | **PASS** | `test_dpapi_protection_roundtrip_on_windows` & `test_metadata_corruption_detected` (`METADATA_CORRUPTED`); **note:** file contents are **not** encrypted |
| 4a | Crash recovery — interrupted quarantine | **PASS** | `test_crash_recovery_from_interrupted_quarantine_and_restore` (`cleaned_staging`, original preserved) |
| 4b | Crash recovery — interrupted restore | **PASS** | `test_crash_recovery_pending_restore_pending_delete_and_corrupted_journal` (`rolled_back_restore`, vault preserved) |
| 4c | Crash recovery — interrupted deletion | **PASS** | Added `PENDING_DELETE` journal in `quarantine.py`; verified `finalized_delete` in `test_crash_recovery_pending_restore_pending_delete_and_corrupted_journal` |
| 4d | Crash recovery — journal corruption | **PASS** | Corrupted `quarantine_journal.json` cleared safely without data loss |
| 5 | SHA-256 & identity before/after quarantine, restore, delete | **PASS** | Verified in `test_quarantine_list_restore_and_prevent_overwrite`, `test_permanent_delete_removes_only_selected_file`, and Chrome `159.0.8154.113` E2E |
| 6a | Native Messaging — invalid IDs & missing confirmation | **PASS** | `INVALID_QUARANTINE_ID`, `CONFIRMATION_REQUIRED` |
| 6b | Native Messaging — unauthorized `SKIPPED_BY_POLICY` quarantine | **PASS** | `POLICY_SKIPPED_NOT_QUARANTINABLE` |
| 6c | Native Messaging — arbitrary path injection on restore/delete | **PASS** | **Fixed during audit:** `message_validator.py` now rejects `filePath` on `RESTORE_QUARANTINE` / `DELETE_QUARANTINE` (`UNKNOWN_FIELDS`) |
| 6d | Native Messaging — shell command injection & invalid messages | **PASS** | `test_native_messaging_path_and_shell_injection_rejected`; `Select-String` confirms zero `subprocess`/`os.system`/`shell=True` in `agent/defender_agent/` |
| 7 | Python & Node.js regression suites | **PASS** | Python: **49 passed, 1 skipped** (`0.873s`); Node.js: **103 / 103 passed** (`466.45ms`) |
| 8 | Static security audit (`extension/`) | **PASS** | **0 matches** for `innerHTML`, `eval(`, `new Function`, `document.write`, `fetch(`, `XMLHttpRequest` |

---

## 2. Windows ACL Verification (`icacls`)

Inspected `%LOCALAPPDATA%\DEFENDER\Quarantine` and `%LOCALAPPDATA%\DEFENDER\Quarantine\quarantine_index.dpapi`:

- `C:\Users\adich\AppData\Local\DEFENDER\Quarantine`:
  - `NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)`
  - `BUILTIN\Administrators:(I)(OI)(CI)(F)`
  - `LAPTOP-TVCT6DP4\adich:(I)(OI)(CI)(F)`
  - `LAPTOP-TVCT6DP4\CodexSandboxUsers:(I)(OI)(CI)(RX)` (sandbox read/execute group on host)
- `C:\Users\adich\AppData\Local\DEFENDER\Quarantine\quarantine_index.dpapi`:
  - `NT AUTHORITY\SYSTEM:(I)(F)`
  - `BUILTIN\Administrators:(I)(F)`
  - `LAPTOP-TVCT6DP4\adich:(I)(F)`
  - `LAPTOP-TVCT6DP4\CodexSandboxUsers:(I)(RX)`

No `Everyone` or `BUILTIN\Users` permissions exist on the quarantine vault or DPAPI index.

---

## 3. DPAPI Findings

- `agent/defender_agent/dpapi.py` uses `ctypes.windll.crypt32.CryptProtectData` and `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN = 0x01` under the current Windows user's DPAPI credentials with **zero hardcoded keys**.
- `test_dpapi_protection_roundtrip_on_windows` confirmed plaintext metadata strings (e.g. `"metadata"`) are absent from the DPAPI ciphertext and round-trip cleanly.
- `test_metadata_corruption_detected` confirmed corrupted `quarantine_index.dpapi` fails closed with `METADATA_CORRUPTED`.
- **Important Clarification:** DPAPI protects **quarantine metadata** (`quarantine_index.dpapi`), **not** the quarantined file contents (`vault/<id>.quarantined`). Vaulted files are isolated using internal UUID filenames, a non-executable `.quarantined` extension, and `FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`.

---

## 4. Security Findings & Fixes Applied

1. **Per-Operation Field Allowlisting (`agent/defender_agent/message_validator.py`)**
   - *Finding:* Because `filePath` was in the global `ALLOWED_FIELDS` set, passing an extra `filePath` field inside `RESTORE_QUARANTINE` or `DELETE_QUARANTINE` was ignored rather than rejected at validation time.
   - *Fix:* Added per-operation field restriction (`{"type", "requestId", "quarantineId", "confirm"}`) for `RESTORE_QUARANTINE` and `DELETE_QUARANTINE`, raising `ValidationError("UNKNOWN_FIELDS", ...)` if `filePath` or any unexpected field is supplied.
2. **Crash-Safe Deletion Journaling (`agent/defender_agent/quarantine.py`)**
   - *Finding:* `delete_quarantined_file` previously unlinked `vault/<id>.quarantined` before saving the updated index without a journal entry, risking a stale index entry if a crash occurred between `unlink()` and `_save_index()`.
   - *Fix:* Added `PENDING_DELETE` journal tracking in `delete_quarantined_file` and `finalized_delete` recovery in `recover_interrupted_operations`.

---

## 5. Remaining Limitations

- Elevated/Developer-Mode `os.symlink` creation could not run on this non-elevated Windows host (`test_symlink_and_reparse_point_rejected` **SKIPPED**), and `cmd /c mklink /J` was blocked by the sandbox (`FILE_ATTRIBUTE_REPARSE_POINT` rejection was verified via mocked `os.lstat` in `test_windows_junction_reparse_point_rejected`).
- Quarantined file contents are not encrypted at rest (only metadata is DPAPI-encrypted).
- DPAPI metadata is bound to the current Windows user account and cannot be decrypted under a different Windows user profile.
- Full antivirus scanning (Microsoft Defender / ClamAV) is out of scope for Phase 3.5.
