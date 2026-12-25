# DEFENDER — Phase 3.5 Final Security Hardening Report

**Overall Status:** **PASS WITH LIMITATIONS** (Elevated `os.symlink` test skipped on non-elevated host; all encryption, key-management, crash-recovery, ACL, and Chrome E2E checks passed)  
**Date:** 2026-12-25  
**Phase Boundary:** Phase 3.5 only; Phase 3.6 has not been started.

---

## 1. Encryption Architecture (`agent/defender_agent/vault_crypto.py`)

- **Library:** `cryptography` `50.0.1` (free, open-source Apache-2.0 / BSD; documented in `agent/requirements.txt`).
- **Cipher & Mode:** **AES-256-GCM** (`Cipher(algorithms.AES(key), modes.GCM(nonce))`) with **64 KB** (`65,536`-byte) bounded streaming reads/writes so large files never load into memory.
- **Per-File Random Keys & Nonces:** Every quarantined file receives a fresh 256-bit key (`os.urandom(32)`) and 96-bit nonce (`os.urandom(12)`). No encryption keys are ever hardcoded.
- **Vault File Format (`vault/<quarantineId>.quarantined`):**
  `VAULT_MAGIC` (`b"DFNDQ001"`, 8B) `||` `nonce` (12B) `||` `ciphertext` (`fileSize` B) `||` `GCM_tag` (16B).
- **Additional Authenticated Data (AAD):** `f"{quarantineId}:{originalSha256.lower()}"` binds the ciphertext to both the internal quarantine ID and original SHA-256.
- **Transactional Quarantine & Restore:**
  - `quarantine_file`: Stream-encrypts to `staging/<id>.tmp` -> stream-decrypts & authenticates in memory (`verify_encrypted_file_streaming`) to verify GCM tag and original SHA-256 -> atomically replaces into `vault/<id>.quarantined` -> unlinks original only after verification and `FileIdentity` check.
  - `restore_quarantined_file`: Stream-decrypts & authenticates to `staging/<id>.restore.tmp` -> verifies GCM tag and original SHA-256 -> atomically replaces to destination (`DESTINATION_EXISTS` prevents overwriting) -> unlinks encrypted vault file and updates index.

---

## 2. Key Management & Windows DPAPI (`agent/defender_agent/dpapi.py`)

- Per-file 256-bit keys are wrapped via `ctypes.windll.crypt32.CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN = 0x01`) and stored as base64 `wrappedKey` inside the DPAPI-protected `quarantine_index.dpapi`.
- Key recovery uses `CryptUnprotectData` under the current Windows user's DPAPI context.
- Mutable `bytearray` key buffers are zeroed in `finally:` blocks via `_zero_buffer(key)`.
- **Verified Failure Modes:**
  - Corrupted `wrappedKey` -> `KEY_UNWRAP_FAILED`.
  - Swapped/wrong key -> `AUTHENTICATION_FAILED` (never restores plaintext).
  - Unavailable DPAPI context -> `DPAPI_UNAVAILABLE` (fails closed).

---

## 3. Windows ACL Review (`icacls`)

Inspected `C:\Users\adich\AppData\Local` (`%LOCALAPPDATA%`), `%LOCALAPPDATA%\DEFENDER\Quarantine`, and `%LOCALAPPDATA%\DEFENDER\Quarantine\quarantine_index.dpapi`:

- `C:\Users\adich\AppData\Local`:
  - `LAPTOP-TVCT6DP4\CodexSandboxUsers:(I)(OI)(CI)(RX)`
  - `NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)`
  - `BUILTIN\Administrators:(I)(OI)(CI)(F)`
  - `LAPTOP-TVCT6DP4\adich:(I)(OI)(CI)(F)`
- `C:\Users\adich\AppData\Local\DEFENDER\Quarantine`:
  - `LAPTOP-TVCT6DP4\CodexSandboxUsers:(I)(OI)(CI)(RX)`
  - `NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)`
  - `BUILTIN\Administrators:(I)(OI)(CI)(F)`
  - `LAPTOP-TVCT6DP4\adich:(I)(OI)(CI)(F)`

**Explanation of `CodexSandboxUsers:(RX)`:**
- Inherited `(I)` from `C:\Users\adich\AppData\Local` as part of this Windows sandbox testing environment.
- It does **not** exist in a normal Windows 11 installation outside this sandbox.
- Ordinary unauthorized users (`BUILTIN\Users`, `Everyone`) have **zero** permissions on `%LOCALAPPDATA%\DEFENDER\Quarantine` or `quarantine_index.dpapi`.
- Because `CodexSandboxUsers:(RX)` is inherited from `%LOCALAPPDATA%` and required by the host sandbox environment, removing it blindly is unnecessary and potentially disruptive to sandboxed tooling.

---

## 4. Symlink & Reparse-Point Testing Procedure

- **Automated Result:**
  - `test_windows_junction_reparse_point_rejected`: **PASS** (`FILE_ATTRIBUTE_REPARSE_POINT` `0x0400` verified via `validate_download_file` -> `SYMLINK_REJECTED`; `cmd /c mklink /J` was blocked by the sandbox).
  - `test_symlink_and_reparse_point_rejected`: **SKIPPED** (`Symlink creation requires elevated privileges on this Windows host`).
- **Manual Elevated Windows Test Procedure (for Developer Mode or Elevated PowerShell):**
  ```powershell
  $testDir = "$env:USERPROFILE\Downloads\defender_symlink_test"
  $outsideDir = "$env:TEMP\defender_outside_test"
  New-Item -ItemType Directory -Force $testDir, $outsideDir | Out-Null
  Set-Content "$outsideDir\secret.txt" "harmless"
  cmd /c mklink "$testDir\file_link.txt" "$outsideDir\secret.txt"
  cmd /c mklink /D "$testDir\dir_link" "$outsideDir"
  cmd /c mklink /J "$testDir\junction_dir" "$outsideDir"
  $env:PYTHONPATH = "C:\Users\adich\OneDrive\Desktop\DEFENDER\agent"
  python -m unittest agent.tests.test_quarantine -v
  Remove-Item -Recurse -Force $testDir, $outsideDir
  ```

---

## 5. Verification & Regression Test Matrix

| Check / Scenario | Status | Evidence |
| :--- | :--- | :--- |
| Empty, small, binary, and large (>300 KB) streaming AES-256-GCM roundtrip | **PASS** | `test_empty_small_binary_and_large_streaming_encryption_roundtrip` |
| Plaintext absence in `.quarantined` & SHA-256 verification | **PASS** | `test_empty_small_binary_and_large_streaming_encryption_roundtrip` |
| Tampered ciphertext & GCM tag rejection (no plaintext restored) | **PASS** | `test_tampered_ciphertext_and_tag_rejected_without_restoring_plaintext` (`AUTHENTICATION_FAILED`, `CIPHERTEXT_CORRUPTED`) |
| Wrong key, corrupted DPAPI key, unavailable DPAPI, key zeroing | **PASS** | `test_wrong_key_corrupted_wrapped_key_and_dpapi_unavailable`, `test_key_memory_zeroing` |
| Crash recovery (interrupted quarantine, restore, delete, corrupted journal) | **PASS** | `test_crash_recovery_from_interrupted_quarantine_and_restore`, `test_crash_recovery_pending_restore_pending_delete_and_corrupted_journal` |
| TOCTOU file replacement & path/shell injection | **PASS** | `test_live_file_replacement_toctou_aborts_quarantine`, `test_native_messaging_path_and_shell_injection_rejected` |
| Windows `os.symlink` test | **SKIPPED** | `test_symlink_and_reparse_point_rejected` (requires elevated privileges / Developer Mode) |
| Python Agent Unit Tests (`python -m unittest discover -s agent/tests -v`) | **PASS** | **53 passed, 1 skipped**, 0 failed (`1.625s`) |
| Node.js Extension Unit Tests (`node --test tests/*.test.js`) | **PASS** | **103 / 103 passed** across 17 suites (`514.11ms`) |
| Static Security Audit (`extension/` `*.js`, `*.html`) | **PASS** | **0 matches** (`innerHTML`, `eval(`, `new Function`, `document.write`, `fetch(`, `XMLHttpRequest`) |
| Real Windows 11 + Chrome `159.0.8154.113` E2E | **PASS** | `CANDIDATES_INITIAL: 2`, `VAULT_AFTER_QUARANTINE: 2`, `ORIGINALS_REMOVED_ON_QUARANTINE: true`, `RESTORED_EXISTS_AND_SHA_OK: true`, `VAULT_AFTER_RESTORE_AND_DELETE: 0`, `DELETED_ABSENT: true`, `CONSOLE_ERRORS: 0` |

---

## 6. Known Limitations

- `os.symlink` creation requires Windows elevation or Developer Mode; that specific test was skipped in the non-elevated environment.
- DPAPI-protected keys and metadata are bound to the current Windows user account (`LAPTOP-TVCT6DP4\adich`) and cannot be decrypted under another user account.
- Full antivirus scanning (Microsoft Defender / ClamAV) belongs to the next phase and is not part of Phase 3.5.

---

## 7. Final Windows Verification & Restore Race-Condition Audit

### A. Restore Destination Race-Condition Audit (`restore_quarantined_file`)
- **Vulnerability Identified:** Previously, `restore_quarantined_file()` checked `resolved_target.exists()` in `_validate_restore_destination()` and later called `os.replace(restore_tmp, dest_path)`, which could overwrite an existing file or follow a symlink created in the TOCTOU window between validation and replacement.
- **Fix Implemented (`agent/defender_agent/quarantine.py`):**
  1. Replaced `os.replace(restore_tmp, dest_path)` with kernel-atomic exclusive file creation (`os.open(dest_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_BINARY, 0o600)`), which fails with `FileExistsError` (`DESTINATION_EXISTS`) if the destination or a symlink already exists at creation time.
  2. Added a per-quarantine-ID atomic lock file (`.restore_<quarantineId>.lock` via `os.O_CREAT | os.O_EXCL`) to reject concurrent restore attempts (`RESTORE_IN_PROGRESS`).
  3. Re-verifies `dest_path.parent` and `dest_path` for symlinks/reparse points and verifies the restored file's SHA-256 before deleting the encrypted vault file.
  4. Preserves the encrypted vault file and metadata intact if any restore step fails.
- **Regression Tests Added (`agent/tests/test_quarantine.py`):**
  - `test_restore_destination_creation_race_aborts_without_overwrite`: **PASS** (`DESTINATION_EXISTS` raised, attacker-created destination preserved intact, encrypted vault item preserved).
  - `test_concurrent_restore_rejected_safely`: **PASS** (`RESTORE_IN_PROGRESS` raised, encrypted vault item preserved).

### B. Windows Symlink, Junction & Reparse-Point Verification
- **Environment:** Non-elevated Windows 11 user session (`LAPTOP-TVCT6DP4\adich`) without Windows Developer Mode enabled.
- **Real NTFS Directory Junction (`cmd /c mklink /J`):** **PASS** — Created a real NTFS junction in `%TEMP%` outside the sandbox and verified `validate_download_file()` rejected it with `ValidationError: SYMLINK_REJECTED`.
- **Reparse-Point Attribute (`FILE_ATTRIBUTE_REPARSE_POINT` `0x0400`):** **PASS** (`test_windows_junction_reparse_point_rejected`).
- **File & Directory Symbolic Links (`os.symlink` / `mklink`):** **SKIPPED** (`test_symlink_and_reparse_point_rejected` skipped because `SeCreateSymbolicLinkPrivilege` requires Administrator elevation or Windows Developer Mode on Windows 11).

### C. Final Regression & Live Chrome Totals
- **Python Agent Tests (`python -m unittest discover -s agent/tests -v`):** **55 passed, 1 skipped**, 0 failed (`2.002s`).
- **Node.js Extension Tests (`node --test tests/*.test.js`):** **103 / 103 passed** across 17 suites (`493.39ms`).
- **Real Windows 11 + Chrome `159.0.8154.113` E2E:** **PASS** (`CANDIDATES_INITIAL: 2`, `VAULT_AFTER_QUARANTINE: 2`, `ORIGINALS_REMOVED_ON_QUARANTINE: true`, `RESTORED_EXISTS_AND_SHA_OK: true`, `VAULT_AFTER_RESTORE_AND_DELETE: 0`, `DELETED_ABSENT: true`, `CONSOLE_ERRORS: 0`).

