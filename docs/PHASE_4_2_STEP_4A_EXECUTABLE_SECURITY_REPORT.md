# DEFENDER — Phase 4.2 Step 4A Executable Security Report

**Final Status:** **`STEP 4A PASS WITH LIMITATIONS`**  
**Date:** 2026-12-26  
**Scope:** Integrity, static security, dependency inventory, and isolated runtime verification of `dist\defender_agent\defender_agent.exe` and `dist\installer\DEFENDER-Setup-1.0.0.exe`.

> **Explicit Safety Confirmations:**
> - **`DEFENDER-Setup-1.0.0.exe` was NOT executed.**
> - **No Windows Registry entries or Microsoft Defender settings were modified.**
> - **No files or hashes were uploaded to external services.**

---

## 1. Executive Summary

Both generated executables (`dist\defender_agent\defender_agent.exe` and `dist\installer\DEFENDER-Setup-1.0.0.exe`) passed all integrity, PE/manifest (`asInvoker`), dependency, static secret/network, and isolated `defender_agent.exe` runtime checks. Both binaries are currently **`NotSigned`** (expected for free unsigned pre-release builds), and the installer binary itself has not yet been executed in an isolated Windows 11 VM (`NOT TESTED` in Step 4A by design).

---

## 2. Executable Integrity, Metadata, PE & Authenticode Results

| Property | `dist\defender_agent\defender_agent.exe` | `dist\installer\DEFENDER-Setup-1.0.0.exe` |
| :--- | :--- | :--- |
| **Existence** | Yes (`PASS`) | Yes (`PASS`) |
| **File Size** | `2,326,733` bytes (`2.22 MiB`) | `11,455,128` bytes (`10.92 MiB`) |
| **Modified (UTC)** | `2026-12-25T16:55:08.8325780Z` | `2026-12-25T17:04:08.8830065Z` |
| **SHA-256** | `89CA49C6A2BA89111F5ED2CB5A77D5F54D63CC59DB9038866A0AD1450531CECA` | `1E00AFCE5679638364DDD810278F734E4EC090550ED7553FAAFC6319282CB5E2` |
| **Authenticode Status** | `NotSigned` (`PASS WITH LIMITATIONS`) | `NotSigned` (`PASS WITH LIMITATIONS`) |
| **PE Machine / Arch** | `0x8664` (AMD64 64-bit) | `0x14c` (Inno Setup `Setup.e32` stub; installs x64 payload) |
| **PE Subsystem** | `3` (`WINDOWS_CUI` console-subsystem) | `2` (`WINDOWS_GUI`) |
| **Embedded Manifest** | `<requestedExecutionLevel level="asInvoker" uiAccess="false"/>` | `<requestedExecutionLevel level="asInvoker" uiAccess="false"/>` |
| **Version Info** | Empty (no `.rc` version resource in PyInstaller EXE) | `DEFENDER` / `1.0.0` / `DEFENDER Setup` |

---

## 3. Static Security & Dependency Inspection

- **Distribution Inventory (`dist\defender_agent\`, `33` files, `29,704,120` bytes):**
  - Core: `defender_agent.exe`, `python314.dll`, `python3.dll`, `base_library.zip`, `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll`.
  - Cryptography (`51.0.1`): `_rust.pyd`, `libcrypto-3.dll`, `libssl-3.dll`, `_cffi_backend.cp314-win_amd64.pyd`, SBOM/licenses.
  - Standard Library PYDs: `_bz2`, `_ctypes`, `_decimal`, `_hashlib`, `_lzma`, `_socket`, `_ssl`, `_uuid`, `_wmi`, `_zstd`, `select`, `unicodedata`.
  - **Cleanliness (`PASS`):** Zero `.env`, `.key`, `.pem`, `.quarantined`, `.dpapi`, `.log`, `.venv-build`, or user quarantine data bundled.
- **Static Code Scan (`agent/defender_agent/*.py`, `installer/*.iss`, `installer/*.ps1`):**
  - **0** embedded credentials/private keys, **0** HTTP clients/listeners/telemetry, **0** `shell=True` calls (only docstring comments stating `"Never uses shell=True"`).
- **Installer Script Review (`PASS`):**
  - `PrivilegesRequired=lowest`, `allowed_origins` pinned to `chrome-extension://eigojejgianmfgapcgpjjjdihmpomjia/`, `HKCU`-only registration, `InstallCompleted` + `DeinitializeSetup()` rollback, async `stderr` draining in `verify_agent.ps1`, and `Quarantine\` excluded from `[UninstallDelete]` and `/VERYSILENT` uninstalls.

---

## 4. Isolated Runtime Verification (`defender_agent.exe` Only)

Executed `dist\defender_agent\defender_agent.exe` with `CREATE_NO_WINDOW` and disposable `%TEMP%` `LOCALAPPDATA`:

| Check | Result | Observed Output |
| :--- | :--- | :--- |
| Process startup & `CREATE_NO_WINDOW` | **PASS** | Clean start & exit, no console window |
| `PING` (4-byte `=I` framed) | **PASS** | `pong: true` |
| `GET_AGENT_STATUS` | **PASS** | `status: "READY"` |
| `GET_DEFENDER_STATUS` | **PASS** | `status: "OPERATIONAL"` |
| Harmless PDF `SCAN_REQUEST` | **PASS** | `verdict: "CLEAN"`, exact SHA-256 |
| Malformed JSON (`{bad`) | **PASS** | `errorCode: "INVALID_JSON"`, `rc: 0` |
| Oversized message (`100000` bytes) | **PASS** | `errorCode: "MESSAGE_TOO_LARGE"`, `rc: 1` |
| Empty input (EOF) | **PASS** | `rc: 0`, `0` frames |
| Truncated frame | **PASS** | `errorCode: "TRUNCATED_MESSAGE"`, `rc: 1` |
| `stdout` / `stderr` separation | **PASS** | `stdout` = framed JSON only; `stderr` = diagnostic logs |

---

## 5. Cross-Check Against Previous Evidence

- **Consistent (`PASS`):** `dist\defender_agent\defender_agent.exe` (`2,326,733` bytes) matches the Step 2 build output. Previous Step 2 checks (`69 passed, 1 skipped` Python tests, `103 passed` Node.js tests, AES-256-GCM + DPAPI round-trip in frozen `.exe`) were **not** re-run in Step 4A (except the fresh Step 4A isolated runtime checks above).
- **Installer Execution:** **NOT TESTED** in Step 4A by rule (reserved for isolated Windows 11 VM testing).

---

## 6. Confirmed Issues, Informational Notes & Remaining Risks

- **Confirmed Security Defects:** **None.**
- **Informational / Accepted Limitations:**
  1. Both EXEs are `NotSigned` (`Authenticode: NotSigned`), which will trigger Windows SmartScreen warnings until signed with a paid Authenticode certificate.
  2. `defender_agent.exe` has empty PE `VersionInfo` metadata (cosmetic; does not affect Native Messaging).
  3. Live installer execution, upgrade, rollback, and uninstall remain **NOT TESTED** until the approved isolated Windows 11 VM step.
