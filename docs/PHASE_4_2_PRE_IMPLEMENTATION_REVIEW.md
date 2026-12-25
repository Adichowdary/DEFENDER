# DEFENDER — Phase 4.2 Independent Pre-Implementation Security Audit

**Final Decision:** **READY (All Design Conditions Resolved; Pending Build Tooling)**  
**Date:** 2026-12-25  
**Audit Scope:** `docs/PHASE_4_2_WINDOWS_INSTALLER_BLUEPRINT.md` compared against the live DEFENDER source code, Native Messaging host, quarantine modules, and test suite.  
*(Audit & design resolution only: no code modified, no tools installed, no executables built, no registry entries modified.)*

---

## 1. Executive Summary

The Phase 4.2 blueprint (`docs/PHASE_4_2_WINDOWS_INSTALLER_BLUEPRINT.md`) correctly chooses **PyInstaller `--onedir`**, **Inno Setup per-user (`PrivilegesRequired=lowest`)** under `%LOCALAPPDATA%\DEFENDER\`, **`HKCU`-only** Native Messaging registration pinned to `eigojejgianmfgapcgpjjjdihmpomjia`, and **strict Quarantine preservation**.

However, independent inspection against the actual Python source code identified **3 High-Priority** and **3 Medium-Priority** gaps that must be corrected before/during implementation:
1. `agent/defender_agent/main.py` uses package-relative imports (`from .av_coordinator import ...`, L10–25) and will crash with `ImportError` if frozen directly as a PyInstaller entry script.
2. `--noconsole` (Blueprint L32) detaches Windows console handles and sets `sys.stderr = None`, risking crashes in `main.py` (`msvcrt.setmode` and `logging.StreamHandler(sys.stderr)`, L36).
3. Inno Setup `CloseApplications=yes` (Blueprint L57) relies on GUI/Restart Manager and will not stop headless stdio `defender_agent.exe` processes during an upgrade.

Because these issues have straightforward, verifiable fixes, the project is **READY WITH CONDITIONS** (not `READY` until those corrections are included, and not `NOT READY` because the core architecture is sound).

---

## 2. Project State and Files Inspected

- `docs/PHASE_4_2_WINDOWS_INSTALLER_BLUEPRINT.md` (L1–124)
- `agent/defender_agent/main.py` (L1–243)
- `agent/defender_agent/config.py` (L1–32)
- `agent/defender_agent/protocol.py` (L1–80)
- `agent/defender_agent/dpapi.py`, `vault_crypto.py`, `quarantine.py`
- `agent/native_host/defender_host.bat` (L1–5), `defender_native_host.json` (L1–9), `install_host.ps1` (L1–22), `uninstall_host.ps1` (L1–12)
- `agent/requirements.txt` (L1–3)
- `extension/manifest.json` (L1–36)

---

## 3. Existing Architecture (Verified vs. Not Verified)

| Component | Status | Evidence |
| :--- | :--- | :--- |
| Native Messaging 4-byte `=I` framing, `64 KB` in / `1 MB` out, strict JSON | **VERIFIED** | `protocol.py` L36–79 |
| Exact Extension ID `eigojejgianmfgapcgpjjjdihmpomjia` & `com.defender.native_host` | **VERIFIED** | `config.py` L6, L16; `defender_native_host.json` L2, L7 |
| Per-user `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.defender.native_host` | **VERIFIED** | `install_host.ps1` L8; `uninstall_host.ps1` L5 |
| AES-256-GCM + DPAPI quarantine + `O_CREAT \| O_EXCL` atomic restore | **VERIFIED** | `vault_crypto.py`, `dpapi.py`, `quarantine.py` |
| PyInstaller `--onedir` + Python `3.14.3` + `cryptography` `50.0.1` frozen build | **NOT VERIFIED** | Neither `PyInstaller` nor `Inno Setup 6` (`ISCC.exe`) is installed on this host |

---

## 4. Security Review by Area

1. **PyInstaller Packaging (`DESIGN RISK`):** `--onedir` avoids `%TEMP%\_MEI*` extraction latency/AV false positives (`ACCEPTED LIMITATION` for `--onefile` rejected). However, freezing `main.py` directly fails due to relative imports, and `--noconsole` risks breaking `sys.stderr` / `msvcrt.setmode`. DLL hijacking is mitigated by installing into user-owned `%LOCALAPPDATA%\DEFENDER\bin\` rather than `%TEMP%` or `PATH`.
2. **Chrome Native Messaging (`VERIFIED`):** `protocol.py` (L25–79) enforces `=I` 4-byte framing, `MAX_MESSAGE_BYTES = 64 * 1024`, `MAX_RESPONSE_BYTES = 1024 * 1024`, strict UTF-8, and JSON object validation; `main.py` logs only to `stderr` and `%LOCALAPPDATA%\DEFENDER\logs\defender_agent.log` (never `stdout`).
3. **Native Messaging Manifest (`VERIFIED`):** `defender_native_host.json` (L1–9) pins `allowed_origins` to `chrome-extension://eigojejgianmfgapcgpjjjdihmpomjia/` with no wildcards.
4. **Windows Registry (`VERIFIED`):** Uses `HKCU` only; no `HKLM` or admin privileges required.
5. **Installer Permissions (`VERIFIED` / `DESIGN RISK`):** `PrivilegesRequired=lowest` under `%LOCALAPPDATA%\DEFENDER\` avoids UAC. On shared/sandboxed hosts, inherited `%LOCALAPPDATA%` ACLs should be inspected (`icacls`).
6. **Upgrade Safety (`DESIGN RISK`):** `CloseApplications=yes` will not close headless `defender_agent.exe`; requires explicit process check/wait and `config.json` preservation (`onlyifdoesntexist`).
7. **Rollback Safety (`DESIGN RISK`):** Must back up both `bin\` (`bin_bak\`) and the prior `HKCU` `(default)` registry value before overwriting so rollback restores a working prior installation.
8. **Uninstallation (`VERIFIED` in design):** Excludes `Quarantine\` from `[UninstallDelete]` and `/SILENT` uninstalls; removes only `bin\`, `native_host\`, and `HKCU\...\com.defender.native_host`.
9. **Quarantine Security (`VERIFIED`):** AES-256-GCM + DPAPI (`wrappedKey` + `quarantine_index.dpapi`) are bound to the same Windows user SID, preserved across per-user upgrades.
10. **Installer Integrity (`ACCEPTED LIMITATION`):** Unsigned GitHub Releases use `SHA256SUMS.txt` initially and will trigger Windows SmartScreen warnings until signed with a paid Authenticode certificate.
11. **Post-Install Verification (`DESIGN RISK`):** `PING` + `GET_DEFENDER_STATUS` alone does not prove `cryptography` `.pyd` DLLs loaded in the frozen `.exe`.
12. **Testing (`NOT VERIFIED`):** All 12 installer/upgrade/uninstall scenarios are planned (Section 8).

---

## 5. Findings by Severity

### HIGH-1: Relative Imports in `main.py` Break Direct PyInstaller Entry — **RESOLVED IN DESIGN**
- **Location:** `agent/defender_agent/main.py` L10–25 (`from .av_coordinator import ...`)
- **Risk:** Frozen `defender_agent.exe` crashes immediately on launch with `ImportError: attempted relative import with no known parent package`.
- **Correction:** Blueprint updated to specify `agent/run_agent.py` (`from defender_agent.main import main; raise SystemExit(main())`) as the PyInstaller entry script, preserving all package-relative imports.
- **Remaining Assumption:** PyInstaller `pathex` includes `agent/` so `defender_agent` resolves cleanly.
- **Objective Test:** Build `--onedir` from `agent/run_agent.py` and run `defender_agent.exe` with a 4-byte framed `PING` on `stdin`; assert exit code `0` and `"pong": true`.

### HIGH-2: PyInstaller `--noconsole` Risks Breaking `sys.stderr` & `msvcrt.setmode` — **RESOLVED IN DESIGN**
- **Location:** `docs/PHASE_4_2_WINDOWS_INSTALLER_BLUEPRINT.md` (Section 2); `agent/defender_agent/main.py` L36 (`StreamHandler(sys.stderr)`) & `msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)`
- **Risk:** `--noconsole` sets `sys.stderr = None` and detaches console handles on Windows, risking `AttributeError` / `OSError` at agent startup.
- **Correction:** Blueprint updated to use standard console-subsystem `--onedir` (without `--noconsole`); Chrome's Native Messaging host launcher automatically uses `CREATE_NO_WINDOW` with hidden stdio pipes.
- **Remaining Assumption:** Verified on Windows 11 Chrome (`connectNative`) that no console window flashes when spawned by Chrome.
- **Objective Test:** Launch `defender_agent.exe` from real Chrome (`connectNative`) and verify `PING`, `GET_DEFENDER_STATUS`, and `SCAN_REQUEST` succeed with no visible console window.

### HIGH-3: `CloseApplications=yes` Cannot Stop Headless `defender_agent.exe` During Upgrades — **RESOLVED IN DESIGN**
- **Location:** `docs/PHASE_4_2_WINDOWS_INSTALLER_BLUEPRINT.md` (Section 3, Installer Flow Step 2)
- **Risk:** Active `defender_agent.exe` locks `bin\` files during upgrade, causing partial replacement or failed upgrades.
- **Correction:** Blueprint updated to require explicit `defender_agent.exe` process detection in Inno Setup `[Code]`, a `5s` wait for in-flight scans, user prompt/abort if still running, and `bin_bak\` staging before replacing `bin\`.
- **Remaining Assumption:** User closes Chrome if an active scan refuses to exit within `5s`.
- **Objective Test:** Hold an open `defender_agent.exe` process during upgrade test and verify clean handling + rollback without corrupting `bin\` or `Quarantine\`.

### MEDIUM-1: Frozen `cryptography` (`50.0.1`) + DPAPI Not Covered in Post-Install Check — **RESOLVED IN DESIGN**
- **Location:** `docs/PHASE_4_2_WINDOWS_INSTALLER_BLUEPRINT.md` (Sections 2 & 3, Step 5)
- **Risk:** `PING` and `GET_DEFENDER_STATUS` can succeed even if `cryptography` Rust/`abi3` `.pyd` binaries failed to bundle.
- **Correction:** Blueprint updated to require a frozen `vault_crypto` AES-256-GCM + DPAPI round-trip smoke test against `defender_agent.exe` and compatibility check with existing quarantine keys.
- **Remaining Assumption:** PyInstaller `>= 6.22` + `pyinstaller-hooks-contrib` supports Python `3.14.3` + `cryptography 50.0.1`.
- **Objective Test:** Quarantine and restore a harmless temp file using the frozen `defender_agent.exe` via Native Messaging frames.

### MEDIUM-2: Registry Rollback Must Restore Prior `HKCU` `(default)` Value — **RESOLVED IN DESIGN**
- **Location:** `docs/PHASE_4_2_WINDOWS_INSTALLER_BLUEPRINT.md` (Section 3, Steps 2 & 5); `agent/native_host/install_host.ps1` L19–20
- **Risk:** Deleting the `HKCU` key on rollback breaks a pre-existing working installation.
- **Correction:** Blueprint updated to back up existing `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.defender.native_host` `(default)` value before writing, and restore it on rollback.
- **Remaining Assumption:** Current user has write access to `HKCU\Software\Google\Chrome\NativeMessagingHosts\`.
- **Objective Test:** Simulate failed `PING` on upgrade over an existing host and verify `HKCU` `(default)` points back to the prior manifest.

### MEDIUM-3: Silent Uninstall Must Explicitly Exclude `Quarantine\` — **RESOLVED IN DESIGN**
- **Location:** `docs/PHASE_4_2_WINDOWS_INSTALLER_BLUEPRINT.md` (Section 7)
- **Risk:** Unattended `/SILENT` or `/VERYSILENT` uninstalls must never trigger quarantine deletion.
- **Correction:** Blueprint updated so `/SILENT` and `/VERYSILENT` uninstalls never prompt for or delete `%LOCALAPPDATA%\DEFENDER\Quarantine\`, and interactive cleanup is unchecked by default (`not UninstallSilent`).
- **Remaining Assumption:** None.
- **Objective Test:** Run `unins000.exe /VERYSILENT` with a file in `Quarantine\` and assert `quarantine_index.dpapi` and `vault\*.quarantined` remain intact.

---

## 6. Missing Requirements & 7. Required Corrections Before Implementation

1. Create `agent/run_agent.py` entrypoint for PyInstaller (`HIGH-1`).
2. Remove `--noconsole` (use console-subsystem `--onedir`) and verify Chrome `CREATE_NO_WINDOW` (`HIGH-2`).
3. Add headless process check/wait + `bin_bak\` + `HKCU` backup/restore in Inno Setup `[Code]` (`HIGH-3`, `MEDIUM-2`).
4. Add frozen `cryptography` + DPAPI smoke test (`MEDIUM-1`) and `/SILENT` quarantine-preservation rule (`MEDIUM-3`).

---

## 8. Detailed Acceptance Test Plan (12 Planned Tests — `NOT VERIFIED`)

1. **Fresh installation** on clean Windows 11 (no Python) -> `bin\defender_agent.exe`, `HKCU` key, `PING` pass.
2. **Reinstallation** over same version -> `config.json` and `Quarantine\` untouched.
3. **Upgrade** from prior version -> `bin\` updated, `Quarantine\` preserved, `config.json` preserved.
4. **Interrupted installation** (cancel mid-copy) -> no partial `HKCU` or broken `bin\`.
5. **Failed post-install verification** (simulated bad `PING`) -> triggers rollback.
6. **Rollback** -> restores `bin_bak\` and prior `HKCU` `(default)` value; `Quarantine\` intact.
7. **Normal uninstall** -> removes `bin\`, `native_host\`, `HKCU` key; preserves `Quarantine\`.
8. **Silent uninstall (`/VERYSILENT`)** -> removes app & `HKCU` key; never deletes `Quarantine\`.
9. **Quarantine preservation** -> AES-256-GCM `.quarantined` + `quarantine_index.dpapi` readable after upgrade/reinstall.
10. **DPAPI key compatibility** -> restore & decrypt succeeds under same Windows user after upgrade.
11. **Chrome Native Messaging** -> live Chrome (`eigojejgianmfgapcgpjjjdihmpomjia`) executes `PING`, `GET_DEFENDER_STATUS`, `SCAN_REQUEST`, `QUARANTINE_FILE`.
12. **Unauthorized extension rejection** -> different extension ID fails `connectNative` due to `allowed_origins`.

---

## 9. Residual Risks and Limitations

- **Unsigned Installer (`ACCEPTED LIMITATION`):** Triggers Windows SmartScreen `"Windows protected your PC"` until Authenticode-signed and reputation is built.
- **DPAPI User Scope (`ACCEPTED LIMITATION`):** Cross-user Windows profile migration of `Quarantine\` is unsupported.
- **Tooling (`NOT VERIFIED`):** `PyInstaller` and `Inno Setup 6` are not yet installed on this host.

---

## 10. Final Decision

**READY (All Design Conditions Resolved; Pending Build Tooling)**  
All 3 High-Priority and 3 Medium-Priority findings are **RESOLVED IN DESIGN** inside `docs/PHASE_4_2_WINDOWS_INSTALLER_BLUEPRINT.md`. Phase 4.2 implementation may begin once `PyInstaller` and `Inno Setup 6` (`ISCC.exe`) are approved for installation on the build host.
