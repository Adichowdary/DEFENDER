# DEFENDER — Phase 4.2 Windows Installer Blueprint

**Document Type:** Blueprint Only (No application code, binaries, or registry entries modified)  
**Target Platform:** Windows 11 (64-bit) + Google Chrome (Desktop)  
**Extension ID:** `eigojejgianmfgapcgpjjjdihmpomjia` (preserved)

---

## 1. Existing Implementation Audit

Verified directly against current source files:
- **Agent Entrypoint:** `agent/defender_agent/main.py` (`main()` sets Windows binary stdio via `msvcrt.setmode` and runs `run_loop(sys.stdin.buffer, sys.stdout.buffer)`).
- **Constants (`agent/defender_agent/config.py`):** `HOST_NAME = "com.defender.native_host"`, `ALLOWED_EXTENSION_ID = "eigojejgianmfgapcgpjjjdihmpomjia"`, `get_quarantine_dir()` -> `%LOCALAPPDATA%\DEFENDER\Quarantine`, `get_log_dir()` -> `%LOCALAPPDATA%\DEFENDER\logs`.
- **Dependencies:** Python `3.14.3` standard library + `cryptography>=41.0.0` (`50.0.1` installed; `agent/requirements.txt`).
- **AV Engines:** `microsoft_defender_scanner.py` (Primary, Phase 4.1) + `clamav_scanner.py` (Optional, Phase 3.6) coordinated by `av_coordinator.py`.
- **Quarantine:** `quarantine.py` + `vault_crypto.py` (AES-256-GCM) + `dpapi.py` (Windows DPAPI) with `O_CREAT | O_EXCL` atomic restore and `quarantine_journal.json`.
- **Current Host Registration:** `agent/native_host/defender_host.bat` invokes system `python -u -m defender_agent.main`; `install_host.ps1` registers `HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.defender.native_host`.

---

## 2. PyInstaller Packaging Architecture (`--onedir` vs `--onefile`)

| Criteria | `--onedir` (Recommended) | `--onefile` |
| :--- | :--- | :--- |
| **Native Messaging Startup Latency** | **Instant (~30–80 ms):** Chrome spawns `bin\defender_agent.exe` directly in-place. | **Slow (~1–3 s per launch):** Must unpack Python + `cryptography` DLLs into `%TEMP%\_MEI*` on every invocation. |
| **AV / SmartScreen False Positives** | Lower; standard directory layout with explicit DLLs. | Higher; self-extracting `%TEMP%` stubs frequently trigger heuristic alerts. |
| **`%TEMP%` Exhaustion / Leftovers** | **None:** Zero temporary extraction on runtime. | Leaves orphaned `_MEI*` folders on abrupt Chrome shutdown. |
| **Upgrade & Rollback** | Inno Setup swaps `bin\` atomically; easy `.bak` rollback. | Single `.exe` swap, but runtime still unpacks to `%TEMP%`. |

**Decision (Updated):**
- **Frozen Entrypoint (`HIGH-1`):** Create a thin top-level launcher `agent/run_agent.py` (`from defender_agent.main import main; raise SystemExit(main())`) as the PyInstaller entry script so `defender_agent`'s package-relative imports (`from .av_coordinator import ...`) remain untouched and functional.
- **Console Subsystem (`HIGH-2`):** Package `agent/run_agent.py` using **PyInstaller `--onedir` (standard console subsystem; do NOT use `--noconsole`)** targeting Windows 11 x64. On Windows, `--noconsole` sets `sys.stderr = None` and detaches stdio handles, whereas Chrome's Native Messaging launcher automatically passes `CREATE_NO_WINDOW` with hidden `stdin`/`stdout`/`stderr` pipes so `msvcrt.setmode` and `StreamHandler(sys.stderr)` work with zero visible console window.
- **Frozen Crypto & DPAPI Verification (`MEDIUM-1`):** Bundling `cryptography>=41.0.0` (`50.0.1`) uses Rust/`abi3` `.pyd` binaries; post-build verification must run a frozen `vault_crypto` AES-256-GCM + Windows DPAPI round-trip test in addition to `PING`.

---

## 3. Inno Setup Per-User Installer Design & Directory Layout

- **Privileges:** `PrivilegesRequired=lowest` (per-user install, no UAC prompt).
- **Target Root:** `{localappdata}\DEFENDER` (`%LOCALAPPDATA%\DEFENDER\`).

```text
%LOCALAPPDATA%\DEFENDER\
  bin\
    defender_agent.exe           # PyInstaller --onedir entrypoint
    _internal\                   # Bundled Python 3.14 + cryptography runtime
  native_host\
    defender_native_host.json    # Generated with exact bin\defender_agent.exe path
  Quarantine\                    # UNTOUCHED by installer, upgrade, and standard uninstall
    vault\
    staging\
    quarantine_index.dpapi
  logs\
    defender_agent.log
  config.json                    # Created only if absent (never overwritten on upgrade)
```

### Installer Flow
1. **Pre-Checks:** Verify Windows 10/11 x64; detect Chrome installation (`HKCU`/`HKLM` App Paths); warn (do not block) if Chrome is not yet installed.
2. **Process Check, Backup & Stage (`HIGH-3`, `MEDIUM-2`):**
   - Do **not** rely solely on `CloseApplications=yes` (which cannot stop headless stdio `defender_agent.exe`).
   - In Inno Setup `[Code]`, check whether `defender_agent.exe` is running; wait up to `5s` for in-flight scans to exit cleanly, and if still running, prompt the user to close Chrome (or abort cleanly without overwriting locked binaries).
   - Back up existing `bin\` to `bin_bak\` and back up the previous `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.defender.native_host` `(default)` value in memory/temp state before writing.
3. **Generate Native Host Manifest:** Write `native_host\defender_native_host.json` (UTF-8 without BOM) with `"path": "<escaped %LOCALAPPDATA%\\DEFENDER\\bin\\defender_agent.exe>"` and `"allowed_origins": ["chrome-extension://eigojejgianmfgapcgpjjjdihmpomjia/"]`.
4. **HKCU Registration:** Write only `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.defender.native_host` -> `native_host\defender_native_host.json`.
5. **Post-Install Verification (`MEDIUM-1`, `MEDIUM-2`):**
   - Run `defender_agent.exe` with 4-byte framed `PING` + `GET_DEFENDER_STATUS` + frozen `cryptography`/DPAPI smoke check.
   - If verification fails, **roll back** by restoring `bin_bak\` -> `bin\` and restoring the previous `HKCU` `(default)` registry value (or removing the key only if none existed previously), then display a clear error dialog with log path.
6. **Completion Wizard:** Display Microsoft Defender status (`OPERATIONAL` / `REALTIME_DISABLED` / `PASSIVE_MODE` / `UNAVAILABLE`) and instructions to install/pin the Chrome extension.

---

## 4. Chrome Integration & Extension ID Policy

- **Development / Current Production ID:** `chrome-extension://eigojejgianmfgapcgpjjjdihmpomjia/` (matches `config.py` `ALLOWED_EXTENSION_ID`).
- **Chrome Web Store ID Transition:** When published to CWS, Google assigns a permanent store ID (unless the same private key is used). The installer manifest generator will update `allowed_origins` to the published CWS ID at release time—never using wildcards (`*`).
- **Registry Isolation:** Writes only to `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.defender.native_host`; never modifies `HKLM`, browser policies, or other extensions' hosts.

---

## 5. Quarantine Protection & 6. Upgrade / Rollback

- **Quarantine Preservation:** `%LOCALAPPDATA%\DEFENDER\Quarantine\` is **never** listed in Inno Setup `[Files]` or `[UninstallDelete]` automatic cleanup. Upgrades, rollbacks, and ordinary uninstalls leave `Quarantine\` (`vault\`, `quarantine_index.dpapi`, `quarantine_journal.json`) 100% intact.
- **Version Detection & Upgrade:** Inno Setup reads `AppId` / `DisplayVersion` from `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\{DEFENDER-APP-ID}_is1`, preserves `config.json` (`onlyifdoesntexist`), and rolls back `bin\` if post-install `PING` fails.

---

## 7. Uninstallation

- **Ordinary & Silent (`/SILENT`, `/VERYSILENT`) Uninstall (`MEDIUM-3`):**
  - Removes `bin\`, `native_host\`, and `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.defender.native_host`.
  - **Strictly preserves** `%LOCALAPPDATA%\DEFENDER\Quarantine\` (`quarantine_index.dpapi`, `vault\*.quarantined`, `quarantine_journal.json`), `logs\`, and `config.json`—never included in `[UninstallDelete]`.
  - `/SILENT` and `/VERYSILENT` uninstalls **never** prompt for or delete `Quarantine\`.
  - Never modifies Windows Defender settings or unrelated user files.
- **Interactive Optional Cleanup:** Only in interactive GUI uninstall (`not UninstallSilent`) may an unchecked-by-default prompt ask if the user explicitly wants to delete quarantined files (with a clear permanent-deletion warning).

---

## 8. Security Threat Model

| Threat | Mitigation | Planned Verification |
| :--- | :--- | :--- |
| **Installer Tampering** | Publish `SHA256SUMS.txt` alongside GitHub Releases; future Authenticode signing | Verify installer SHA-256 pre-run |
| **Executable Replacement / Hijacking** | Per-user `%LOCALAPPDATA%\DEFENDER\bin\` (no `Everyone` write ACL); reject symlinks/reparse points | Inspect `icacls` on `bin\` |
| **Registry Hijacking** | `HKCU` exact key only; manifest validated on install & rollback | Verify `HKCU` key after install/uninstall |
| **Path Traversal / Symlink / Junction** | Existing `validate_download_file()` + `FILE_ATTRIBUTE_REPARSE_POINT` checks preserved | Existing Python tests + NTFS junction check |
| **Privilege Escalation** | `PrivilegesRequired=lowest`; zero Windows services; zero UAC elevation | Verify non-admin standard user install |
| **Malicious Updates / Rollback** | Backup `bin\` + post-install `PING` gate + atomic restore on failure | Simulated failed `PING` rollback test |
| **Quarantine Destruction** | Excluded from `[UninstallDelete]` and `/SILENT` uninstall | Upgrade + uninstall quarantine survival test |
| **Extension ID Mismatch** | Exact `eigojejgianmfgapcgpjjjdihmpomjia` allowlisted; `GET_AGENT_VERSION` handshake | Chrome Native Messaging E2E test |
| **Interrupted Installation** | Inno Setup transactional rollback + `PING` verification | Cancel mid-install & verify clean state |

---

## 9. Testing Strategy

- **Completed (Current Baseline):** `69` Python unit tests passed (`1` skipped elevated symlink), `103` Node.js tests passed, `MpCmdRun.exe` live harmless PDF scan passed, Chrome `159.0.8154.113` E2E passed.
- **Planned (Phase 4.2 Implementation):**
  1. Fresh per-user install on Windows 11 without Python installed.
  2. Existing installation detection & in-place upgrade preserving `config.json` and `Quarantine\`.
  3. Simulated post-install `PING` failure -> automatic rollback.
  4. Ordinary & `/SILENT` uninstall -> `bin\` & `HKCU` removed, `Quarantine\` preserved.
  5. Chrome extension -> `defender_agent.exe` Native Messaging roundtrip (`PING`, `GET_DEFENDER_STATUS`, `SCAN_REQUEST`).
  6. Missing Chrome warning, permission failure handling, corrupted manifest recovery.

---

## 10. Readiness Assessment

- **Codebase Readiness:** **READY** — `agent/defender_agent/main.py`, `microsoft_defender_scanner.py`, `av_coordinator.py`, and `quarantine.py` are complete and tested.
- **Build Toolchain Readiness (This Host):** **BLOCKED ON TOOLING** — Checked this host: `PyInstaller` is **not installed** (`False`) and `Inno Setup 6` (`ISCC.exe`) is **not installed** (`False`). Both are free and open-source (`pip install pyinstaller` + Inno Setup 6) and will need to be installed when you approve beginning Phase 4.2 implementation.

Waiting for your approval before starting **Phase 4.2 implementation**.
