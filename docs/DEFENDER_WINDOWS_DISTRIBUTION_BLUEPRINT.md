# DEFENDER — Windows Distribution & Microsoft Defender Integration Blueprint

**Document Type:** Master Architecture & Distribution Blueprint (Refined — Blueprint Only, No Code Modified)  
**Target Platform:** Windows 11 (x64/ARM64) + Google Chrome (Desktop, Manifest V3)  
**Extension ID:** `eigojejgianmfgapcgpjjjdihmpomjia` (preserved)  
**Companion Specifications:**
- [MICROSOFT_DEFENDER_INTEGRATION_DESIGN.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/MICROSOFT_DEFENDER_INTEGRATION_DESIGN.md)
- [WINDOWS_INSTALLER_SECURITY_DESIGN.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/WINDOWS_INSTALLER_SECURITY_DESIGN.md)
- [DISTRIBUTION_AND_RELEASE_STRATEGY.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/DISTRIBUTION_AND_RELEASE_STRATEGY.md)
- [WINDOWS_DISTRIBUTION_TEST_PLAN.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/WINDOWS_DISTRIBUTION_TEST_PLAN.md)

---

## 1. Executive Summary

DEFENDER is a free, privacy-first Windows 11 browser security platform combining a Chrome Manifest V3 extension with a local Python Native Messaging agent. To ship DEFENDER to ordinary non-technical Windows 11 users without requiring manual Python installation or third-party antivirus setup:
- **Microsoft Defender Antivirus** becomes the **PRIMARY** local antivirus engine (using built-in `MpCmdRun.exe` and read-only `MSFT_MpComputerStatus` / `WinDefend` status checks).
- **DEFENDER Local Intelligence & SHA-256** serves as the **SECONDARY** behavioral/static layer (URL phishing engine, magic-byte/script/archive heuristics, streaming SHA-256).
- **ClamAV** remains an **OPTIONAL** user-installed secondary engine (never bundled due to GPLv2 obligations, never required).
- **Encrypted Quarantine** (AES-256-GCM + Windows DPAPI + `O_CREAT | O_EXCL` atomic restore) remains unchanged and is strictly preserved across upgrades and uninstallations.
- **Per-User Windows 11 Installer** packages the Python agent (`PyInstaller` -> `defender_agent.exe`) and installs into `%LOCALAPPDATA%\DEFENDER\` via `Inno Setup` with `HKCU` Native Messaging registration and zero UAC elevation required by default.

---

## 2. Existing Architecture Audit (Verified Against Source)

| Component | Verified Source State | Reusable | Gaps Identified |
| :--- | :--- | :--- | :--- |
| **Extension Manifest** | `extension/manifest.json` MV3; permissions: `storage`, `contextMenus`, `nativeMessaging`, `downloads`, `notifications`; strict CSP | Yes | Unpacked only; needs CWS / fixed-ID distribution path |
| **Native Messaging Protocol** | `agent/defender_agent/protocol.py` (4-byte `=I` header, `64 KB` input cap, `1 MB` output cap, strict UTF-8 & JSON object check) | Yes | No changes needed to framing; packaged `.exe` replaces `.bat` |
| **Host Launcher & Registration** | `agent/native_host/defender_host.bat` runs `python -u -m defender_agent.main`; `install_host.ps1` writes `HKCU\...\com.defender.native_host` | Pattern reused | Relies on system `python` + `cryptography`; unsuitable for ordinary users |
| **AV Coordinator** | `agent/defender_agent/av_coordinator.py` currently invokes `clamav_scanner.py` and accepts an optional `defender_result` dict | Needs priority update | No live `microsoft_defender_scanner.py`; `AV_UNAVAILABLE` Defender currently allows `CLEAN` |
| **Encrypted Quarantine** | `quarantine.py`, `vault_crypto.py`, `dpapi.py` (AES-256-GCM 64 KB streaming, DPAPI key wrap, `O_CREAT \| O_EXCL` restore, crash journal) | Yes | Installer/uninstaller must never wipe `%LOCALAPPDATA%\DEFENDER\Quarantine` |

---

## 3. Proposed Architecture

```mermaid
flowchart TD
    U["Ordinary Windows 11 User"] -->|"1. Runs DEFENDER-Setup.exe (Per-User, HKCU)"| INST["%LOCALAPPDATA%\\DEFENDER\\"]
    INST --> BIN["bin\\defender_agent.exe (PyInstaller)"]
    INST --> HOST["native_host\\defender_native_host.json"]
    INST --> VAULT["Quarantine\\ (AES-256-GCM + DPAPI, Preserved on Uninstall)"]

    CH["Chrome MV3 Extension (eigojejgianmfgapcgpjjjdihmpomjia)"] <-->|"stdio 4-byte framed JSON"| BIN
    BIN --> VAL["validate_download_file() + TOCTOU + evaluate_scan_policy()"]
    VAL -->|"Verified Media"| SKIP["SKIPPED_BY_POLICY"]
    VAL -->|"Sensitive / Unknown / Disguised"| PIPE["SHA-256 + inspect_file_static()"]
    PIPE --> DEF["PRIMARY: microsoft_defender_scanner.py (MpCmdRun.exe)"]
    PIPE --> CLAM["OPTIONAL: clamav_scanner.py (clamdscan / clamscan)"]
    DEF --> COORD["av_coordinator.py (Decision Matrix)"]
    CLAM --> COORD
    COORD --> VERDICT["CLEAN | SUSPICIOUS | MALICIOUS | UNKNOWN | SCAN_FAILED"]
```

---

## 4. Microsoft Defender Integration Summary

Detailed specification in [MICROSOFT_DEFENDER_INTEGRATION_DESIGN.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/MICROSOFT_DEFENDER_INTEGRATION_DESIGN.md):
- **Discovery:** Strictly `%ProgramData%\Microsoft\Windows Defender\Platform\<latest>\MpCmdRun.exe` or `%ProgramFiles%\Windows Defender\MpCmdRun.exe` (no `PATH` search, no UNC `\\`, no symlinks/reparse points).
- **Status States:** `OPERATIONAL`, `REALTIME_DISABLED`, `PASSIVE_MODE`, `UNAVAILABLE`, `SIGNATURE_OUTDATED`, `SCAN_FAILED` (via read-only `WinDefend` service + `MSFT_MpComputerStatus` / `Get-MpComputerStatus` properties `AMRunningMode`, `RealTimeProtectionEnabled`, `AntivirusEnabled`, `AntivirusSignatureLastUpdated`).
- **Scanning:** `[mpcmdrun_exe, "-Scan", "-ScanType", "3", "-File", str(canonical_path), "-DisableRemediation"]` with `shell=False`, `30s` timeout, `MAX_DEFENDER_FILE_BYTES = 250 MB`, bounded semaphore (`2`), and `encoding="utf-8", errors="replace"`.

---

## 5. Antivirus Verdict Matrix (`av_coordinator.py`)

| Static / Policy | Microsoft Defender (Primary) | ClamAV (Optional) | Final Verdict | Explanation |
| :--- | :--- | :--- | :--- | :--- |
| `SKIPPED_BY_POLICY` | Not invoked | Not invoked | **`SKIPPED_BY_POLICY`** | Ordinary media skipped by policy; never `CLEAN` |
| Any | `AV_INFECTED` | Any | **`MALICIOUS`** | Primary AV detection; never downgraded |
| Any | Any | `AV_INFECTED` | **`MALICIOUS`** | Secondary AV detection; never downgraded |
| `SUSPICIOUS` | `AV_CLEAN` / `AV_UNAVAILABLE` | `AV_CLEAN` / `AV_UNAVAILABLE` | **`SUSPICIOUS`** | Static disguise/persistence still flagged |
| `CLEAN` / `UNKNOWN` | `AV_ERROR` (timeout / locked) | Any (non-infected) | **`SCAN_FAILED`** | Primary scanner failure never becomes `CLEAN` |
| `CLEAN` / `UNKNOWN` | Any (non-infected) | `AV_ERROR` (when enabled) | **`SCAN_FAILED`** | Enabled secondary failure never becomes `CLEAN` |
| `CLEAN` | `AV_UNAVAILABLE` (or `PASSIVE_MODE` / `REALTIME_DISABLED` w/o scan) | `AV_UNAVAILABLE` / `AV_DISABLED` | **`UNKNOWN`** | No active AV verified the file; never claim AV-verified `CLEAN` |
| `UNKNOWN` | `AV_CLEAN` | `AV_CLEAN` / `AV_UNAVAILABLE` | **`UNKNOWN`** | Unsupported binary format stays `UNKNOWN` |
| `CLEAN` | `AV_CLEAN` | `AV_CLEAN` / `AV_UNAVAILABLE` / `AV_DISABLED` | **`CLEAN`** | Primary AV + static checks passed |

### Sample Verdict Payload
```json
{
  "downloadId": 42,
  "filename": "report.pdf",
  "verdict": "CLEAN",
  "scanState": "SCAN_RESULT_AVAILABLE",
  "sha256": "e3b0c442...",
  "avEngines": {
    "microsoftDefender": { "status": "AV_CLEAN", "runningMode": "Normal", "realtimeEnabled": true },
    "clamav": { "status": "AV_UNAVAILABLE", "mode": null }
  },
  "explanation": "Microsoft Defender and local static checks found no threats. No scanner guarantees 100% safety."
}
```

---

## 6. Native Messaging Security (Packaged EXE Considerations)

- **Preserved Controls:** 4-byte `=I` binary framing, `64 KB` incoming / `1 MB` outgoing bounds, strict per-operation field allowlists, `allowed_origins` pinned to `chrome-extension://eigojejgianmfgapcgpjjjdihmpomjia/` (no wildcards).
- **Packaged `.exe` Security Shift:** Replacing `defender_host.bat` + `python.exe` with `defender_agent.exe` eliminates `cmd.exe` batch wrapper risks and `PYTHONPATH` hijacking, provided `defender_agent.exe` is installed inside per-user `%LOCALAPPDATA%\DEFENDER\bin\` with no `Everyone` write ACLs and validated by SHA-256 on upgrade.

---

## 7. Windows Installer & 8. Quarantine Preservation

Detailed specification in [WINDOWS_INSTALLER_SECURITY_DESIGN.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/WINDOWS_INSTALLER_SECURITY_DESIGN.md):
- **Single-Installer Flow:** PyInstaller bundles Python 3.14 + `cryptography` into `defender_agent.exe`; Inno Setup installs per-user (`PrivilegesRequired=lowest`) into `%LOCALAPPDATA%\DEFENDER\`, writes `defender_native_host.json`, registers `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.defender.native_host`, checks Chrome & Defender status, and runs a post-install `PING` + `GET_AGENT_STATUS` self-test.
- **Quarantine Preservation Guarantee:** Upgrades and standard uninstallation **never** delete `%LOCALAPPDATA%\DEFENDER\Quarantine` (`quarantine_index.dpapi` + `vault\*.quarantined`). Removal of quarantine data requires an explicit, separate opt-in warning checkbox during uninstall.

---

## 9. Privacy & Threat Model Summary

- **Privacy:** Local-first; zero file/hash/URL uploads to DEFENDER servers. Discloses transparently that Microsoft Defender's own `MAPS` / cloud-delivered protection depends on the user's Windows Security settings, which DEFENDER never alters.
- **Key Threats Mitigated:** Path traversal & UNC paths, symlinks/junctions (`FILE_ATTRIBUTE_REPARSE_POINT`), TOCTOU file replacement, restore overwrite race (`O_CREAT | O_EXCL` + `.restore_<id>.lock`), command injection (`shell=False`), tampered quarantine ciphertext/keys (AES-256-GCM + DPAPI), and log token leakage.

---

## 10. Distribution Strategy Summary

Detailed comparison in [DISTRIBUTION_AND_RELEASE_STRATEGY.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/DISTRIBUTION_AND_RELEASE_STRATEGY.md):
- **Recommended Free Initial Release:** GitHub Releases (`DEFENDER-Setup.exe` + published `SHA256SUMS.txt`) + unpacked/CRX Chrome extension (or CWS once `$5.00 USD` fee is paid), transparently documenting SmartScreen warnings for unsigned binaries.
- **Recommended Future Production Release:** Chrome Web Store (`$5.00 USD` one-time fee, permanent extension ID) + Authenticode-signed `defender_agent.exe` & `DEFENDER-Setup.exe` (paid OV/EV certificate + RFC 3161 timestamping; note that per Microsoft Learn, EV no longer grants an instant SmartScreen bypass and builds reputation over time).

---

## 11. Testing & Acceptance Criteria

Detailed plan in [WINDOWS_DISTRIBUTION_TEST_PLAN.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/WINDOWS_DISTRIBUTION_TEST_PLAN.md):
- Separates **Already Passed** (`64` Python tests, `103` Node.js tests, Chrome `159.0.8154.113` Phase 3.5/3.6 E2E), **Automated Mocked**, **Real Windows + Defender**, **Optional ClamAV**, and **Not Yet Performed** (installer/upgrade/uninstall & live `MpCmdRun.exe` EICAR).

---

## 12. Implementation Roadmap

1. **Phase 4.1 — Microsoft Defender Adapter & Coordinator Update:** `microsoft_defender_scanner.py`, `av_coordinator.py` primary/secondary/optional matrix, `GET_DEFENDER_STATUS`, unit tests.
2. **Phase 4.2 — Defender & Antivirus UX:** Settings status card (6 Defender states + ClamAV status), `en`/`hi`/`te` translations, Node.js tests.
3. **Phase 4.3 — PyInstaller Packaging & Inno Setup Installer:** `defender_agent.exe` build script, per-user Inno Setup `.iss`, quarantine-safe uninstaller, post-install `PING` check.
4. **Phase 4.4 — Real Windows 11 Integration & Security Audit:** Live `MpCmdRun.exe` + EICAR test, installer/upgrade/uninstall tests, Chrome E2E, final audit report.

---

## 13. Known Limitations

- Unsigned Windows binaries/installers trigger Windows SmartScreen warnings until signed and reputation is built.
- Chrome Web Store publishing requires a `$5.00 USD` one-time fee; Authenticode certificates require paid CA issuance.
- On systems where Microsoft Defender is disabled or in passive mode without ClamAV, DEFENDER cannot provide AV signature scanning and reports `UNKNOWN` / degraded protection.

---

## 14. Open Decisions Requiring Approval

1. **Unsigned vs. Signed Initial Release:** Confirm starting with free unsigned GitHub Releases + `SHA256SUMS.txt` (with SmartScreen guidance) before investing in an Authenticode certificate.
2. **Chrome Web Store `$5.00 USD` Registration:** Confirm when to register a CWS developer account to obtain a permanent store-hosted extension ID.
3. **Uninstaller Quarantine Prompt:** Confirm default behavior = preserve `%LOCALAPPDATA%\DEFENDER\Quarantine` on uninstall unless the user explicitly checks an opt-in removal box.
