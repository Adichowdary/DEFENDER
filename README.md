# DEFENDER

A privacy-first Windows 11 browser security platform combining a Chrome Manifest V3 extension with a local Python Native Messaging agent, Microsoft Defender integration, optional ClamAV support, and AES-256-GCM + Windows DPAPI encrypted quarantine.

> **Important Security Notice:** DEFENDER is a local heuristic and integration layer. It does **not** replace full antivirus software and cannot guarantee 100% malware detection or website safety.

## Capabilities Status

### Implemented & Automated-Test Verified
- **Chrome MV3 Extension (`extension/`):**
  - Local URL validation and explainable risk scoring (`LOW CONCERN`, `MEDIUM CONCERN`, `HIGH CONCERN`) with Public Suffix List-aware domain extraction, Punycode/confusable checks, brand impersonation rules, and encoded-keyword detection.
  - Right-click **"Check this link with DEFENDER"** context menu and incident-response guidance (including India's `1930` helpline and `https://cybercrime.gov.in/`).
  - Offline multilingual UI in **English (`en`)**, **Hindi (`hi`)**, and **Telugu (`te`)**.
  - Universal download monitoring (`chrome.downloads`) with a single persistent notification per download (`defender-dl-<id>`).
- **Local Python Native Messaging Agent (`agent/`):**
  - Communicates over Chrome `stdio` using 4-byte length-prefixed UTF-8 JSON (`com.defender.native_host`), strictly allowlisted to `chrome-extension://eigojejgianmfgapcgpjjjdihmpomjia/` with no wildcards.
  - Streaming SHA-256 hashing (`512 MB` cap), magic-byte inspection, category filtering (`SKIPPED_BY_POLICY` for ordinary media), and ZIP metadata inspection.
  - **Microsoft Defender (Primary AV Engine):** Invokes `MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation` (`250 MB` cap) and queries `Get-MpComputerStatus` read-only. Never marks failed or outdated-signature scans as `CLEAN`.
  - **ClamAV (Optional Secondary Engine):** Supports `clamscan` / `clamdscan` when installed locally; never required.
  - **Encrypted Quarantine (`%LOCALAPPDATA%\DEFENDER\Quarantine`):** Per-file random AES-256-GCM content encryption with Windows DPAPI-protected keys and metadata, crash-recovery journaling, and explicit user-confirmed restore/delete.

### Partially Verified (In Progress)
- **Windows Per-User Installer (`installer/`):** Inno Setup (`PrivilegesRequired=lowest`) installing to `%LOCALAPPDATA%\DEFENDER\` with `bin_bak` rollback staging, `HKCU` Native Messaging registration, and quarantine preservation across upgrades and uninstalls.
  - Standalone `defender_agent.exe` isolated runtime checks and VM Native Messaging `PING` / `GET_AGENT_STATUS` have been verified in Windows 10 VM testing; full end-to-end installer upgrade, rollback, quarantine round-trip, and silent-uninstall acceptance tests are in progress.

### Planned
- Complete isolated Windows 10/11 VM installer acceptance testing.
- Deterministic extension identity (pinned public `"key"` for pre-release testing; Chrome Web Store publication later).
- Signed/checksummed GitHub Releases.

## Prerequisites & Development Setup

- **OS:** Windows 11 (64-bit; core extension/agent also tested on Windows 10 x64)
- **Browser:** Google Chrome
- **Node.js:** Built-in test runner (`node --test`) — zero npm dependencies required
- **Python:** Python 3.11+ (tested on 3.14.3) with `pip install -r agent/requirements.txt` (`cryptography>=41.0.0`)

### Running Automated Tests
```powershell
# Chrome extension, URL intelligence, i18n, and download monitoring tests
node --test tests/*.test.js

# Python Native Messaging agent, Defender/ClamAV coordination, and quarantine tests
$env:PYTHONPATH = "agent"
python -m unittest discover -s agent/tests -v
```

### Loading the Unpacked Extension (Development)
1. Open `chrome://extensions/` and enable **Developer mode**.
2. Click **Load unpacked** and select `extension/`.
3. For local Native Messaging development without the installer, run `agent/native_host/install_host.ps1` (sets the local `defender_host.bat` path and registers `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.defender.native_host`).

## Privacy & Local Processing

- Zero mandatory paid APIs, cloud scanning, or telemetry.
- Scanned URLs and downloaded files are never uploaded externally.
- Local scan history stays in `chrome.storage.local`; quarantine data stays in `%LOCALAPPDATA%\DEFENDER\Quarantine`.

## Current Limitations

- Generated executables (`DEFENDER-Setup-1.0.0.exe`, `defender_agent.exe`) are currently **unsigned** (Windows SmartScreen warnings apply until Authenticode-signed).
- Unpacked extension ID `eigojejgianmfgapcgpjjjdihmpomjia` is path-dependent until a pinned `"key"` or Chrome Web Store ID is adopted.
- Native Windows 11 VM end-to-end installer validation is pending.

## Roadmap

1. Complete isolated Windows 10/11 VM installer acceptance testing (scan, quarantine, restore, upgrade, rollback, uninstall).
2. Adopt deterministic Chrome extension identity.
3. Publish verified GitHub Releases with SHA-256 checksum manifests.
