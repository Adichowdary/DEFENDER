# Windows 11 Installer & Packaging Security Design

**Parent Blueprint:** [DEFENDER_WINDOWS_DISTRIBUTION_BLUEPRINT.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/DEFENDER_WINDOWS_DISTRIBUTION_BLUEPRINT.md)

---

## 1. Per-User Installation Layout (`%LOCALAPPDATA%\DEFENDER\`)

Built with **PyInstaller** (`defender_agent.exe`) + **Inno Setup** (`PrivilegesRequired=lowest`, zero UAC elevation required):

```text
%LOCALAPPDATA%\DEFENDER\
  bin\
    defender_agent.exe           # Standalone PyInstaller binary (Python 3.14 + cryptography)
  native_host\
    defender_native_host.json    # Points directly to bin\defender_agent.exe
  Quarantine\                    # Preserved across upgrades & standard uninstall
    vault\
    staging\
    quarantine_index.dpapi
  logs\
    defender_agent.log
  config.json                    # Optional user preferences
```

---

## 2. Registry & Extension Allowlisting

- **Registry Key (Per-User HKCU only):**
  `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.defender.native_host` -> `%LOCALAPPDATA%\DEFENDER\native_host\defender_native_host.json`
- **Host Manifest:**
  - `"path"`: exact absolute path to `%LOCALAPPDATA%\DEFENDER\bin\defender_agent.exe` (no `.bat`, no `cmd.exe`).
  - `"allowed_origins"`: `["chrome-extension://eigojejgianmfgapcgpjjjdihmpomjia/"]` (exact ID, no wildcards).
- **Never** modifies `HKLM`, Windows Defender policies, or unrelated registry entries.

---

## 3. Failure Handling, Upgrade & Quarantine-Safe Uninstall

| Scenario | Recovery / Safeguard |
| :--- | :--- |
| **Interrupted Install / Incomplete Upgrade** | Inno Setup stages new `defender_agent.exe`, backs up previous `defender_agent.exe.bak`, and rolls back if post-install `PING` fails. |
| **Corrupted `config.json`** | Agent falls back to safe defaults without crashing. |
| **Defender Unavailable** | Installer reports Defender status clearly (does not block install or alter Windows Security). |
| **Standard Uninstall** | Removes `bin\`, `native_host\`, and `HKCU\...\com.defender.native_host`. **Preserves `%LOCALAPPDATA%\DEFENDER\Quarantine`** unless user explicitly checks an opt-in warning to delete quarantined files. |
