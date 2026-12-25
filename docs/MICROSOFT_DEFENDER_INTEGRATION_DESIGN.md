# Microsoft Defender Integration Design (`microsoft_defender_scanner.py`)

**Parent Blueprint:** [DEFENDER_WINDOWS_DISTRIBUTION_BLUEPRINT.md](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/docs/DEFENDER_WINDOWS_DISTRIBUTION_BLUEPRINT.md)

---

## 1. Trusted `MpCmdRun.exe` Discovery

1. **Platform Folder (Preferred):** Enumerate `%ProgramData%\Microsoft\Windows Defender\Platform\*` sorted by semantic version descending; select `<dir>\MpCmdRun.exe`.
2. **Inbox Fallback:** `%ProgramFiles%\Windows Defender\MpCmdRun.exe`.
3. **Validation:**
   - Reject UNC paths (`\\`, `//`), non-`.exe` files, and any symlink, junction, or `FILE_ATTRIBUTE_REPARSE_POINT` on the binary or its parent directory.
   - Never search `%PATH%` or accept `MpCmdRun.exe` paths from extension messages.

---

## 2. Read-Only Operational Status Detection

Query `WinDefend` service state and `MSFT_MpComputerStatus` (via read-only PowerShell `Get-MpComputerStatus` with `shell=False` or WMI `root\Microsoft\Windows\Defender`, `timeout=5s`):

| Condition | `AMRunningMode` | `RealTimeProtectionEnabled` | `WinDefend` Service | DEFENDER Status |
| :--- | :--- | :--- | :--- | :--- |
| Normal active protection | `Normal` | `True` | `Running` | **`OPERATIONAL`** (or **`SIGNATURE_OUTDATED`** if `AntivirusSignatureLastUpdated` > 7 days old) |
| Real-time turned off | `Normal` | `False` | `Running` | **`REALTIME_DISABLED`** |
| Third-party AV active | `Passive Mode` | `False` | `Running` | **`PASSIVE_MODE`** |
| Service stopped / WMI failed / missing | Any / N/A | N/A | `Stopped` / Missing | **`UNAVAILABLE`** |
| On-demand scan error/timeout | Any | Any | Any | **`SCAN_FAILED`** |

---

## 3. Safe File Scanning & Large-File Policy

- **Command Array (`shell=False`):**
  ```python
  [str(mpcmdrun_exe), "-Scan", "-ScanType", "3", "-File", str(canonical_path), "-DisableRemediation"]
  ```
- **Exit Code Semantics (Microsoft Docs):**
  - `0`: No malware found (or remediated; with `-DisableRemediation`, indicates clean scan unless threat text is present) -> `AV_CLEAN`.
  - `2`: Threat detected (when stdout contains `Threat` / `found` / detection name) -> `AV_INFECTED`; otherwise (locked file, access denied, syntax/engine error) -> `AV_ERROR`.
  - Timeout (`30s`) / unexpected code -> `AV_ERROR` (never `AV_CLEAN`).
- **Large Files, Locked Files & TOCTOU:**
  - Validate `FileIdentity` before and after `MpCmdRun.exe` (`verify_file_identity`).
  - Cap on-demand scan at `MAX_DEFENDER_FILE_BYTES = 250 * 1024 * 1024` (`250 MB`); files over the cap or locked/network-mounted return `AV_ERROR` / `UNKNOWN` (never `CLEAN`).
  - Bound concurrent `MpCmdRun.exe` processes with `threading.Semaphore(2)`.
