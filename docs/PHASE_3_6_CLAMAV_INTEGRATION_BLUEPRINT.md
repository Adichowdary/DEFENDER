# DEFENDER — Phase 3.6 ClamAV Integration Blueprint

**Document Type:** Architecture & Implementation Blueprint Only (No Phase 3.6 code implemented)  
**Target Platform:** Windows 11 + Google Chrome (Manifest V3) + Local Python Native Messaging Agent  
**License / Budget:** ₹0, 100% Free & Open-Source (ClamAV GPLv2 + DEFENDER local modules)

---

## 1. Architecture Overview

Phase 3.6 integrates **ClamAV** as an **optional, locally running antivirus engine** into DEFENDER's existing Phase 3.4/3.5 download inspection pipeline without duplicating URL analysis, category filtering, SHA-256 streaming, or AES-256-GCM encrypted quarantine.

```mermaid
flowchart TD
    A["Chrome Download Completed"] --> B["background.js (MV3 Service Worker)"]
    B --> C["Native Messaging: SCAN_REQUEST"]
    C --> D["main.py -> validate_download_file() + TOCTOU"]
    D --> E["evaluate_scan_policy()"]
    E -->|"Ordinary Media (Matched Header)"| F["SKIPPED_BY_POLICY (No SHA-256, No ClamAV)"]
    E -->|"Security-Sensitive / Unknown / Disguised"| G["compute_sha256_streaming() + inspect_file_static()"]
    G --> H{"ClamAV Adapter (clamav_scanner.py)"}
    H -->|"clamd available"| I["clamdscan (argument array, timeout)"]
    H -->|"clamd unavailable, clamscan present"| J["clamscan (argument array, --max-filesize, timeout)"]
    H -->|"ClamAV not installed / DB missing"| K["AV_UNAVAILABLE (Degraded local heuristics)"]
    I --> L["Decision Matrix (combine static + ClamAV + optional Defender)"]
    J --> L
    K --> L
    L --> M["Verdict: CLEAN | SUSPICIOUS | MALICIOUS | UNKNOWN | SCAN_FAILED"]
    M --> N["Single Notification Update + Local History + Optional User Quarantine"]
```

---

## 2. Component & Folder Structure

Phase 3.6 extends the existing `agent/` and `extension/` layout without breaking Phase 1–3.5:

```text
DEFENDER/
  agent/
    defender_agent/
      clamav_scanner.py        # NEW: Discovery, version check, clamscan/clamdscan adapter
      av_coordinator.py        # NEW: Combines static heuristics, ClamAV, and optional Defender
      config.py                # UPDATE: Optional ClamAV binary/DB/timeout config bounds
      main.py                  # UPDATE: Invoke av_coordinator in SCAN_REQUEST & GET_AGENT_STATUS
      message_validator.py     # UPDATE: Optional scanPreferences / CLAMAV_STATUS operation
    tests/
      test_clamav_scanner.py   # NEW: Unit & mock/EICAR tests (no live malware)
  extension/
    pages/
      settings.html            # UPDATE: Optional "Enable local ClamAV scanning" & status display
      settings.js              # UPDATE: Persist ClamAV preference locally
    scripts/i18n/
      translations.js          # UPDATE: en, hi, te strings for ClamAV status & verdicts
  docs/
    PHASE_3_6_CLAMAV_INTEGRATION_BLUEPRINT.md
```

---

## 3. Windows 11 Installation & Compatibility Strategy

Based on official ClamAV documentation (`docs.clamav.net`):

- **Official Windows Distributions:**
  1. **MSI / Executable Installer:** Installs to `C:\Program Files\ClamAV` and registers `HKEY_LOCAL_MACHINE\Software\ClamAV\DataDir`.
  2. **Portable ZIP Package (Recommended for non-admin user-level setup):** Extracted to a user-controlled folder such as `%LOCALAPPDATA%\DEFENDER\ClamAV` or `C:\ClamAV` without requiring a system-wide installer.
- **Configuration Requirements:**
  - Copy `conf_examples\freshclam.conf.sample` -> `freshclam.conf` and `clamd.conf.sample` -> `clamd.conf`, and remove/comment the `Example` line.
  - Database files (`main.cvd`, `daily.cvd`, `bytecode.cvd`) must be populated by running `freshclam` at least once before `clamscan` or `clamd` can scan.
- **`clamscan` vs. `clamd` + `clamdscan`:**
  - `clamscan`: Standalone CLI; loads the full signature database (~1.2+ GiB RAM) on every invocation (high cold-start latency per download).
  - `clamd` + `clamdscan`: Daemon keeps signatures loaded in memory and handles concurrent requests rapidly with low per-file latency. DEFENDER should prefer `clamdscan` when `clamd` is reachable and fall back to `clamscan` when `clamd` is not running.
- **Minimum System Requirements:** Windows 10/11 (64-bit) with **3 GiB+ RAM (4 GiB+ recommended)** to load signature definitions without out-of-memory failures.
- **Optionality:** DEFENDER must **never** assume ClamAV is installed. If missing, DEFENDER continues operating with Phase 3.4 static/heuristic inspection and surfaces ClamAV status as `"NOT_INSTALLED"`.

---

## 4. Scanner Adapter Design (`clamav_scanner.py`)

### Discovery & Version Inspection
- Locate binaries in deterministic order (never searching untrusted `PATH` directories blindly):
  1. Explicit user-configured path in `%LOCALAPPDATA%\DEFENDER\config.json` (must be an existing regular `.exe` inside an allowed directory, never a symlink/reparse point).
  2. `%LOCALAPPDATA%\DEFENDER\ClamAV\` (portable user install).
  3. `C:\Program Files\ClamAV\` and `HKLM\Software\ClamAV` registry path (read-only).
- Run `[binary, "--version"]` (via `subprocess.run(..., shell=False)`) to parse engine version, database version, and database date.

### Controlled Subprocess Execution
- **Strict Argument Arrays:** Always `subprocess.run(args, shell=False, capture_output=True, text=True, timeout=...)`. Never pass shell strings, `cmd.exe`, or `powershell.exe`.
- **Path & TOCTOU Validation:** Every target file must pass `validate_download_file()` + `FileIdentity` check before invoking ClamAV, and `verify_file_identity()` afterward.
- **Safe Flags:**
  - `clamscan`: `["--no-summary", "--stdout", "--max-filesize=100M", "--max-scansize=200M", "--max-recursion=5", "--database=<db_dir>", "--", str(canonical_path)]`
  - Notice `--` terminates option parsing so filenames starting with `-` cannot inject CLI flags.
  - Note: Do **not** pass `--remove` or `--move` to ClamAV; DEFENDER handles user-approved quarantine exclusively through `quarantine.py`.
- **Exit Code Mapping:**
  - `0` -> `AV_CLEAN` (no signature matched)
  - `1` -> `AV_INFECTED` (extract sanitized signature name only, e.g. `Win.Test.EICAR_HDB-1`)
  - `2` (or any other code / `TimeoutExpired` / `OSError`) -> `AV_ERROR`
- **Output Sanitization:** Strip local directory prefixes and control characters from `stdout`/`stderr`; retain only bounded signature names (`<= 128` chars) and structured error codes.

---

## 5. Detection Integration & Decision Matrix

ClamAV results are combined with existing Phase 3.4 static analysis (`file_inspector.py`, `archive_inspector.py`), SHA-256, and optional future Microsoft Defender (`MpCmdRun.exe`) results:

| Static / Policy Result | ClamAV Result | Optional Defender Result | Final Verdict | Rule / Rationale |
| :--- | :--- | :--- | :--- | :--- |
| `SKIPPED_BY_POLICY` (Verified media) | Not invoked | Not invoked | **`SKIPPED_BY_POLICY`** | Ordinary media skipped by policy; never labeled `CLEAN` |
| Any | `AV_INFECTED` | Any | **`MALICIOUS`** | Confirmed signature detection; user prompted to Quarantine |
| Any | Any | `AV_INFECTED` | **`MALICIOUS`** | Confirmed signature detection; user prompted to Quarantine |
| `SUSPICIOUS` (Disguise / Persistence) | `AV_CLEAN` or `AV_UNAVAILABLE` | `AV_CLEAN` or `AV_UNAVAILABLE` | **`SUSPICIOUS`** | Static disguise/persistence indicators still require user review |
| `UNKNOWN` (Unsupported binary) | `AV_CLEAN` | `AV_CLEAN` or `AV_UNAVAILABLE` | **`UNKNOWN`** (or `CLEAN` only if all required checks succeed and format is supported) | Unsupported format must not blindly become `CLEAN` |
| `CLEAN` (Supported format, 0 indicators) | `AV_CLEAN` | `AV_CLEAN` or `AV_UNAVAILABLE` | **`CLEAN`** | All active checks passed; still includes disclaimer |
| `CLEAN` | `AV_ERROR` (timeout / DB missing) | `AV_UNAVAILABLE` | **`SCAN_FAILED`** (or `UNKNOWN` with AV warning) | **Never** label `CLEAN` when a required enabled scanner fails |

- A single weak heuristic (e.g., `STARTUP_FILENAME_PATTERN` alone) never produces `MALICIOUS`.

---

## 6. Security & Privacy Threat Model

- **Zero Paid APIs / Zero Cloud Uploads:** Files and SHA-256 hashes are never uploaded externally.
- **Signature Update Network Activity (`freshclam`):**
  - The **only** optional network activity in Phase 3.6 is `freshclam` downloading public ClamAV `.cvd`/`.cdiff` signature updates over HTTPS from ClamAV's official CDN (`database.clamav.net`).
  - Users can disable automatic updates in Settings (offline/manual update mode) without breaking local scanning against existing signatures.
- **No Silent Deletion / No Execution:** ClamAV runs strictly read-only (`--remove` and `--move` are never used). Quarantining still requires explicit user confirmation and uses Phase 3.5 AES-256-GCM + DPAPI encryption.
- **Injection & Log Safety:** `--` separates CLI flags from file paths; `shell=False` prevents command injection; logs redact full download URLs, query parameters, and file contents.

---

## 7. Performance Strategy

- **Large Downloads:** Enforce `MAX_CLAMAV_FILE_BYTES` (e.g. `100 MB` default, configurable) and `CLAMAV_TIMEOUT_SEC` (e.g. `30s` for `clamscan`, `15s` for `clamdscan`), aligning with Phase 3.4 streaming caps.
- **Concurrent Downloads:** Limit concurrent `clamscan` subprocesses via a bounded semaphore (`MAX_CONCURRENT_CLAMAV = 2`) to avoid exhausting the 1.2+ GiB per-process RAM footprint when `clamd` is not running.
- **Avoid Duplicate Scans:** Reuse the Phase 3.4 `SCAN_RESULT_AVAILABLE` deduplication in `background.js` and skip ClamAV completely for `SKIPPED_BY_POLICY` media.
- **Cancellation & Recovery:** Kill timed-out/cancelled ClamAV child processes cleanly (`proc.kill()` + `proc.wait()`) and map interrupted scans to `SCAN_FAILED` (never `CLEAN`).

---

## 8. Testing Strategy (Harmless Fixtures Only)

1. **ClamAV Unavailable:** `clamscan`/`clamdscan` missing -> returns `AV_UNAVAILABLE`, never crashes, never marks `CLEAN` if required.
2. **Database Missing / Outdated:** Simulate exit code `2` / missing `.cvd` -> `AV_ERROR` -> `SCAN_FAILED`.
3. **Clean Test Files:** Harmless PDF, TXT, ZIP -> exit code `0` -> `CLEAN`.
4. **Official EICAR Standard Test File:** Construct the harmless 68-byte EICAR string in a temp file (`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`) -> exit code `1` -> `MALICIOUS` (`Eicar-Test-Signature`). *Never use real malware.*
5. **Scanner Timeout & Corrupted Output:** Mock `subprocess.TimeoutExpired` and malformed stdout -> `SCAN_FAILED`.
6. **Large Files & Concurrency:** Test file exceeding `--max-filesize` cap and concurrent `SCAN_REQUEST` semaphore bounding.
7. **Path / Flag Injection:** Filenames like `-v.exe`, `--remove.exe`, `../evil.exe` -> rejected or safely isolated behind `--`.
8. **Quarantine Integration:** EICAR / `MALICIOUS` verdict -> user-confirmed AES-256-GCM quarantine -> verified & restorable/deletable.

---

## 9. Implementation Stages & Acceptance Criteria

- **Stage 3.6.1:** Implement `clamav_scanner.py` (discovery, version check, argument-array execution, exit-code mapping) + unit tests.
- **Stage 3.6.2:** Implement `av_coordinator.py` + integrate into `main.py` and `message_validator.py`.
- **Stage 3.6.3:** Add ClamAV status & preference toggle to `settings.html` / `settings.js` with `en`/`hi`/`te` translations.
- **Stage 3.6.4:** Run full Python, Node.js, EICAR, static security, and real Windows 11 + Chrome E2E verification.
- **Acceptance Criteria:** 100% of existing Phase 1–3.5 tests pass; ClamAV missing/error never returns `CLEAN`; EICAR returns `MALICIOUS`; zero `shell=True`; zero external file uploads.

---

## 10. Known Limitations

- **High RAM Footprint:** `clamscan` loads ~1.2+ GiB per invocation when `clamd` is not running; systems with < 4 GiB RAM may experience slowdowns or OOM if `clamd` is not used.
- **Signature Lag:** Signature-based detection cannot catch brand-new zero-day threats without updated `.cvd` definitions.
- **Encrypted Archives:** Password-protected archives cannot be unpacked by ClamAV's internal extractors.
- **Optional Dependency:** Users must install ClamAV (or extract the portable ZIP and run `freshclam`) separately; DEFENDER does not bundle proprietary or multi-hundred-MB signature databases inside the Chrome extension.
