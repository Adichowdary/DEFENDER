# DEFENDER — Phase 3.2 Native Messaging Agent Report

**Date:** 2026-12-25  
**Platform Verified:** Windows 11 + Google Chrome `159.0.8154.113` + Python `3.14.3`  
**Host Name:** `com.defender.native_host`  
**Allowed Origin:** `chrome-extension://eigojejgianmfgapcgpjjjdihmpomjia/`

---

## 1. Architecture & Files Created/Modified
- **Python Agent (`agent/defender_agent/`):**
  - `config.py`: Bounds (`MAX_MESSAGE_BYTES = 64 KB`, `MAX_STRING_LENGTH = 512`), `HOST_NAME`, `AGENT_VERSION`, and per-user log path (`%LOCALAPPDATA%\DEFENDER\logs\defender_agent.log`).
  - `errors.py`: Structured `DefenderAgentError`, `ProtocolError`, `MessageTooLargeError`, `ValidationError`, and `make_error_response`.
  - `protocol.py`: Binary 4-byte native-endian unsigned length prefix (`=I`) + UTF-8 JSON framing with partial-read handling (`_read_exact`), zero-length/oversized rejection before allocation, and strict UTF-8/JSON parsing.
  - `message_validator.py`: Strict schema allowlist supporting only `PING`, `GET_AGENT_STATUS`, and `GET_AGENT_VERSION` with field/type/length checks.
  - `main.py`: Windows binary stdio setup (`msvcrt.setmode`), graceful EOF shutdown, and logging strictly to `stderr` + local log file (never `stdout`).
- **Windows Host Registration (`agent/native_host/`):**
  - `defender_native_host.json`, `defender_host.bat`, `install_host.ps1` (UTF-8 without BOM, `HKCU` registry, no admin required), `uninstall_host.ps1`.
- **Extension Client (`extension/`):**
  - `manifest.json`: Added `"nativeMessaging"` permission.
  - `scripts/native-client.js`: Non-blocking `chrome.runtime.connectNative` client with timeout, disconnect, crash, and malformed-response handling.

## 2. Security Controls & Unpacked Extension ID Note
- Zero `shell=True`, zero arbitrary command execution, zero arbitrary file paths accepted, zero network servers, zero third-party Python packages.
- **Unpacked Extension ID Limitation:** Chrome derives `eigojejgianmfgapcgpjjjdihmpomjia` from the unpacked `extension/` folder path because no `"key"` is set in `manifest.json`. Moving the folder or loading on another machine requires updating `allowed_origins` in `defender_native_host.json` or pinning a `"key"`.

## 3. Verification Results
- **Python Unit Tests (`python -m unittest discover -s agent/tests -v`):** `14/14` passed (`0.156s`).
- **Node.js Test Suite (`node --test tests/*.test.js`):** `88/88` passed (`13` suites).
- **Live Chrome Native Messaging (`test_live_native_chrome.mjs`):** `PING`, `GET_AGENT_STATUS`, and `GET_AGENT_VERSION` all succeeded end-to-end against real Google Chrome `159.0.8154.113`.
