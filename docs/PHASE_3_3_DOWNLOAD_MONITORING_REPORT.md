# DEFENDER — Phase 3.3 Automatic Download Monitoring Report

**Date:** 2026-12-25  
**Python Agent Tests:** `15/15` passed (`0.150s`)  
**Node.js Test Suite:** `93/93` passed (`14` suites)  
**Static Security Audit:** `0` unsafe patterns (`innerHTML`, `eval(`, `new Function`, `document.write`, `fetch(`, `XMLHttpRequest`)

---

## 1. Architecture & Event Lifecycle
- **Permissions ([manifest.json](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/manifest.json)):** `["storage", "contextMenus", "nativeMessaging", "downloads", "notifications"]`.
- **Classifier ([download-classifier.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/download-classifier.js)):** Evaluates `DownloadItem` metadata (`url`, `finalUrl`, `referrer`, `filename`, `mime`, `danger`) + burst download rate + Phase 2.6 URL risk to classify initiation conservatively as `USER_INITIATED`, `AUTOMATIC_OR_UNEXPECTED`, or `UNKNOWN`.
- **State Manager ([downloads.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/storage/downloads.js)):** Manages states (`DETECTED`, `DOWNLOADING`, `COMPLETED`, `SCAN_PENDING`, `SCANNING`, `SCAN_RESULT_AVAILABLE`, `FAILED`, `CANCELLED`) in `chrome.storage.local` (capped at 30 records) and recovers stale records on `onInstalled` / `onStartup`.
- **Service Worker ([background.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/background.js)):** Listens to `chrome.downloads.onCreated`, `onChanged`, and `onErased`; deduplicates localized notifications (`en`, `hi`, `te`); sends `SCAN_REQUEST` (basename + metadata only, never arbitrary paths) to `com.defender.native_host` on completion; marks unavailable/errored scans as `SCAN_FAILED` / `UNKNOWN` (never `CLEAN`).

## 2. Browser API Limitations (Documented)
- Chrome's `chrome.downloads` API does **not** expose a guaranteed `isUserGesture` boolean.
- `blob:` and `data:` downloads mask underlying server origins.
- Files are written to disk by Chrome as they download; DEFENDER cannot guarantee pre-execution blocking if a user manually opens a file before local scanning completes.
- Automatic does not necessarily mean malicious, and user-initiated does not necessarily mean safe.

## 3. Verification Results
- **Python Agent (`python -m unittest discover -s agent/tests -v`):** `15/15` passed (including `SCAN_REQUEST` path-traversal rejection).
- **Node.js Suite (`node --test tests/*.test.js`):** `93/93` passed (`14` suites), covering normal, JS `blob:`, burst, executable, double-extension, RTLO, interrupted/cancelled/erased, stale-record recovery, duplicate notification prevention, and unavailable-agent (`SCAN_FAILED`) scenarios.
