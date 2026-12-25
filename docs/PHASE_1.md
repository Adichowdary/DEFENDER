# DEFENDER — Phase 1 Documentation

## Overview
Phase 1 establishes the local-first Chrome Extension Manifest V3 foundation for **DEFENDER**. It provides a clean, non-technical interface for checking website links locally without sending any data to external servers.

## Architecture

- **`extension/manifest.json`**: Manifest V3 configuration requesting only the `storage` permission and enforcing a strict Content Security Policy (`default-src 'self'; script-src 'self'; object-src 'none';`).
- **`extension/scripts/url-validator.js`**: Validates and normalizes user-entered URLs using the standard `URL` API, restricting schemes to `http:` and `https:` and safely handling IPv4, IPv6, and Internationalized Domain Names (IDNs/Punycode).
- **`extension/scripts/url-analyzer.js`**: Runs 10 modular local heuristic rules covering IP hostnames, Punycode, misleading subdomains/hyphenation, excessive subdomains, unusual length, `@` authority tricks, URL encoding, keyword combinations, unusual ports, and HTTP/path/TLD anomalies.
- **`extension/scripts/risk-engine.js`**: Aggregates weighted findings into `LOW CONCERN`, `MEDIUM CONCERN`, or `HIGH CONCERN` with plain-language explanations, recommended actions, and clear limitations.
- **`extension/storage/history.js`**: Persists up to 20 user-initiated scans in `chrome.storage.local`, newest first, with field sanitization and error handling.
- **`extension/popup/`**: Main popup UI (`Check a website`).
- **`extension/pages/`**: Local `History` and `Settings` pages.

## Running Tests
Requires Node.js (v20+):
```bash
node --test tests/*.test.js
```

## Loading in Chrome
1. Open `chrome://extensions` in Google Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked**.
4. Select the `DEFENDER/extension` folder.
