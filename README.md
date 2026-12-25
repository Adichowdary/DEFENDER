# DEFENDER (Phase 1)

A privacy-first Chrome Extension (Manifest V3) that helps everyday users identify suspicious website links locally before trusting them.

## Features (Phase 1)
- **Local URL Validation**: Supports HTTP/HTTPS, IPv4, IPv6, and Internationalized Domain Names (IDNs); blocks `javascript:`, `data:`, `file:`, and malformed URLs.
- **Modular Heuristic Analysis**: Checks 10 categories of suspicious URL characteristics without external APIs or paid services.
- **Explainable Risk Assessment**: Classifies links as `LOW CONCERN`, `MEDIUM CONCERN`, or `HIGH CONCERN` with plain-language explanations and recommended actions.
- **Local Scan History**: Stores up to 20 user-initiated scans in `chrome.storage.local` with one-click clearing.
- **Settings & Transparency**: Explains how local protection works, privacy guarantees, and analysis limits.

## Project Structure
- `extension/` — Loadable Chrome Manifest V3 extension
- `tests/` — Automated unit tests using Node's built-in test runner (`node --test`)
- `docs/` — Phase 1 architecture and privacy documentation

## Chrome Installation
1. Open Chrome and go to `chrome://extensions`.
2. Turn on **Developer mode** in the top-right corner.
3. Click **Load unpacked** and select the `extension` directory inside `DEFENDER`.
4. Click the **DEFENDER** icon in your Chrome toolbar to open the popup.

## Automated Tests
```bash
node --test tests/*.test.js
```
