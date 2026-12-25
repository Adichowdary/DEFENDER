# DEFENDER — Phase 2.6 Plan: Real-World Detection Evaluation & User Protection UX

> **Status:** Planning & Readiness Audit Only (No Phase 2.6 code implemented; existing Phase 1–2.5 code untouched)  
> **Budget:** ₹0 (100% local processing, free/open-source technologies, zero paid APIs or subscriptions)

---

## 1. Readiness Audit & Remaining Detection Weaknesses

### Current Baseline (Verified Phase 2.5)
- **Automated Tests:** `61/61` passing across `8` suites (`node --test tests/*.test.js`).
- **112-Case Regression Benchmark:** Precision `100.00%`, Recall `94.74%`, F1 `97.30%`, Specificity `100.00%`, Invalid Rejection `9/9`.
- **104-Case Synthetic Held-Out Validation:** Precision `100.00%`, Recall `100.00%`, F1 `100.00%`, Specificity `100.00%`, Invalid Rejection `10/10`.
- **Permissions:** Only `["storage"]` in [manifest.json](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/manifest.json).

### Remaining Weaknesses Identified
1. **Synthetic-Only Validation:** Current metrics are measured exclusively on synthetic reserved-domain fixtures (`example.com`, `example.org`, RFC 5737 IPs) and **do not** measure real-world phishing recall or false-positive rates on live web URLs.
2. **Limited Public Suffix Coverage:** [public-suffixes.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/data/public-suffixes.js) uses a static 40-entry set, missing hundreds of real country-code and private hosting suffixes (e.g., `.co.id`, `.com.tr`, `.appspot.com`, `.firebaseapp.com`, `.workers.dev`), which can misidentify the registrable domain.
3. **Edit-Distance & Confusable Gaps:** `impersonation-rules.js` caps Damerau-Levenshtein distance at `1` to prevent false positives on short words, which misses 2-character typos on longer brands (e.g., `microsft` missing `o` + another typo, or `xn--gogle-1qa` -> `goglea`).
4. **English-Only UI & No Incident-Response Guidance:** Ordinary users in India who encounter a phishing link need immediate, plain-language traffic-light guidance, **1930 / cybercrime.gov.in** reporting steps, and **Telugu (`te`) / Hindi (`hi`) / English (`en`)** support.
5. **Manual Copy-Paste Friction:** Users currently must copy a link, open the toolbar popup, and paste it; a right-click **"Check this link"** context menu will make checking links before clicking effortless.

---

## 2. Dataset & Licensing Assessment (Real-World Offline Evaluation)

All datasets below are evaluated **strictly offline** in Node.js scripts (`scripts/`). DEFENDER will **never** fetch or execute suspicious URLs, and **never** bundle third-party threat feeds into the extension itself.

| Dataset | Purpose | Source & Access | License / Terms | Update Frequency | Limitations & Legal Notes |
|---|---|---|---|---|---|
| **Tranco Top Sites** | Benign baseline URLs | `tranco-list.eu` (permanent citable list IDs) | Open for academic & research use with list-ID attribution | Daily (30-day trailing average) | Contains domains, not full deep URLs; a tiny fraction of popular domains may host user-generated abuse. |
| **URLhaus (abuse.ch)** | Malicious / phishing / malware distribution URLs | `urlhaus.abuse.ch` CSV/JSON dumps | Open for security researchers & defenders (check abuse.ch Terms for commercial redistribution) | Every 5 minutes (poll ≥ 5 min apart) | Skewed toward malware payload URLs rather than pure credential-harvesting phishing. |
| **PhishTank** | Verified community phishing URLs | `phishtank.com` CSV/JSON archive (free API/app key or bulk download) | Free for non-commercial & research use (check current Terms of Service) | Hourly | Community-verified; includes shorteners and compromised legitimate sites that look structurally clean. |
| **OpenPhish Community** | Active phishing URLs | `openphish.com` / GitHub community feed | **Strictly non-commercial / personal & academic research only** — prohibited for commercial operations or product redistribution | Every 12 hours | **Cannot** be used for commercial product training/bundling; usable only for private/academic offline benchmarking if terms are respected. |
| **Public Suffix List (PSL)** | Accurate registrable domain extraction | `publicsuffix.org` (`public_suffix_list.dat`) | **Mozilla Public License 2.0 (MPL-2.0)** | Continuous (GitHub) | Suitable for bundling as a compacted local JS/JSON ruleset with MPL-2.0 notice. |

> **Governance Rule:** Store downloaded evaluation snapshots outside `extension/` (e.g. `tests/fixtures/realworld/` ignored from git if restricted by feed terms), record the exact download timestamp and Tranco List ID, and **never** claim real-world accuracy until measured on a documented snapshot.

---

## 3. Reproducible Real-World Evaluation System Design

Create an offline evaluation pipeline (`scripts/evaluate-realworld.js`) that:
1. Ingests a normalized manifest of benign URLs (e.g., Tranco sample + known benign deep paths) and malicious/phishing URLs (e.g., URLhaus / PhishTank snapshot), deduplicated and sanitized.
2. Runs `validateUrl` -> `buildAnalysisContext` -> `analyzeUrl` -> `assessRisk` locally with zero network calls.
3. Computes and outputs JSON + Markdown tables for:
   - **Confusion Matrix:** `TP`, `FP`, `TN`, `FN`
   - **Precision:** `TP / (TP + FP)`
   - **Recall (TPR):** `TP / (TP + FN)`
   - **F1 Score:** `2 * Precision * Recall / (Precision + Recall)`
   - **Specificity (TNR):** `TN / (TN + FP)`
   - **False-Positive Rate (FPR):** `FP / (FP + TN)`
   - **False-Negative Rate (FNR):** `FN / (FN + TP)`
   - **Invalid Input Rejection Rate** and **Per-Rule Precision/Trigger Counts**.

---

## 4. Detection Improvements Plan

### 4.1 Public Suffix List-Aware Registrable Domain Extraction
- Generate a compact local suffix table from the official **Mozilla Public Suffix List (MPL-2.0)** (supporting standard multi-level suffixes and wildcard/exception rules `*.ck`, `!www.ck`, plus common cloud/hosting suffixes like `workers.dev`, `appspot.com`, `firebaseapp.com`, `s3.amazonaws.com`).
- Upgrade `extractDomainParts(hostname, isIp)` in `extension/scripts/data/public-suffixes.js` to resolve longest-matching suffix rules in $O(k)$ where $k$ is the number of domain labels.

### 4.2 Unicode Confusable & Brand Impersonation Improvements
- **Length-Gated Edit Distance:** Keep `damerauLevenshtein === 1` for brands of length `5–7` (`apple`, `chase`, `paypal`, `google`, `stripe`), and allow `damerauLevenshtein <= 2` **only** when `brand.length >= 9` AND `candidateLabel.length >= 8` (e.g., `microsoft`, `wellsfargo`, `bankofamerica`, `instagram`) — preventing short-word false positives.
- **Expanded Confusable Table:** Add high-frequency Latin-lookalike Cyrillic/Greek/Mathematical-bold/IPA characters (e.g., `і`/`ı`, `ν`, `κ`, `м`, `т`) to `confusables.js`.
- **Subdomain + Keyword Compound Check:** Flag when a protected brand appears in a subdomain *or* hyphenated label alongside a sensitive keyword (e.g., `paypal-support-login.example`) on a non-official domain.

---

## 5. User Protection UX Plan

### 5.1 Traffic-Light Warnings with Plain-Language Explanations
- Enhance visual clarity in `popup.html` / `popup.css` while keeping the simple layout:
  - **Green (`LOW CONCERN`)**: Shield-check indicator — *"No obvious warning signs were identified."*
  - **Amber (`MEDIUM CONCERN`)**: Caution triangle indicator — *"Some suspicious characteristics were found. Be careful."*
  - **Red (`HIGH CONCERN`)**: Stop-warning indicator — *"Multiple significant warning signs were detected. Avoid entering sensitive information."*

### 5.2 Right-Click "Check this link" (`contextMenus`)
- Add `"contextMenus"` permission to `extension/manifest.json` (minimum required; still zero `host_permissions`, zero `tabs`, zero `history`).
- Add MV3 service worker `extension/background.js`:
  - Registers context menu item `"Check this link with DEFENDER"` (`contexts: ["link"]`) on `chrome.runtime.onInstalled`.
  - When clicked, stores `info.linkUrl` in `chrome.storage.local` (under a transient key `defender_pending_check`) and opens `popup/popup.html` (or a dedicated lightweight checker tab if popup cannot be opened programmatically across all Chrome versions, using `chrome.action.openPopup()` with `chrome.windows.create` / `chrome.tabs.create` fallback) — **never** navigating to or fetching `info.linkUrl`!

### 5.3 Incident-Response Guidance (India 1930 & `cybercrime.gov.in`)
- Add a collapsible/clear **"What to do if you already clicked or shared details"** card in `popup.html` (especially prominent on `MEDIUM CONCERN` and `HIGH CONCERN` results) and in `pages/settings.html`:
  - Do not enter any more OTPs, PINs, or passwords; immediately change compromised passwords and contact your bank to freeze cards/UPI if money was involved.
  - **India Cybercrime Helpline:** Call **1930** immediately for financial fraud.
  - **National Cyber Crime Reporting Portal:** Report online at **https://cybercrime.gov.in** (displayed as plain reference text or safe official link).

### 5.4 Multilingual Warning Support (English, Hindi, Telugu)
- Add a lightweight local i18n module `extension/scripts/i18n/translations.js` supporting:
  - **English (`en`)**
  - **Hindi (`hi` — हिन्दी)**
  - **Telugu (`te` — తెలుగు)**
- Translate UI headings, buttons, traffic-light risk summaries, recommended actions, disclaimers, incident-response guidance (1930 / `cybercrime.gov.in`), and core indicator templates.
- Store the user's selected language (`en` | `hi` | `te`) in `chrome.storage.local` (`defender_language`), selectable from both the popup header/footer and `pages/settings.html`.

---

## 6. Proposed Architecture & File Changes

```text
extension/
  manifest.json                  # Add "contextMenus" permission & MV3 "background" service worker
  background.js                  # NEW: Registers "Check this link with DEFENDER" context menu
  popup/
    popup.html                   # Add language selector, traffic-light icon, incident-response card
    popup.css                    # Styling for traffic-light icons, language pill, incident card
    popup.js                     # Load pending context-menu URL, apply i18n translations
  pages/
    settings.html / settings.js  # Add language preference & 1930 / cybercrime.gov.in guidance
  scripts/
    data/
      public-suffixes.js         # Upgrade with compact PSL-aware suffix & wildcard matcher
      confusables.js             # Expand look-alike Unicode map
    rules/
      impersonation-rules.js     # Length-gated edit distance <= 2 for long brands + compound check
    i18n/
      translations.js            # NEW: Local EN / HI / TE UI & warning dictionary
scripts/
  evaluate-realworld.js          # NEW: Offline real-world dataset evaluator (FPR, FNR, Precision, Recall, F1)
docs/
  PHASE_2_6_IMPLEMENTATION.md    # Future implementation & real-world evaluation report
```

---

## 7. Threat & False-Positive Analysis

| Risk / Edge Case | Threat or False-Positive Concern | Mitigation |
|---|---|---|
| **Context-menu click on `javascript:` / `file:` link** | User right-clicks a malicious `javascript:` link | `popup.js` passes the pending link through `validateUrl()` first, rejecting unsupported schemes safely. |
| **PSL wildcard rules** | Misclassifying multi-level corporate domains (`mail.corp.co.uk`) | Implement full PSL exact + wildcard (`*.`) + exception (`!`) precedence so `co.uk` is treated as 1 suffix. |
| **Edit-distance 2 false positives** | Flagging legitimate words similar to brands | Restrict edit-distance 2 strictly to `brand.length >= 9` and `candidateLabel.length >= 8`. |
| **Real-world URLs with long CDN/tracking tokens** | Inflating FPR on benign Tranco/e-commerce URLs | Measure FPR explicitly on benign real-world URLs before finalizing any length/entropy weights. |
| **XSS via translated strings or URLs** | Injection in dynamic UI text | Render all translations and URLs strictly via `textContent`; zero `innerHTML`. |

---

## 8. Testing Strategy
1. **Unit & Regression Tests (`node --test tests/*.test.js`)**:
   - All 61 existing Phase 1–2.5 tests must continue to pass.
   - New unit tests for PSL wildcard/exception parsing, length-gated edit distance, and EN/HI/TE translation key completeness (zero missing keys).
2. **Offline Real-World Benchmark (`node scripts/evaluate-realworld.js`)**:
   - Run against documented snapshots of benign (Tranco) and phishing/malicious (URLhaus / PhishTank) URLs; report exact TP, FP, TN, FN, Precision, Recall, F1, Specificity, FPR, FNR.
3. **Live Chrome Verification**:
   - Load unpacked extension in Google Chrome, verify context-menu `"Check this link with DEFENDER"` on a test page, verify language switching (EN/HI/TE), verify `chrome.storage.local` persistence, and confirm `0` console errors.

---

## 9. Implementation Sequence & Acceptance Criteria

1. **Stage 1 — PSL & Confusable/Impersonation Upgrades**: Upgrade `public-suffixes.js`, `confusables.js`, and `impersonation-rules.js`; pass unit tests.
2. **Stage 2 — Offline Real-World Evaluation Harness**: Implement `scripts/evaluate-realworld.js` and document baseline real-world metrics + FPR/FNR.
3. **Stage 3 — i18n (EN/HI/TE) & Incident-Response UX**: Implement `translations.js`, traffic-light indicators, and 1930 / `cybercrime.gov.in` guidance in popup & settings.
4. **Stage 4 — Right-Click Context Menu**: Add `"contextMenus"` and `background.js`; verify end-to-end in live Chrome.
5. **Stage 5 — Full Regression, Security Audit & Documentation**: Confirm all tests pass, static security scan is clean (`0` unsafe patterns), and publish `PHASE_2_6_IMPLEMENTATION.md`.

**Acceptance Criteria:** Zero regressions in Phase 1–2.5 tests; reproducible real-world evaluation metrics reported honestly; working EN/HI/TE UI; working right-click link check in Chrome; clear 1930 / `cybercrime.gov.in` guidance; ₹0 budget maintained.
