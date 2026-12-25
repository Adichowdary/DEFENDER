# DEFENDER — Phase 2.5 Validation Report

**Date:** 2026-12-23  
**Test Suite:** `node --test tests/*.test.js` (**61/61 tests passing**, 8 suites, 258.12 ms)

---

## 1. Changes Implemented

1. **Punycode Brand Impersonation ([impersonation-rules.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/rules/impersonation-rules.js))**
   - Derived the decoded Unicode second-level label (`context.decodedHostname`) and its normalized ASCII skeleton (`toAsciiSkeleton`) for Punycode/IDN domains, then ran visual substitution and bounded `damerauLevenshtein(..., brand) === 1` checks against `BRAND_REGISTRY`.
   - Preserved strict WHATWG `URL` IDNA validation in `url-validator.js` (malformed Punycode remains rejected) and kept legitimate single-script IDNs at `LOW_CONCERN`.

2. **Encoded Credential Keyword Correlation ([risk-engine.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/risk-engine.js))**
   - Added **Synergy 6** (`+13` bounded adjustment) when `HEAVY_URL_ENCODING` co-occurs with `context.hasCredentialKeywordInPath`, `PAIR_SENSITIVE_KEYWORDS`, or `MULTIPLE_SENSITIVE_KEYWORDS` (`12 + 13 = 25` -> `MEDIUM_CONCERN`).
   - Normal `/login` pages (`0`) and benign encoded paths without credential terms (`12`) remain `LOW_CONCERN`.

---

## 2. 112-Case Regression Benchmark (Before vs. After)

> *Note: This 112-case dataset is a regression benchmark (it influenced Phase 2.4/2.5 tuning) and is reported separately from the fresh Phase 2.5 held-out dataset.*

| Metric | Phase 2.4 (Before) | Phase 2.5 (After) | Change |
|---|---:|---:|---:|
| **True Positives (TP)** | 53 | 54 | +1 |
| **False Positives (FP)** | 0 | 0 | 0 |
| **True Negatives (TN)** | 46 | 46 | 0 |
| **False Negatives (FN)** | 4 | 3 | -1 |
| **Precision** | 100.00% | 100.00% | 0 |
| **Recall** | 92.98% | 94.74% | +1.76% |
| **F1 Score** | 96.36% | 97.30% | +0.94% |
| **Specificity** | 100.00% | 100.00% | 0 |
| **Invalid Input Rejection** | 9 / 9 (100%) | 9 / 9 (100%) | 0 |

- **Changed Classification:** `IND-098` (`https://example.com/%40evil.example/%6c%6f%67%69%6e`) moved from `LOW_CONCERN` (12) to `MEDIUM_CONCERN` (25).
- **Newly Introduced False Positives:** `0`.
- **Remaining Benchmark Misses (Documented Limitations):**
  - `IND-047` (`xn--gogle-1qa.example` -> `goglea`) and `IND-049` (`xn--pypal-1qa.example` -> `pypala`) are edit-distance 2 from `google`/`paypal` after decoding; edit-distance 2 is intentionally not enabled globally to avoid false positives on short legitimate words.
  - `IND-048` (`xn--microsft-96a.example/login`) is invalid Punycode rejected by the browser's WHATWG `URL` parser (`MALFORMED_URL`).

---

## 3. Fresh 104-Case Held-Out Validation (`defender-phase25-independent-dataset.json`)

> *Note: Constructed with 0% URL overlap against all prior datasets and kept unchanged during evaluation. Synthetic metrics do not represent real-world phishing detection accuracy.*

- **Dataset Composition:** `104` entries (`94` valid: `49` suspicious, `45` benign; `10` malformed/unsupported) across 16 categories including `benign_idn`, `punycode_impersonation`, `encoded_phishing`, `legitimate_login`, `benign_encoded`, `benign_redirect`, `benign_dev`, `benign_brand_context`, `typosquatting`, `obfuscated_ip`, `nested_redirect`, `adversarial`, and `malformed_invalid`.
- **Confusion Matrix:** `TP = 49`, `FP = 0`, `TN = 45`, `FN = 0`
- **Precision:** `100.00%`
- **Recall:** `100.00%`
- **F1 Score:** `100.00%`
- **Specificity:** `100.00%`
- **Invalid Input Rejection Rate:** `10 / 10` (`100.00%`)
- **Latency & Integrity:** Avg `0.416 ms` / Max `6.887 ms` per URL; `0` duplicate rule IDs.

---

## 4. Security Audit Summary
- Static scan across `extension/` found **0** occurrences of `innerHTML`, `eval(`, `new Function`, `document.write`, `fetch(`, or `XMLHttpRequest`.
- Permissions remain strictly `["storage"]` with Manifest V3 CSP and local-only processing.
