# DEFENDER — Phase 2.4 Targeted Detection Improvements Report

**Date:** 2026-12-23  
**Test Suite:** `node --test tests/*.test.js` (**56/56 tests passing**, 7 suites)  
**Benchmark Dataset:** `tests/fixtures/defender-independent-dataset.json` (112 cases, unchanged as a regression benchmark)

> **Important Methodological Note:** Because the 4 weaknesses in the 112-case Phase 2.3 dataset were known prior to Phase 2.4 tuning, this dataset now serves as a **regression benchmark** rather than an untouched independent test set. A fresh unseen dataset is recommended for future validation.

---

## 1. Targeted Improvements Implemented

1. **Loopback Development URL Handling ([risk-engine.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/risk-engine.js))**
   - When `context.isLocalHost` is true and `DEV_PORT_NUMBER` is present with `counts.strong === 0`, no external redirect, and no credential keyword combinations (`PAIR_SENSITIVE_KEYWORDS` / `MULTIPLE_SENSITIVE_KEYWORDS`), dampening is `-25` when `IP_HOSTNAME_LOCAL` is also present (or `-15` for `localhost`).
   - Result: `http://127.0.0.1:8080/health` (`IND-087`) drops from `29` (`MEDIUM_CONCERN`) to `19` (`LOW_CONCERN`), while `http://127.0.0.1:8080/login/verify/password` and `http://127.0.0.1:8080/auth?next=https://203.0.113.5/login` remain `HIGH_CONCERN`.

2. **Percent-Encoded Keyword Detection ([keyword-rules.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/rules/keyword-rules.js))**
   - Added `findMatchedHostAndPathKeywords(validated)` using `decodePercentSafely(validated.pathname || "", 1)` (single bounded pass, max 2,048 chars, safe on malformed `%ZZ` sequences) while preserving the original URL for display.

3. **Unicode Diacritic Confusable Detection ([confusables.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/data/confusables.js))**
   - Updated `toAsciiSkeleton` to apply `label.normalize("NFD").replace(/[\u0300-\u036f]/g, "")` before mapping Cyrillic/Greek confusables.
   - Extended-Latin brand confusables (e.g., `góogle.example`) now trigger `CONFUSABLE_BRAND_HOMOGRAPH`, while legitimate international domains (`münchen.de`, `café.example`, `東京.example`) remain `LOW_CONCERN`.

4. **Double-Slash & Credential Correlation ([url-analyzer.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/url-analyzer.js), [risk-engine.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/risk-engine.js))**
   - Exposed `hasCredentialKeywordInPath` on `AnalysisContext` and added a bounded `+8` correlation bonus (`Synergy 5`) when `PATH_DOUBLE_SLASH` co-occurs with credential keywords.
   - Result: `https://example.com/portal//redirect.example/signin` (`IND-029`) moves from `20` (`LOW_CONCERN`) to `28` (`MEDIUM_CONCERN`), while benign double-slash paths without credential terms (`https://example.com/portal//archive/2026`) stay `LOW_CONCERN`.

---

## 2. Before-and-After Benchmark Comparison (112-Case Dataset)

| Metric | Phase 2.3 (Before) | Phase 2.4 (After) | Change |
|---|---:|---:|---:|
| **True Positives (TP)** | 52 | 53 | +1 |
| **False Positives (FP)** | 1 | 0 | -1 |
| **True Negatives (TN)** | 45 | 46 | +1 |
| **False Negatives (FN)** | 5 | 4 | -1 |
| **Precision** | 98.11% | **100.00%** | +1.89% |
| **Recall** | 91.23% | **92.98%** | +1.75% |
| **F1 Score** | 94.55% | **96.36%** | +1.81% |
| **Specificity** | 97.83% | **100.00%** | +2.17% |
| **Invalid Input Rejection** | 9 / 9 (100%) | 9 / 9 (100%) | 0 |
| **Avg / Max Latency** | 0.116 ms / 2.316 ms | 0.340 ms / 6.280 ms | +0.224 ms avg |

### Changed Classifications
- `IND-087` (`http://127.0.0.1:8080/health`): `MEDIUM_CONCERN` (29) -> `LOW_CONCERN` (19) — **False Positive resolved**.
- `IND-029` (`https://example.com/portal//redirect.example/signin`): `LOW_CONCERN` (20) -> `MEDIUM_CONCERN` (28) — **False Negative resolved**.
- **Newly Introduced False Positives:** `0`.

---

## 3. Remaining Weaknesses & Limitations
- `IND-047` (`xn--gogle-1qa.example`) and `IND-049` (`xn--pypal-1qa.example`): Decoded skeletons (`gogle`, `pypal`) are edit-distance 1 from `google`/`paypal`, whereas `impersonation-rules.js` currently checks edit distance on `secondLevelLabel` (`xn--...`) rather than the decoded Unicode skeleton.
- `IND-048` (`xn--microsft-96a.example/login`): Rejected as `MALFORMED_URL` by Chrome/Node's WHATWG `URL` IDNA parser.
- `IND-098` (`https://example.com/%40evil.example/%6c%6f%67%69%6e`): `%6c%6f%67%69%6e` decodes to a single keyword (`login`), so `HEAVY_URL_ENCODING` (`12`) alone remains `LOW_CONCERN`.

---

## 4. Security Audit Summary
- Static scan across `extension/` found **0** instances of `innerHTML`, `eval(`, `new Function`, `document.write`, `fetch(`, or `XMLHttpRequest`.
- Permissions remain strictly `["storage"]` with the same Manifest V3 CSP and local-only processing.
