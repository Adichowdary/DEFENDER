# DEFENDER — Phase 2.6 Stage 2 Report: Domain Intelligence

**Date:** 2026-12-25  
**Test Suite:** `node --test tests/*.test.js` (**72/72 tests passing**, 10 suites, 289.21 ms)

---

## 1. Stage 2 Changes Implemented

1. **Public Suffix List-Aware Domain Extraction ([public-suffixes.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/data/public-suffixes.js))**
   - Embedded a local compact PSL snapshot (`publicsuffix.org`, Snapshot Date: `2026-12-25`, License: `MPL-2.0`).
   - Implemented official PSL **exact**, **wildcard (`*.`)**, and **exception (`!`)** rules with longest-match precedence (`exception > exact/wildcard > default`).
   - Added Punycode-aware decoding before suffix matching so IDN multi-level domains (e.g., `docs.xn--mnchen-3ya.co.uk`) resolve their registrable domain accurately.

2. **Expanded Unicode Confusables ([confusables.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/data/confusables.js))**
   - Added additional Greek (`ν`, `κ`, `η`), extended Latin (`ı`, `ł`, `ø`), Cyrillic (`ӏ`), and IPA (`ɡ`, `ɑ`) look-alikes while preserving legitimate single-script IDNs (`münchen.de`).

3. **Calibrated Brand Impersonation ([impersonation-rules.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/rules/impersonation-rules.js))**
   - Kept `damerauLevenshtein === 1` for brands of length `5–8` (avoiding short-word false positives such as `maple` vs `apple`).
   - Enabled `damerauLevenshtein <= 2` **only** for long brands (`brand.length >= 9` and `candidateLabel.length >= 8`, e.g., `microsoft`, `wellsfargo`, `bankofamerica`, `instagram`).

4. **Stage 2 Automated Tests ([phase26-domain-intelligence.test.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/tests/phase26-domain-intelligence.test.js))**
   - Added 7 unit/integration tests covering PSL metadata, exact multi-level suffixes, wildcard rules, exception precedence, IP/single-label/IDN handling, expanded confusables, and length-gated edit distance.

---

## 2. Test & Benchmark Results

- **Complete Test Suite (`node --test tests/*.test.js`):** `72/72` passed (`10` suites, `0` failed, `0` skipped).
- **112-Case Regression Benchmark (`node scripts/evaluate-independent.js`):**
  - `TP=54, FP=0, TN=46, FN=3` | Precision `100.00%` | Recall `94.74%` | F1 `97.30%` | Specificity `100.00%` | Invalid Rejected `9/9`.
  - Remaining misses: `IND-047` (`xn--gogle-1qa.example` -> `goglea`, edit distance 2 on 6-char `google`), `IND-049` (`xn--pypal-1qa.example` -> `pypala`, edit distance 2 on 6-char `paypal`), and `IND-048` (invalid Punycode rejected by WHATWG `URL`).
- **104-Case Synthetic Held-Out Benchmark (`node scripts/evaluate-phase25.js`):**
  - `TP=49, FP=0, TN=45, FN=0` | Precision `100.00%` | Recall `100.00%` | F1 `100.00%` | Specificity `100.00%` | Invalid Rejected `10/10`.
- **Stage 1 Real-World Evaluator:** Ready in `scripts/evaluate-realworld.js`; no external real-world snapshot was downloaded automatically during Stage 2.

---

## 3. Security & Cost Compliance
- ₹0 budget, zero external network requests, zero new permissions (`["storage"]` only), and zero changes to UI or Phase 1–2.5 behavior.
