# DEFENDER — Phase 2.1 Detection Quality Evaluation Report

**Evaluation Date:** 2026-12-23  
**Dataset:** [defender-evaluation-dataset.json](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/tests/fixtures/defender-evaluation-dataset.json) (44 synthetic entries)  
**Evaluator:** [evaluate-detection.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/scripts/evaluate-detection.js)  
**Test Suite:** `node --test tests/*.test.js` (**45/45 tests passing**, 6 suites, 221.63 ms)

---

## 1. Synthetic vs. Real-World Disclaimer
All metrics below were measured on a **44-entry synthetic evaluation dataset** using reserved example domains (`example.com`, `example.org`, `localhost`, etc.). They **do not** represent real-world phishing detection accuracy, which requires evaluation against a large, live, independently labeled URL corpus.

---

## 2. Dataset Composition
- **Total entries:** 44
- **Valid URLs evaluated for classification:** 38 (23 `suspicious`, 15 `benign`)
- **Invalid / dangerous-scheme inputs evaluated for rejection:** 6 (`""`, `http://`, `javascript:alert(1)`, `data:text/html,...`, `file:///etc/passwd`, `https://example..com`)
- **Categories covered:** `legitimate`, `synthetic_phishing`, `typosquatting`, `unicode_punycode`, `obfuscated_ip`, `redirect_parameter`, `malformed_invalid`, `edge_case_fp`

---

## 3. Measured Evaluation Metrics

### Binary Classification (Valid URLs: `MEDIUM_CONCERN` / `HIGH_CONCERN` = Positive, `LOW_CONCERN` = Negative)
- **True Positives (TP):** `21`
- **False Positives (FP):** `0`
- **True Negatives (TN):** `15`
- **False Negatives (FN):** `2`
- **Precision:** `100.00%` (`21 / 21`)
- **Recall:** `91.30%` (`21 / 23`)
- **F1 Score:** `95.45%`

### Confusion Matrix
| | Predicted Suspicious (`MEDIUM`/`HIGH`) | Predicted Benign (`LOW`) |
|---|---|---|
| **Actual Suspicious (23)** | **TP = 21** | **FN = 2** |
| **Actual Benign (15)** | **FP = 0** | **TN = 15** |

### Input Validation
- **Invalid / Dangerous Inputs Rejected:** `6 / 6` (`100%`)

---

## 4. Per-Rule Independent Evaluation

| Rule ID | Triggered Total | TP Hits | FP Hits | Expected Count | Missed Count |
|---|---:|---:|---:|---:|---:|
| `AT_SYMBOL_IN_AUTHORITY` | 2 | 2 | 0 | 2 | 0 |
| `BRAND_IN_PATH_MISMATCH` | 1 | 1 | 0 | 1 | 0 |
| `DEV_PORT_NUMBER` | 1 | 0 | 1* | 1 | 0 |
| `DOUBLE_ENCODED_URL` | 1 | 1 | 0 | 1 | 0 |
| `EXCESSIVE_HYPHENS` | 1 | 1 | 0 | 1 | 0 |
| `EXCESSIVE_SUBDOMAINS` | 1 | 1 | 0 | 1 | 0 |
| `EXTERNAL_REDIRECT_PARAM` | 2 | 1 | 1* | 2 | 0 |
| `HIGHER_RISK_TLD` | 1 | 1 | 0 | 1 | 0 |
| `IP_HOSTNAME_PUBLIC` | 3 | 3 | 0 | 3 | 0 |
| `MISLEADING_SUBDOMAIN` | 1 | 1 | 0 | 1 | 0 |
| `MIXED_SCRIPT_HOMOGRAPH` | 2 | 2 | 0 | 2 | 0 |
| `MULTIPLE_SENSITIVE_KEYWORDS` | 4 | 4 | 0 | 3 | 0 |
| `OBFUSCATED_IP_ADDRESS` | 3 | 3 | 0 | 3 | 0 |
| `PAIR_SENSITIVE_KEYWORDS` | 4 | 4 | 0 | 3 | 0 |
| `PATH_DOUBLE_SLASH` | 0 | 0 | 0 | 1 | **1** |
| `PUNYCODE_DOMAIN` | 2 | 0 | 2* | 2 | 0 |
| `SUSPICIOUS_REDIRECT_TARGET` | 1 | 1 | 0 | 1 | 0 |
| `TYPOSQUATTING_BRAND` | 4 | 4 | 0 | 4 | 0 |
| `UNENCRYPTED_HTTP` | 6 | 5 | 1* | 5 | 0 |
| `UNUSUAL_PORT_NUMBER` | 2 | 2 | 0 | 2 | 0 |
| `URL_SHORTENER` | 1 | 1 | 0 | 1 | 0 |

*\*Note: `DEV_PORT_NUMBER`, `UNENCRYPTED_HTTP` (on `localhost:3000`), `EXTERNAL_REDIRECT_PARAM` (on benign OAuth), and `PUNYCODE_DOMAIN` (on single-script IDNs) fired as intended `weak` informational notices without causing any `MEDIUM`/`HIGH` false positives (`FP = 0`).*

---

## 5. Identified Weaknesses (Uncovered Without Modifying Rules)

1. **`PATH_DOUBLE_SLASH` misses leading `//` right after the hostname (`EVAL-019`)**
   - **URL:** `https://example.com//evil.example/login/verify`
   - **Cause:** `obfuscation-rules.js` checks `/\/\/+/.test(validated.pathname.slice(1))`. Because `pathname` begins with `/`, `.slice(1)` strips the first slash and leaves only `/evil.example/...`, so the leading `//` is never matched.
   - **Impact:** Caused **False Negative #1** (`LOW_CONCERN`, score `12`).

2. **Brand-in-path + credential keywords falls 1 point short of `MEDIUM_CONCERN` (`EVAL-038`)**
   - **URL:** `https://evil.example/paypal/verify/account`
   - **Cause:** `BRAND_IN_PATH_MISMATCH` (`12`) + `PAIR_SENSITIVE_KEYWORDS` (`12`) = `24`, just below the `25` threshold, and `risk-engine.js` has no correlation bonus for `BRAND_IN_PATH_MISMATCH` + sensitive keywords.
   - **Impact:** Caused **False Negative #2** (`LOW_CONCERN`, score `24`).

---

## 6. Recommended Improvements (For Future Phase 2.2)
1. **Fix `PATH_DOUBLE_SLASH` regex** in `extension/scripts/rules/obfuscation-rules.js` to test `validated.pathname.startsWith("//") || /\/\/+/.test(validated.pathname.slice(1))` (or `/\/\/+/.test(validated.pathname)`).
2. **Add a correlation bonus in `risk-engine.js`** when `BRAND_IN_PATH_MISMATCH` co-occurs with `PAIR_SENSITIVE_KEYWORDS` or `MULTIPLE_SENSITIVE_KEYWORDS` (`+15` synergy bonus).
3. **Expand the evaluation dataset** over time with additional multi-language IDNs and edge-case CDN/SaaS URLs as new rules are added.
