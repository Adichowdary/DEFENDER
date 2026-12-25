# DEFENDER — Phase 2.3 Independent Detection Validation

**Validation Date:** 2026-12-23  
**Held-Out Dataset:** [defender-independent-dataset.json](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/tests/fixtures/defender-independent-dataset.json) (112 new cases, 0% overlap with Phase 2.1 dataset)  
**Evaluator:** [evaluate-independent.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/scripts/evaluate-independent.js)  
**Test Suite:** `node --test tests/*.test.js` (**50/50 tests passing**, 7 suites, 187.07 ms)

---

## 1. Synthetic vs. Real-World Disclaimer
All metrics below were measured on a **112-entry synthetic held-out dataset** using reserved example domains and RFC 5737/3849 documentation IPs. They measure generalization across synthetic rules and edge cases, **not** real-world phishing detection accuracy on live internet traffic.

---

## 2. Dataset Composition (112 Cases)
- **Valid URLs evaluated for classification:** `103` (`57` suspicious, `46` benign)
- **Invalid / unsupported inputs:** `9`
- **Categories (10):** `legitimate` (18), `synthetic_phishing` (16), `typosquatting` (12), `unicode_punycode` (10), `obfuscated_ip` (10), `nested_redirect` (10), `long_legitimate` (6), `false_positive_challenge` (10), `adversarial` (11), `malformed_invalid` (9).

---

## 3. Measured Independent Validation Metrics

| Metric | Measured Value |
|---|---:|
| **True Positives (TP)** | 52 |
| **False Positives (FP)** | 1 |
| **True Negatives (TN)** | 45 |
| **False Negatives (FN)** | 5 |
| **Precision** | **98.11%** |
| **Recall** | **91.23%** |
| **F1 Score** | **94.55%** |
| **Specificity** | **97.83%** |
| **Invalid Input Rejection Rate** | **100.00%** (`9 / 9`) |
| **Average / Max Latency per URL** | `0.116 ms` / `2.316 ms` |
| **Duplicate Rule IDs on Single URL** | `0` |

### Confusion Matrix
| | Predicted Suspicious (`MEDIUM`/`HIGH`) | Predicted Benign (`LOW`) |
|---|---|---|
| **Actual Suspicious (57)** | **TP = 52** | **FN = 5** |
| **Actual Benign (46)** | **FP = 1** | **TN = 45** |

---

## 4. Per-Category Performance

| Category | Total | Passed Expected | TP | FP | TN | FN | Invalid Rejected |
|---|---:|---:|---:|---:|---:|---:|---:|
| `legitimate` | 18 | 18 | 0 | 0 | 18 | 0 | 0 |
| `synthetic_phishing` | 16 | 15 | 15 | 0 | 0 | 1 | 0 |
| `typosquatting` | 12 | 12 | 12 | 0 | 0 | 0 | 0 |
| `unicode_punycode` | 10 | 7 | 3 | 0 | 4 | 3 | 0 |
| `obfuscated_ip` | 10 | 10 | 10 | 0 | 0 | 0 | 0 |
| `nested_redirect` | 10 | 10 | 6 | 0 | 4 | 0 | 0 |
| `long_legitimate` | 6 | 6 | 0 | 0 | 6 | 0 | 0 |
| `false_positive_challenge` | 10 | 9 | 0 | 1 | 9 | 0 | 0 |
| `adversarial` | 11 | 10 | 6 | 0 | 4 | 1 | 0 |
| `malformed_invalid` | 9 | 9 | 0 | 0 | 0 | 0 | 9 |

---

## 5. Robustness & Stress Verification
- **4096-char boundary**: Accepted (`true`).
- **4097-char & 100,000-char inputs**: Rejected with `INPUT_TOO_LONG` in `0.012 ms` (`true`).
- **Deterministic scoring**: Identical serialized results across repeated runs (`true`).
- **Unicode & deep-encoding edge cases**: Empty `xn--` and 20-deep `%25` sequences handled cleanly without hangs or exceptions (`true`).

---

## 6. Identified Generalization Weaknesses & Recommended Improvements

1. **False Positive on `127.0.0.1:8080` (`IND-087`)**:
   - `http://127.0.0.1:8080/health` scored `29` (`MEDIUM_CONCERN`) because `IP_HOSTNAME_LOCAL` (`20`) + `UNENCRYPTED_HTTP` (`12`) + `DEV_PORT_NUMBER` (`12`) - `15` = `29`.
   - *Recommendation:* Increase localhost/loopback dev-server dampening when `IP_HOSTNAME_LOCAL` and `DEV_PORT_NUMBER` co-occur without strong/redirect signals.
2. **Hex-Encoded Keywords Evade `keyword-rules.js` (`IND-098`)**:
   - `https://example.com/%40evil.example/%6c%6f%67%69%6e` encodes `login` in hex (`%6c%6f%67%69%6e`), bypassing raw `pathname` keyword matching.
   - *Recommendation:* Run `keyword-rules.js` against safely percent-decoded path text (`decodePercentSafely`).
3. **Extended-Latin Diacritic Confusables (`IND-047`, `IND-049`)**:
   - `confusables.js` currently maps Cyrillic and Greek look-alikes, not extended-Latin diacritics (`ó`, `á`, `é`).
   - *Recommendation:* Add Unicode NFD normalization (`label.normalize("NFD").replace(/[\u0300-\u036f]/g, "")`) inside `toAsciiSkeleton` when comparing against protected brands.
4. **`PATH_DOUBLE_SLASH` + Single Credential Keyword (`IND-029`)**:
   - `https://example.com/portal//redirect.example/signin` scored `20` (`LOW_CONCERN`).
   - *Recommendation:* Consider a mild correlation bonus when `PATH_DOUBLE_SLASH` co-occurs with a credential keyword.
