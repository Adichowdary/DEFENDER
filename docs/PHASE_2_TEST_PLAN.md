# DEFENDER — Phase 2 Test Plan (Planning Only)

> **Status:** Planning Only  
> **Test Runner:** Node.js built-in `node --test` (`node:test` + `node:assert/strict`) + Live Chrome CDP Verification  
> **Budget:** ₹0 (zero external test frameworks or services)

---

## 1. Testing Strategy

1. **Unit Tests (per module)**: Test `punycode.js`, `string-similarity.js`, `url-decoder.js`, `url-validator.js`, each rule module in `rules/`, and `risk-engine.js` independently.
2. **Integration Tests**: Run the full pipeline (`validateUrl` -> `analyzeUrl` -> `assessRisk`) against categorized synthetic URL suites (Positive, Negative, Edge Cases).
3. **Phase 1 Regression Tests**: All 30 existing Phase 1 tests in `tests/` must continue to pass without modification to expected safety guarantees.
4. **Live Chrome Verification**: Load the updated `extension/` in Google Chrome and verify zero console errors, `chrome.storage.local` persistence, and UI rendering.

---

## 2. Positive Test Scenarios (Should Flag Suspicious Characteristics)

| Category | Synthetic Test Case | Expected Rule(s) Triggered | Expected Minimum Classification |
|----------|--------------------|----------------------------|---------------------------------|
| **IDN Homograph** | `https://xn--pple-43d.com` (Cyrillic `а` + Latin `pple`) | `MIXED_SCRIPT_HOMOGRAPH`, `BRAND_IMPERSONATION` | `HIGH CONCERN` |
| **Typosquatting** | `https://paypa1-security.com/signin` | `TYPOSQUATTING_BRAND`, `SENSITIVE_KEYWORDS` | `MEDIUM` or `HIGH CONCERN` |
| **Brand in Subdomain** | `https://microsoft.com.verify-login.xyz` | `MISLEADING_SUBDOMAIN`, `HIGHER_RISK_TLD` | `HIGH CONCERN` |
| **Brand in Path** | `https://random-site.top/paypal/confirm-password` | `BRAND_IN_PATH_MISMATCH`, `MULTIPLE_SENSITIVE_KEYWORDS` | `MEDIUM` or `HIGH CONCERN` |
| **Obfuscated IP** | `http://2130706433/login` or `http://0x7f.0.0.1/admin` | `OBFUSCATED_IP_ADDRESS`, `UNENCRYPTED_HTTP` | `HIGH CONCERN` |
| **Open Redirect** | `https://example.com/auth?next=https%3A%2F%2F45.33.32.156%2Flogin` | `OPEN_REDIRECT_EXTERNAL`, `NESTED_IP_TARGET` | `MEDIUM` or `HIGH CONCERN` |
| **Combined Signals** | `http://example.com/login/verify/password` (HTTP + keywords) | `UNENCRYPTED_HTTP`, `MULTIPLE_SENSITIVE_KEYWORDS`, correlation bonus | `MEDIUM CONCERN` |

---

## 3. Negative Test Scenarios (False-Positive Prevention)

| Scenario | Synthetic Test Case | Expected Behavior |
|----------|--------------------|-------------------|
| **Single-Script IDN** | `https://münchen.de` | Pure Latin script; must **not** trigger `MIXED_SCRIPT_HOMOGRAPH`; stays `LOW` or mild `MEDIUM` at most. |
| **Substring Keyword Collision** | `https://example.com/cataloging/accountant-guide` | Word-boundary matching must **not** match `login` inside `cataloging` or `account` inside `accountant`; `LOW CONCERN`. |
| **Multi-Part Hosting Suffix** | `https://docs.my-project.github.io/guide` | Recognized via `public-suffixes.js`; must **not** trigger `EXCESSIVE_SUBDOMAINS`; `LOW CONCERN`. |
| **Local Developer Server** | `http://localhost:3000/dashboard` | Localhost + dev port dampening keeps this at `LOW CONCERN`. |
| **Legitimate Search Query** | `https://www.google.com/search?q=how+to+login+safely` | Query-only keyword context does not escalate; `LOW CONCERN`. |
| **Long Benign Marketing URL** | `https://shop.example.com/products/shoes?utm_source=newsletter&utm_medium=email&utm_campaign=winter_sale_2026_collection` | Query-length dampening avoids false `MEDIUM` concern; `LOW CONCERN`. |

---

## 4. Edge-Case & Security Scenarios

- **Empty / Whitespace / Non-string**: `""`, `"   "`, `null`, `undefined` -> clean validation error, no crash.
- **Dangerous Schemes**: `javascript:alert(1)`, `data:text/html,...`, `file:///etc/passwd` -> rejected by `url-validator.js`.
- **Deeply Nested Encoding**: `%2525252f` -> bounded decoding stops after 2 passes without infinite loops or high CPU usage.
- **Long Hostname / ReDoS Resistance**: 250+ character hostname with repeated hyphens -> completes in `< 15 ms` with no regex backtracking stall.
- **XSS in Redirect/Path**: `https://example.com/?next=<script>alert(1)</script>` -> safely neutralized in DOM via `textContent`.

---

## 5. Exit Criteria for Phase 2

Phase 2 will only be marked complete when:
1. All Phase 1 regression tests + all new Phase 2 unit/integration tests pass.
2. False-positive rate on the curated negative test suite is `0%` for `HIGH CONCERN`.
3. Average analysis time per URL is `< 15 ms`.
4. Live Chrome verification passes with `0` console errors and `0` new permissions required.
