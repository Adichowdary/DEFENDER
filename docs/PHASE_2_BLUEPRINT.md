# DEFENDER — Phase 2 Blueprint: Advanced Detection Engine (Planning Only)

> **Status:** Planning & Audit Only (No Phase 2 code implemented)  
> **Budget:** ₹0 (100% local, free, open-source Vanilla JS; zero external APIs or paid services)

---

## 1. Phase 1 Codebase Audit

A review of the existing Phase 1 modules ([url-validator.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/url-validator.js), [url-analyzer.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/url-analyzer.js), [risk-engine.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/scripts/risk-engine.js), and [history.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/extension/storage/history.js)) confirms a clean, secure Manifest V3 foundation, while revealing specific detection and scoring limitations in the current 10 rule categories:

| # | Phase 1 Rule / Module | Current Implementation | Identified Limitations |
|---|-----------------------|------------------------|------------------------|
| 1 | **IP Hostname** (`checkIpHostname`) | Checks `isIPv4` / `isIPv6` after `new URL()` normalization; separates local/private IPs from public IPs. | Does not detect **obfuscated IP notations** in the raw input (e.g., decimal `2130706433`, hex `0x7f.0.0.1`, octal `0177.0.0.1`) before `new URL()` normalizes them, missing an intentional obfuscation signal. |
| 2 | **Punycode / IDN** (`checkPunycodeDomain`) | Flags any `xn--` label or non-ASCII host equally as `moderate` (weight 25). | Does not decode Punycode back to Unicode to check **script mixing** (e.g., Cyrillic `а` mixed with Latin `pple.com`). Legitimate single-script IDNs (e.g., `münchen.de`) receive the same penalty as mixed-script homograph attacks. |
| 3 | **Misleading Hostname** (`checkMisleadingHostname`) | Exact-matches subdomain labels against 18 `DECEPTIVE_SUBDOMAIN_TOKENS` and flags `>= 3` hyphens in the second-level label. | Misses **typosquatting** (e.g., `paypa1.com`, `microsft.com`), **homoglyph substitutions** (`rn` for `m`, `0` for `o`), and **brand-in-path** impersonation (e.g., `evil.xyz/paypal/login`). |
| 4 | **Excessive Subdomains** (`checkExcessiveSubdomains`) | Strips `www` and checks a static 16-entry `MULTI_PART_TLDS` set; flags `>= 3` remaining subdomains. | Static 16-entry TLD list misses many real multi-part suffixes (e.g., `.com.sg`, `.edu.au`, `.vercel.app`, `.herokuapp.com`), which can cause false positives on legitimate hosted apps. |
| 5 | **URL Length** (`checkUrlLength`) | Fixed thresholds (`> 100` weak, `> 200` moderate) on total `normalizedUrl.length`. | Does not distinguish long **path/hostname** segments from long benign **query strings** (e.g., legitimate UTM/search/OAuth state parameters). |
| 6 | **`@` Symbol** (`checkAtSymbol`) | Flags `username` or `password` in URL authority (`strong`, weight 40). | Solid for authority `@`, but does not inspect **encoded `@` (`%40`) inside redirect parameters** or deceptive `https://brand.com@` prefixes combined with IP/port tricks. |
| 7 | **Encoded Patterns** (`checkEncodedPatterns`) | Regex check for `%25XX` double-encoding and `>= 8` `%XX` sequences. | Does not **recursively decode** path/query values to inspect hidden nested URLs (e.g., `?next=https%3A%2F%2Fevil.com`) or detect base64-encoded redirect payloads. |
| 8 | **Sensitive Keywords** (`checkSuspiciousKeywords`) | Uses `target.includes(keyword)` across hostname + path + search for 26 terms; triggers at 2+ or 3+ matches. | Substring `.includes()` can false-positive on unrelated words (e.g., `catalogin`, `accountant`, `secureserver`). Also treats keywords in query strings (`?q=login+verify`) identically to keywords in the hostname. |
| 9 | **Unusual Ports** (`checkUnusualPort`) | Distinguishes `80`/`443`, 7 `COMMON_DEV_PORTS`, and all other ports. | Treats `localhost:3000` the same as `evil.com:3000`; does not differentiate administrative/database ports (e.g., `22`, `3389`, `3306`) or known proxy/backdoor ports. |
| 10 | **Hostname & Path Anomalies** (`checkHostnameAndPathAnomalies`) | Flags explicit `http:`, `//` in path, 12 `HIGHER_RISK_TLDS`, and `hostname.length > 50`. | No **entropy / randomness** check for DGA-like domains (`x9k2m8q7z.com`), no **open-redirect query parameter** detection (`?redirect=`, `?url=`, `?next=`), and no **URL shortener** awareness. |
| 11 | **Risk Engine** (`assessRisk`) | Simple additive sum of weights capped at 100, plus `strongCount`/`moderateCount` thresholds. | No **indicator correlation** (e.g., `HTTP` + `Sensitive Keywords` is far riskier than `HTTP` + `Long URL`) and no **benign-context dampening**. |

---

## 2. Proposed Phase 2 Advanced Detection Techniques

All Phase 2 techniques will run **100% locally in Vanilla JavaScript** with zero network requests and zero external dependencies.

### 2.1 Unicode & IDN Homograph Detection
- **Local Punycode Decoder**: Implement RFC 3492 Punycode decoding (`xn--...` -> Unicode) in a local utility so both raw Unicode and Punycode inputs are inspected identically.
- **Mixed-Script Detection**: Inspect Unicode code-point ranges per domain label (Latin, Cyrillic, Greek, Arabic, Han, etc.).
  - *Single non-Latin script* (e.g., pure German `münchen.de` or pure Japanese): keep as `weak` informational notice (reduces false positives).
  - *Mixed scripts within the same label* (e.g., Latin + Cyrillic `pаypal.com`): flag as `strong` (`MIXED_SCRIPT_HOMOGRAPH`).
- **Confusable Skeleton Comparison**: Map common look-alike characters (Cyrillic `а, е, о, р, с, х, і` -> Latin `a, e, o, p, c, x, i`) to a canonical ASCII "skeleton" and compare against a local list of high-value target brands.

### 2.2 Phishing & Brand Impersonation Patterns
- **Curated Brand-to-Official-Domain Registry**: Store a small, maintainable local map (e.g., `paypal -> ["paypal.com"]`, `microsoft -> ["microsoft.com", "live.com", "office.com", "microsoftonline.com"]`, `google -> ["google.com", "accounts.google.com"]`).
- **Typosquatting / Edit-Distance Check**: Compute bounded Damerau-Levenshtein distance (`distance === 1` or `2`) between the registrable domain label and protected brand names (only for brand names `>= 5` characters to avoid short-word collisions).
- **Visual Substitution Patterns**: Detect `rn` -> `m`, `vv` -> `w`, `0` -> `o`, `1` -> `l`/`i` substitutions on protected brand names.
- **Brand Mismatch in Subdomain or Path**: Flag when a protected brand appears in a subdomain or path while the registrable domain is *not* in that brand's official domain list.

### 2.3 Suspicious Hostname & Subdomain Structures
- **Compact Public Suffix Matcher**: Replace the 16-entry `MULTI_PART_TLDS` set with a structured local suffix table (covering common ccTLD second-level rules like `*.uk`, `*.au`, `*.jp`, `*.in`, `*.br`, plus common hosting platforms like `github.io`, `vercel.app`, `netlify.app`, `pages.dev`).
- **Label Entropy & Randomness Heuristics**: Calculate Shannon entropy and digit-to-letter ratio on non-brand domain labels (`length >= 10`) to detect auto-generated phishing/DGA hostnames while exempting known CDN/hash patterns when clearly in a static asset subdomain.

### 2.4 URL Encoding & Obfuscation
- **Bounded Recursive Decoding**: Safely decode percent-encoding up to 2 passes in memory (`decodeURIComponent` inside `try/catch`) to reveal hidden payloads without ever executing them.
- **Open-Redirect Parameter Inspection**: Check common redirect query keys (`redirect`, `redirect_uri`, `next`, `url`, `target`, `dest`, `continue`, `return`) for external `http://` or `https://` URLs pointing to a different domain—especially when combined with `@` or IP hostnames.
- **URL Shortener Awareness**: Flag known public URL shortener domains (`bit.ly`, `tinyurl.com`, `t.co`, `ow.ly`, `is.gd`, etc.) as a `weak` informational indicator ("Destination is hidden behind a link shortener") without calling the shortener.

### 2.5 IP Address & Unusual Port Patterns
- **Raw IP Obfuscation Check**: Inspect `rawHost` *before* `new URL()` normalization for hex (`0x`), octal (`0177.`), or single-integer (`2130706433`) IPv4 representations. If `new URL()` resolves `rawHost` to an IPv4 address while `rawHost` did not look like standard dotted-quad, flag `OBFUSCATED_IP_ADDRESS` (`strong`).
- **Context-Aware Port Categorization**:
  - Standard (`80`, `443`): no finding.
  - Local Dev (`3000`, `5173`, `8000`, `8080`, `8443`): `weak` on `localhost`/`127.0.0.1`/private IPs; `moderate` on public domains.
  - Sensitive/Unusual (`22`, `23`, `3306`, `3389`, `4444`, `1337`, etc.): `moderate` to `strong`.

### 2.6 Combined Suspicious Indicators (Correlation Rules)
Instead of treating every indicator in isolation, Phase 2 introduces **synergy rules** that trigger when dangerous combinations co-occur:
- `UNENCRYPTED_HTTP` + `SENSITIVE_KEYWORDS` -> adds correlation finding (`UNENCRYPTED_CREDENTIAL_PAGE`, `moderate`).
- `PUNYCODE_DOMAIN` + `BRAND_IMPERSONATION` -> escalates to `HIGH CONCERN`.
- `OPEN_REDIRECT_PARAM` + (`IP_HOSTNAME` or `AT_SYMBOL`) -> escalates to `HIGH CONCERN`.

---

## 3. Improved Explainable Risk-Scoring System

Phase 2 retains the three clear user-facing classifications (`LOW CONCERN`, `MEDIUM CONCERN`, `HIGH CONCERN`) while upgrading the scoring model:
1. **Base Score**: Sum of rule weights (weak: 8–15, moderate: 18–28, strong: 35–45).
2. **Synergy Bonus**: `+15` to `+25` when correlated high-risk pairs co-occur (capped at 100).
3. **False-Positive Dampening**: `-10` to `-15` (never below 0) when strong benign context exists (e.g., local loopback `localhost` on a dev port, or single-script IDN with no brand/keyword/redirect indicators).
4. **Explainability**: Every synergy bonus or dampening adjustment is recorded as a plain-language note in `assessment.breakdownText` so users and learners can see *exactly* how the score was calculated.

---

## 4. False-Positive Reduction Strategy

- **Word-Boundary Keyword Matching**: Replace `target.includes(keyword)` with token/boundary matching (`/(^|[^a-z0-9])keyword([^a-z0-9]|$)/i`) so words like `cataloging` or `accountant` do not match `login` or `account`.
- **Path vs. Query Separation**: Weight sensitive keywords in the **hostname** or **path** higher than keywords inside search query parameters (e.g. `?q=login`).
- **Single-Script IDN Allowance**: Do not penalize pure single-script international domains as heavily as mixed-script homographs.
- **Local Development Exemption**: Keep `http://localhost:3000` or `http://127.0.0.1:5173` at `LOW CONCERN` unless combined with external redirect or `@` tricks.

---

## 5. Preserving the Simple, Accessible UI

- The popup (`popup.html`) keeps its exact 3-part layout: **Check a website** -> **Risk Banner + Indicators + Recommended Action** -> **Home / History / Settings**.
- New Phase 2 indicators use the exact same `{ id, indicator, explanation, severity, weight }` card format with plain English suitable for students, parents, and ordinary users.
- No technical jargon (e.g., explain "mixed-script homograph" as *"Uses look-alike letters from different alphabets to imitate another website"*).

---

## 6. Implementation Order, Benefits & Limitations

### Recommended Implementation Order
1. **Utilities & Data** (`public-suffix.js`, `punycode.js`, `string-similarity.js`, `brand-registry.js`).
2. **Validator Enhancements** (`url-validator.js` raw IP obfuscation & host metadata).
3. **Modular Rule Files** (`extension/scripts/rules/*` splitting the 10+ rules cleanly).
4. **Correlation & Dampening in Risk Engine** (`risk-engine.js`).
5. **Phase 2 Automated Test Suite** (`tests/*.test.js`).
6. **Live Chrome Verification**.

### Expected Benefits & Honest Limitations
- **Benefits**: Stronger coverage of homograph, typosquatting, obfuscated IP, and open-redirect phishing patterns while reducing false positives on legitimate international and developer URLs.
- **Limitations**: Local static analysis still cannot detect brand-new clean-looking domains without URL anomalies, compromised legitimate websites, or zero-day phishing pages whose URLs look completely normal. Detection accuracy will only be reported after running and measuring the Phase 2 test suite.
