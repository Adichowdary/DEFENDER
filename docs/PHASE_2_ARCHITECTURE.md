# DEFENDER — Phase 2 Modular Architecture Plan

> **Status:** Planning Only (No Phase 2 code implemented)  
> **Constraint:** Vanilla JavaScript (ES Modules), Chrome Manifest V3, Zero external dependencies

---

## 1. Recommended Folder & Module Structure

To keep Phase 2 maintainable and easy to learn from, `url-analyzer.js` should evolve from a single file into a clean **orchestrator** that runs independent rule modules and data registries:

```text
extension/
  scripts/
    url-validator.js          # Validates & extracts raw + normalized URL metadata
    url-analyzer.js           # Builds AnalysisContext & runs registered rule modules
    risk-engine.js            # Weighted scoring, synergy rules, dampening, explanations

    data/
      brand-registry.js       # Curated protected brands -> official domains map
      public-suffixes.js      # Compact multi-part TLD & hosting suffix table
      confusables.js          # Common Unicode homoglyph -> ASCII skeleton map

    utils/
      punycode.js             # Local RFC 3492 Punycode -> Unicode decoder
      string-similarity.js    # Bounded Damerau-Levenshtein & entropy helpers
      url-decoder.js          # Safe bounded recursive percent-decoder

    rules/
      ip-rules.js             # IPv4/IPv6 + obfuscated hex/octal/decimal IP checks
      idn-rules.js            # Punycode, mixed-script, & confusable skeleton checks
      impersonation-rules.js  # Brand mismatch, typosquatting, & misleading subdomains
      structure-rules.js      # Subdomain depth, hyphens, entropy, & URL/host length
      obfuscation-rules.js    # @ authority, double-encoding, & open-redirect params
      keyword-rules.js        # Word-boundary sensitive/urgency keyword combinations
      port-scheme-rules.js    # Explicit HTTP, unusual/dev ports, & shortener domains
```

---

## 2. Standard Rule & Context Contracts

### 2.1 `AnalysisContext` (computed once per scan)
`url-analyzer.js` builds an immutable `context` object from `validateUrl(input)` so individual rules never duplicate parsing logic:
- `validated`: full output from `validateUrl()` (including `rawHost`, `normalizedUrl`, `hostname`, `protocol`, `port`, `pathname`, `search`, `username`, `password`, `assumedScheme`, `isIPv4`, `isIPv6`, `isPunycode`).
- `domainParts`: `{ registrableDomain, secondLevelLabel, tld, subdomainLabels }` computed using `public-suffixes.js`.
- `decodedHostname`: Unicode representation via `punycode.js`.
- `decodedPathAndQuery`: safely decoded up to 2 passes via `url-decoder.js`.
- `queryParams`: parsed `URLSearchParams` entries for redirect inspection.

### 2.2 Rule Module Interface
Every rule module exports a pure function:
```js
/**
 * @param {AnalysisContext} context
 * @returns {Array<Finding>}
 */
export function evaluate(context) { ... }
```
Each `Finding` object preserves Phase 1 compatibility and adds optional `category` and `evidence` fields:
```js
{
  id: "MIXED_SCRIPT_HOMOGRAPH",
  category: "idn",
  indicator: "Look-alike mixed-alphabet domain",
  explanation: "This web address mixes letters from different alphabets...",
  severity: "strong", // "weak" | "moderate" | "strong"
  weight: 40
}
```

---

## 3. Backward Compatibility with Phase 1

- **`popup/popup.js`** and **`storage/history.js`** only depend on:
  - `validateUrl(rawInput)`
  - `analyzeUrl(validatedUrl)`
  - `assessRisk(findings)`
- Because `validateUrl`, `analyzeUrl`, and `assessRisk` keep their exact function signatures and return shapes, **zero breaking changes** are required in `popup.js`, `history.js`, `settings.js`, or `manifest.json`.
- `manifest.json` continues to require **only `"storage"`** permission and the same strict Content Security Policy.

---

## 4. Performance & Security Design

- **Performance Budget**: All rules are pure synchronous string/map/math operations; target execution time is **< 10 ms per URL** on standard hardware.
- **Safety**:
  - `url-decoder.js` caps recursion depth (max 2 passes) and input length to prevent CPU/memory spikes on malformed inputs.
  - No `eval()`, no `new Function()`, no `innerHTML`, and no `fetch()` calls.
  - All data files (`brand-registry.js`, `public-suffixes.js`, `confusables.js`) are bundled locally as static ES modules.
