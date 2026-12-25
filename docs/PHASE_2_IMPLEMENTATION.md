# DEFENDER — Phase 2 Implementation Documentation

## Overview
Phase 2 upgrades DEFENDER's local heuristic engine into a modular, correlation-aware URL analysis pipeline while preserving 100% local execution, ₹0 budget, Manifest V3 compatibility, and the existing simple popup, history, and settings UI.

## Implemented Modules

### Data Registries (`extension/scripts/data/`)
- **`brand-registry.js`**: Curated map of 16 high-value brands (`paypal`, `microsoft`, `google`, `apple`, `amazon`, `netflix`, `chase`, `wellsfargo`, `bankofamerica`, `dropbox`, `facebook`, `instagram`, `linkedin`, `github`, `stripe`, `citibank`) to their official registrable domains, plus `DECEPTIVE_TLD_TOKENS`.
- **`public-suffixes.js`**: Compact multi-part suffix matcher (`co.uk`, `com.au`, `github.io`, `vercel.app`, etc.) and `extractDomainParts(hostname, isIp)`.
- **`confusables.js`**: Cyrillic and Greek look-alike character mapping (`toAsciiSkeleton`) and per-label script detection (`detectLabelScripts`).

### Utilities (`extension/scripts/utils/`)
- **`punycode.js`**: Local RFC 3492 Punycode decoder (`decodePunycodeLabel`, `decodePunycodeHostname`) with label length bounds.
- **`string-similarity.js`**: Bounded Damerau-Levenshtein distance (`damerauLevenshtein`), visual substitution normalization (`normalizeVisualSubstitutions`), and `shannonEntropy`.
- **`url-decoder.js`**: Bounded recursive percent-decoder (`decodePercentSafely`, max 2 passes, max 2048 chars).

### Core Engine & Rules (`extension/scripts/`)
- **`url-validator.js`**: Enforces `MAX_URL_LENGTH = 4096` to prevent resource exhaustion and detects obfuscated IP notations (`isObfuscatedIp`) before `new URL()` normalization.
- **`url-analyzer.js`**: Builds `AnalysisContext` (`validated`, `domainParts`, `decodedHostname`, `queryParams`, `isLocalHost`) and runs 7 independent rule modules:
  1. `rules/ip-rules.js`: Obfuscated IP (`40`, strong), Public IP (`35`, strong), Local IP (`20`, moderate).
  2. `rules/idn-rules.js`: Mixed-script homograph (`40`, strong), Confusable brand homograph (`40`, strong), Legitimate single-script IDN (`10`, weak).
  3. `rules/impersonation-rules.js`: Misleading subdomain (`35`, strong), Typosquatting/visual substitution (`35`, strong), Brand in path mismatch (`12`, weak), Excessive hyphens on decoded label (`20`, moderate).
  4. `rules/structure-rules.js`: Excessive subdomains (`20`, moderate), Long hostname (`10`, weak), High-entropy label (`12`, weak), Path/host-aware URL length (`10` weak / `20` moderate).
  5. `rules/obfuscation-rules.js`: `@` in authority (`40`, strong), Double-encoding (`25`, moderate), Heavy encoding (`12`, weak), Path `//` (`20`, moderate), External redirect parameter (`10` weak; `35` strong if target is IP/`@`).
  6. `rules/keyword-rules.js`: Word-boundary matching in host/path (`12` weak for 2 terms; `25` moderate for 3+ terms).
  7. `rules/port-scheme-rules.js`: Explicit HTTP (`12`, weak), Dev port (`12`, weak) / Unusual port (`25`, moderate), Higher-risk TLD (`12`, weak), URL shortener (`12`, weak).
- **`risk-engine.js`**: Applies deterministic correlation bonuses (`+15` for HTTP + sensitive keywords; `+15` + `HIGH_CONCERN` for IDN + brand impersonation; `+15` for external redirect + IP/`@`/shortener) and localhost developer dampening (`-15`).

## Known Limitations
- Local URL analysis cannot detect phishing pages hosted on clean-looking, newly registered domains without structural/lexical anomalies.
- Benign redirects or single-script IDNs still surface informational `weak` notices so users can verify them, while staying `LOW CONCERN`.
- Real-world phishing detection accuracy is not claimed without evaluation against a live labeled dataset.
