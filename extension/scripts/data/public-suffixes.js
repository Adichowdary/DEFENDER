/**
 * DEFENDER - Public Suffix List (PSL) Aware Domain Extractor (Phase 2.6 Stage 2)
 *
 * Local compact PSL snapshot:
 * - Source: https://publicsuffix.org/list/public_suffix_list.dat
 * - Snapshot Date: 2026-12-25
 * - License: Mozilla Public License 2.0 (MPL-2.0)
 *
 * Supports official PSL exact, wildcard (*.) and exception (!) rules
 * with longest-match precedence for accurate registrable domain extraction.
 */

import { decodePunycodeHostname } from "../utils/punycode.js";

export const PSL_METADATA = Object.freeze({
  source: "publicsuffix.org",
  snapshotDate: "2026-12-25",
  license: "MPL-2.0"
});

export const EXACT_SUFFIXES = new Set([
  // Country-code second-level domains
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
  "co.in", "org.in", "net.in", "gov.in", "ac.in", "res.in", "edu.in",
  "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp",
  "com.br", "org.br", "gov.br", "net.br", "edu.br",
  "com.mx", "org.mx", "gob.mx", "edu.mx",
  "co.za", "org.za", "gov.za", "ac.za", "net.za",
  "com.sg", "org.sg", "edu.sg", "gov.sg", "net.sg",
  "co.nz", "org.nz", "govt.nz", "ac.nz", "net.nz",
  "com.cn", "org.cn", "edu.cn", "gov.cn", "net.cn",
  "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr",
  "co.id", "or.id", "go.id", "ac.id", "web.id",
  "com.tr", "org.tr", "gov.tr", "edu.tr", "net.tr",
  "com.tw", "org.tw", "gov.tw", "edu.tw",
  "com.hk", "org.hk", "gov.hk", "edu.hk",
  "co.il", "org.il", "gov.il", "ac.il",
  "com.ar", "org.ar", "gov.ar",
  // Common public/private hosting suffixes
  "github.io", "gitlab.io", "vercel.app", "netlify.app",
  "pages.dev", "workers.dev", "herokuapp.com", "blogspot.com",
  "wordpress.com", "appspot.com", "firebaseapp.com", "web.app",
  "s3.amazonaws.com", "azurewebsites.net", "cloudfront.net"
]);

// Wildcard PSL rules (stored without the leading "*.")
export const WILDCARD_SUFFIXES = new Set([
  "ck",
  "bd",
  "bn",
  "er",
  "fj",
  "jm",
  "kh",
  "kw",
  "mm",
  "np",
  "pg",
  "ye",
  "compute.amazonaws.com",
  "kawasaki.jp",
  "kobe.jp",
  "nagoya.jp",
  "sapporo.jp",
  "sendai.jp",
  "yokohama.jp"
]);

// Exception PSL rules (stored without the leading "!")
export const EXCEPTION_SUFFIXES = new Set([
  "www.ck",
  "city.kawasaki.jp",
  "city.kobe.jp",
  "city.nagoya.jp",
  "city.sapporo.jp",
  "city.sendai.jp",
  "city.yokohama.jp"
]);

/**
 * Resolves the number of public suffix labels for a list of domain labels
 * using PSL longest-match precedence: exception (!) > exact/wildcard > default (1).
 *
 * @param {string[]} labels
 * @returns {{ suffixLength: number, ruleType: string }}
 */
function resolvePublicSuffixLength(labels) {
  let bestLength = 1;
  let bestRuleType = "default";

  for (let i = 0; i < labels.length; i++) {
    const candidate = labels.slice(i).join(".");
    const candidateLen = labels.length - i;

    // 1. Exception rule (!label.suffix) -> suffix is candidateLen - 1
    if (EXCEPTION_SUFFIXES.has(candidate)) {
      return {
        suffixLength: Math.max(1, candidateLen - 1),
        ruleType: "exception"
      };
    }

    // 2. Exact rule
    if (EXACT_SUFFIXES.has(candidate) && candidateLen > bestLength) {
      bestLength = candidateLen;
      bestRuleType = "exact";
    }

    // 3. Wildcard rule (*.suffix): matches 1 label before the wildcard base
    if (i > 0) {
      const wildcardBase = labels.slice(i).join(".");
      const wildcardTotalLen = candidateLen + 1;
      if (WILDCARD_SUFFIXES.has(wildcardBase) && wildcardTotalLen > bestLength) {
        bestLength = wildcardTotalLen;
        bestRuleType = "wildcard";
      }
    }
  }

  return { suffixLength: bestLength, ruleType: bestRuleType };
}

/**
 * Splits a normalized hostname into registrable domain and subdomain parts
 * using PSL-aware matching (handles ASCII and Punycode/IDN hostnames).
 *
 * @param {string} hostname
 * @param {boolean} [isIp=false]
 * @returns {{ registrableDomain: string, secondLevelLabel: string, tld: string, subdomainLabels: string[], publicSuffixRuleType: string }}
 */
export function extractDomainParts(hostname, isIp = false) {
  if (!hostname || isIp) {
    return {
      registrableDomain: hostname || "",
      secondLevelLabel: "",
      tld: "",
      subdomainLabels: [],
      publicSuffixRuleType: isIp ? "ip" : "none"
    };
  }

  const normalized = hostname.toLowerCase().replace(/\.$/, "");
  const asciiLabels = normalized.split(".").filter(Boolean);
  if (asciiLabels.length <= 1) {
    return {
      registrableDomain: normalized,
      secondLevelLabel: asciiLabels[0] || "",
      tld: "",
      subdomainLabels: [],
      publicSuffixRuleType: "single_label"
    };
  }

  // Decode Punycode labels for PSL matching if needed, keeping ASCII labels for output.
  const decodedLabels = decodePunycodeHostname(normalized).split(".").filter(Boolean);
  const matchLabels =
    decodedLabels.length === asciiLabels.length ? decodedLabels : asciiLabels;

  const { suffixLength, ruleType } = resolvePublicSuffixLength(matchLabels);

  const effectiveSuffixLen = Math.min(suffixLength, asciiLabels.length);
  const tld = asciiLabels.slice(-effectiveSuffixLen).join(".");
  const registrableStart = Math.max(0, asciiLabels.length - (effectiveSuffixLen + 1));
  const registrableDomain = asciiLabels.slice(registrableStart).join(".");
  const secondLevelLabel =
    asciiLabels.length > effectiveSuffixLen ? asciiLabels[registrableStart] : "";
  const subdomainLabels = asciiLabels.slice(0, registrableStart);

  return {
    registrableDomain,
    secondLevelLabel,
    tld,
    subdomainLabels,
    publicSuffixRuleType: ruleType
  };
}
