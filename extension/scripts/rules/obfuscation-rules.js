/**
 * DEFENDER - Encoding, Authority "@", & Redirect Parameter Rules (Phase 2)
 */

import { decodePercentSafely } from "../utils/url-decoder.js";
import { extractDomainParts } from "../data/public-suffixes.js";

const REDIRECT_PARAM_NAMES = new Set([
  "redirect",
  "redirect_uri",
  "redirect_url",
  "next",
  "url",
  "target",
  "dest",
  "destination",
  "continue",
  "return",
  "return_to",
  "returnto",
  "goto"
]);

/**
 * Evaluates authority "@" tricks, encoding obfuscation, path "//",
 * and external redirect query parameters.
 *
 * @param {object} context
 * @returns {Array<object>}
 */
export function evaluate(context) {
  const { validated, domainParts, queryParams } = context;
  const findings = [];

  // 1. "@" symbol in URL authority (userinfo).
  if (validated.username || validated.password) {
    findings.push({
      id: "AT_SYMBOL_IN_AUTHORITY",
      category: "obfuscation",
      indicator: 'Suspicious "@" symbol in web address',
      explanation: `This link includes an "@" sign before the domain (${validated.hostname}). Browsers ignore everything before the "@" and send you to the site after it, a classic trick to disguise where a link really goes.`,
      evidence: `Userinfo "${validated.username}" precedes host "${validated.hostname}"`,
      recommendation: "Do not trust links that use '@' before the real domain name.",
      severity: "strong",
      weight: 40
    });
  }

  // 2. Percent-encoding / double-encoding in path & query.
  const pathAndQuery = `${validated.pathname}${validated.search}`;
  const { hasDoubleEncoding } = decodePercentSafely(pathAndQuery, 2);

  if (hasDoubleEncoding) {
    findings.push({
      id: "DOUBLE_ENCODED_URL",
      category: "obfuscation",
      indicator: "Double-encoded characters in URL",
      explanation:
        "Parts of this link are encoded multiple times (%25...), which can be used to disguise where the link leads or bypass simple filters.",
      evidence: "Detected %25XX double-encoding sequence in path or query",
      recommendation: "Avoid following links with multi-layered encoding.",
      severity: "moderate",
      weight: 25
    });
  } else {
    const encodedMatches = pathAndQuery.match(/%[0-9a-fA-F]{2}/g) || [];
    const hasSuspiciousEncodedChars = /%40|%5c/i.test(pathAndQuery);
    if (
      encodedMatches.length >= 8 ||
      (hasSuspiciousEncodedChars && encodedMatches.length >= 3)
    ) {
      findings.push({
        id: "HEAVY_URL_ENCODING",
        category: "obfuscation",
        indicator: "Heavy URL encoding",
        explanation:
          "This link contains many percent-encoded characters, which can make the true destination harder to read.",
        evidence: `${encodedMatches.length} percent-encoded sequences in path/query`,
        recommendation: "Verify the destination before proceeding.",
        severity: "weak",
        weight: 12
      });
    }
  }

  // 3. Double slashes anywhere in path (including immediately after hostname).
  if (/\/\/+/.test(validated.pathname)) {
    findings.push({
      id: "PATH_DOUBLE_SLASH",
      category: "obfuscation",
      indicator: "Unusual double slashes in path",
      explanation:
        "The web address contains extra slashes (//) in its path, which can sometimes be used in redirect tricks.",
      evidence: `Path contains "//": ${validated.pathname.slice(0, 60)}`,
      recommendation: "Check whether the path is trying to redirect you elsewhere.",
      severity: "moderate",
      weight: 20
    });
  }

  // 4. Redirect parameter inspection (safe, bounded, never fetches target).
  for (const [rawKey, rawValue] of queryParams.entries()) {
    const key = rawKey.toLowerCase();
    if (!REDIRECT_PARAM_NAMES.has(key) || !rawValue) {
      continue;
    }

    const { decoded } = decodePercentSafely(rawValue, 2);
    if (!/^https?:\/\//i.test(decoded)) {
      continue;
    }

    let targetUrl;
    try {
      targetUrl = new URL(decoded);
    } catch {
      continue;
    }

    const targetHost = targetUrl.hostname.toLowerCase();
    const targetIsIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(targetHost) || targetHost.startsWith("[");
    const targetParts = extractDomainParts(targetHost, targetIsIp);

    const isExternalDomain =
      targetHost &&
      targetParts.registrableDomain !== domainParts.registrableDomain;

    if (!isExternalDomain) {
      continue;
    }

    if (targetIsIp || targetUrl.username) {
      findings.push({
        id: "SUSPICIOUS_REDIRECT_TARGET",
        category: "obfuscation",
        indicator: "Suspicious hidden redirect destination",
        explanation: `This link contains a "${rawKey}" parameter that redirects to a suspicious external target (${targetHost}).`,
        evidence: `Param "${rawKey}" redirects to "${targetHost}"`,
        recommendation: "Do not follow this redirect; go directly to the site you trust.",
        severity: "strong",
        weight: 35
      });
    } else {
      // Benign OAuth/SSO flows also use external redirects, so keep this weak on its own.
      findings.push({
        id: "EXTERNAL_REDIRECT_PARAM",
        category: "obfuscation",
        indicator: "External redirect parameter",
        explanation: `This link includes a "${rawKey}" parameter pointing to another website (${targetParts.registrableDomain}). Legitimate sign-in flows use redirects too, so verify both sites.`,
        evidence: `Param "${rawKey}" -> ${targetParts.registrableDomain}`,
        recommendation: "Make sure you trust both the starting site and the redirect destination.",
        severity: "weak",
        weight: 10
      });
    }
    break; // Report at most one redirect finding per URL to avoid over-counting.
  }

  return findings;
}
