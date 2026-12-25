/**
 * DEFENDER - Suspicious URL Analysis Engine (Phase 2 Orchestrator)
 *
 * Builds an immutable AnalysisContext from a validated URL and runs
 * independent, modular detection rule modules locally.
 *
 * Design guarantees:
 * - Zero external calls or paid threat-intelligence feeds.
 * - Backward-compatible analyzeUrl(validatedUrl) -> Finding[] signature.
 * - Plain-language explanations and technical evidence per finding.
 */

import { extractDomainParts } from "./data/public-suffixes.js";
import { decodePunycodeHostname } from "./utils/punycode.js";
import { evaluate as evaluateIpRules } from "./rules/ip-rules.js";
import { evaluate as evaluateIdnRules } from "./rules/idn-rules.js";
import { evaluate as evaluateImpersonationRules } from "./rules/impersonation-rules.js";
import { evaluate as evaluateStructureRules } from "./rules/structure-rules.js";
import { evaluate as evaluateObfuscationRules } from "./rules/obfuscation-rules.js";
import { evaluate as evaluateKeywordRules, findMatchedHostAndPathKeywords } from "./rules/keyword-rules.js";
import { evaluate as evaluatePortSchemeRules } from "./rules/port-scheme-rules.js";

const RULE_MODULES = [
  evaluateIpRules,
  evaluateIdnRules,
  evaluateImpersonationRules,
  evaluateStructureRules,
  evaluateObfuscationRules,
  evaluateKeywordRules,
  evaluatePortSchemeRules
];

/**
 * Builds a shared AnalysisContext for all Phase 2 rule modules.
 *
 * @param {object} validatedUrl
 * @returns {object}
 */
export function buildAnalysisContext(validatedUrl) {
  const isIp = Boolean(validatedUrl.isIPv4 || validatedUrl.isIPv6);
  const domainParts = extractDomainParts(validatedUrl.hostname, isIp);
  const decodedHostname = decodePunycodeHostname(validatedUrl.hostname);

  let queryParams;
  try {
    queryParams = new URLSearchParams(validatedUrl.search || "");
  } catch {
    queryParams = new URLSearchParams();
  }

  const isLocalHost =
    validatedUrl.hostname === "localhost" ||
    validatedUrl.hostname === "127.0.0.1" ||
    validatedUrl.hostname === "[::1]";

  const hasCredentialKeywordInPath =
    findMatchedHostAndPathKeywords(validatedUrl).length >= 1;

  return Object.freeze({
    validated: validatedUrl,
    domainParts,
    decodedHostname,
    queryParams,
    isLocalHost,
    hasCredentialKeywordInPath
  });
}

/**
 * Runs all local URL analysis rule modules on a validated URL object.
 *
 * @param {object} validatedUrl - Output from validateUrl() where valid === true.
 * @returns {Array<object>} List of detected findings.
 */
export function analyzeUrl(validatedUrl) {
  if (!validatedUrl || !validatedUrl.valid) {
    return [];
  }

  const context = buildAnalysisContext(validatedUrl);
  const findings = [];

  for (const evaluateRule of RULE_MODULES) {
    const result = evaluateRule(context);
    if (Array.isArray(result) && result.length > 0) {
      findings.push(...result);
    }
  }

  return findings;
}
