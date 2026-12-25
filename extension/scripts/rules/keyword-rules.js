/**
 * DEFENDER - Word-Boundary Sensitive Keyword Rules (Phase 2)
 *
 * Uses word-boundary matching instead of raw substring checks to avoid
 * false positives (e.g., "cataloging" matching "login"), and separates
 * hostname/path keywords from search query parameters.
 */

import { decodePercentSafely } from "../utils/url-decoder.js";

const SENSITIVE_KEYWORDS = [
  "login", "signin", "sign-in", "log-in", "verify", "verification",
  "update", "secure", "security", "account", "banking", "wallet",
  "confirm", "password", "passcode", "suspend", "suspended", "urgent",
  "unlock", "billing", "invoice", "credential", "recover", "recovery",
  "webscr", "authenticate"
];

function matchesWordBoundary(text, keyword) {
  const escaped = keyword.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`(^|[^a-z0-9])${escaped}([^a-z0-9]|$)`, "i");
  return pattern.test(text);
}

/**
 * Counts distinct sensitive keywords in hostname + safely decoded path.
 *
 * @param {object} validated
 * @returns {string[]}
 */
export function findMatchedHostAndPathKeywords(validated) {
  const { decoded: decodedPath } = decodePercentSafely(validated.pathname || "", 1);
  const hostAndPath = `${validated.hostname}${decodedPath}`.toLowerCase();
  const matched = [];

  for (const keyword of SENSITIVE_KEYWORDS) {
    if (matchesWordBoundary(hostAndPath, keyword)) {
      matched.push(keyword);
    }
  }
  return matched;
}

/**
 * Evaluates combinations of sensitive/urgency keywords in hostname and path.
 *
 * @param {object} context
 * @returns {Array<object>}
 */
export function evaluate(context) {
  const matched = findMatchedHostAndPathKeywords(context.validated);

  if (matched.length >= 3) {
    return [
      {
        id: "MULTIPLE_SENSITIVE_KEYWORDS",
        category: "keywords",
        indicator: "Multiple account or urgency keywords",
        explanation: `The link combines several sensitive terms (${matched.slice(0, 4).join(", ")}), a pattern frequently seen in phishing links trying to rush users into signing in.`,
        evidence: `Matched terms in host/path: ${matched.join(", ")}`,
        recommendation: "Verify the website address independently before entering any password.",
        severity: "moderate",
        weight: 25
      }
    ];
  }

  if (matched.length === 2) {
    return [
      {
        id: "PAIR_SENSITIVE_KEYWORDS",
        category: "keywords",
        indicator: "Combination of account-related keywords",
        explanation: `The link includes multiple account-related words (${matched.join(", ")}). Verify the domain carefully before entering credentials.`,
        evidence: `Matched terms in host/path: ${matched.join(", ")}`,
        recommendation: "Check that the main domain is official before signing in.",
        severity: "weak",
        weight: 12
      }
    ];
  }

  return [];
}
