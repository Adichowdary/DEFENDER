/**
 * DEFENDER - Correlation-Based Risk Scoring Engine (Phase 2)
 *
 * Combines weighted findings, deterministic indicator correlation bonuses,
 * and benign-context dampening into an explainable 3-level risk assessment.
 *
 * Classifications:
 * - LOW_CONCERN:    "No obvious warning signs were identified."
 * - MEDIUM_CONCERN: "Some suspicious characteristics were found. Be careful."
 * - HIGH_CONCERN:   "Multiple significant warning signs were detected. Avoid entering sensitive information."
 */

export const RISK_LEVELS = Object.freeze({
  LOW: {
    code: "LOW_CONCERN",
    label: "LOW CONCERN",
    summary: "No obvious warning signs were identified.",
    action:
      "You can proceed with normal caution. Always double-check the web address before signing in or sharing sensitive details."
  },
  MEDIUM: {
    code: "MEDIUM_CONCERN",
    label: "MEDIUM CONCERN",
    summary: "Some suspicious characteristics were found. Be careful.",
    action:
      "Take a closer look at the website address and verify it through a trusted bookmark or official search result before entering personal information."
  },
  HIGH: {
    code: "HIGH_CONCERN",
    label: "HIGH CONCERN",
    summary:
      "Multiple significant warning signs were detected. Avoid entering sensitive information.",
    action:
      "Do not enter passwords, payment details, or personal information on this page. Close it or verify the site independently through an official source."
  }
});

export const STANDARD_DISCLAIMERS = Object.freeze([
  "Low concern does not guarantee that a website is safe.",
  "HTTPS encryption does not guarantee that a website is legitimate.",
  "Local rule-based analysis cannot detect every phishing attack.",
  "A suspicious indicator is not automatically proof of malicious intent."
]);

/**
 * Computes deterministic correlation bonuses and benign-context dampening.
 *
 * @param {Set<string>} ids
 * @param {object} counts
 * @param {object|null} context
 * @returns {{ delta: number, forceHigh: boolean, adjustments: Array<{reason: string, delta: number}> }}
 */
function evaluateCorrelations(ids, counts, context) {
  let delta = 0;
  let forceHigh = false;
  const adjustments = [];

  // Synergy 1: Unencrypted HTTP + sensitive/login keywords.
  if (
    ids.has("UNENCRYPTED_HTTP") &&
    (ids.has("PAIR_SENSITIVE_KEYWORDS") || ids.has("MULTIPLE_SENSITIVE_KEYWORDS"))
  ) {
    delta += 15;
    adjustments.push({
      reason: "Unencrypted HTTP combined with account/login keywords",
      delta: 15
    });
  }

  // Synergy 2: IDN/Punycode combined with brand impersonation or typosquatting.
  const hasIdn =
    ids.has("PUNYCODE_DOMAIN") ||
    ids.has("MIXED_SCRIPT_HOMOGRAPH") ||
    ids.has("CONFUSABLE_BRAND_HOMOGRAPH");
  const hasImpersonation =
    ids.has("TYPOSQUATTING_BRAND") ||
    ids.has("MISLEADING_SUBDOMAIN") ||
    ids.has("BRAND_IN_PATH_MISMATCH");

  if (hasIdn && hasImpersonation) {
    delta += 15;
    forceHigh = true;
    adjustments.push({
      reason: "Internationalized/look-alike domain combined with brand impersonation",
      delta: 15
    });
  }

  // Synergy 3: External redirect combined with IP, "@", or URL shortener.
  const hasRedirect =
    ids.has("EXTERNAL_REDIRECT_PARAM") || ids.has("SUSPICIOUS_REDIRECT_TARGET");
  const hasMasking =
    ids.has("IP_HOSTNAME_PUBLIC") ||
    ids.has("OBFUSCATED_IP_ADDRESS") ||
    ids.has("AT_SYMBOL_IN_AUTHORITY") ||
    ids.has("URL_SHORTENER");

  if (hasRedirect && hasMasking) {
    delta += 15;
    adjustments.push({
      reason: "External redirect combined with destination masking",
      delta: 15
    });
  }

  // Synergy 4: Unrelated domain with brand in path + multiple credential keywords.
  // A modest +8 bonus elevates brand+credential combos (12+12+8=32 -> MEDIUM_CONCERN)
  // while leaving single-brand articles/news paths at LOW_CONCERN.
  if (
    ids.has("BRAND_IN_PATH_MISMATCH") &&
    (ids.has("PAIR_SENSITIVE_KEYWORDS") || ids.has("MULTIPLE_SENSITIVE_KEYWORDS"))
  ) {
    delta += 8;
    adjustments.push({
      reason: "Brand in path on unrelated domain combined with credential keywords",
      delta: 8
    });
  }

  // Synergy 5: Double-slash path anomaly combined with credential keyword(s).
  // Bounded +8 adjustment lifts "https://site.com//redirect/signin" (20+8=28 -> MEDIUM_CONCERN)
  // while leaving double-slash paths without credential terms at LOW_CONCERN (20).
  if (
    ids.has("PATH_DOUBLE_SLASH") &&
    (ids.has("PAIR_SENSITIVE_KEYWORDS") ||
      ids.has("MULTIPLE_SENSITIVE_KEYWORDS") ||
      context?.hasCredentialKeywordInPath)
  ) {
    delta += 8;
    adjustments.push({
      reason: "Double-slash path anomaly combined with credential keyword",
      delta: 8
    });
  }

  // Synergy 6: Heavy URL encoding combined with credential keyword in path.
  // Bounded +13 adjustment lifts heavily encoded credential paths (12+13=25 -> MEDIUM_CONCERN)
  // while leaving normal /login pages (0) and benign encoded paths (12) at LOW_CONCERN.
  if (
    ids.has("HEAVY_URL_ENCODING") &&
    (ids.has("PAIR_SENSITIVE_KEYWORDS") ||
      ids.has("MULTIPLE_SENSITIVE_KEYWORDS") ||
      context?.hasCredentialKeywordInPath)
  ) {
    delta += 13;
    adjustments.push({
      reason: "Heavy URL encoding combined with credential keyword in path",
      delta: 13
    });
  }

  // Benign-context dampening: local developer server on localhost/loopback dev port
  // with zero strong indicators, no external redirect, and no credential keyword combos.
  const hasCredentialCombo =
    ids.has("PAIR_SENSITIVE_KEYWORDS") || ids.has("MULTIPLE_SENSITIVE_KEYWORDS");

  if (
    context?.isLocalHost &&
    ids.has("DEV_PORT_NUMBER") &&
    counts.strong === 0 &&
    !hasRedirect &&
    !hasCredentialCombo
  ) {
    const devDampening = ids.has("IP_HOSTNAME_LOCAL") ? -25 : -15;
    delta += devDampening;
    adjustments.push({
      reason: "Localhost developer environment context",
      delta: devDampening
    });
  }

  return { delta, forceHigh, adjustments };
}

/**
 * Calculates an explainable risk assessment from a list of findings.
 *
 * @param {Array<object>} findings - Findings returned by analyzeUrl().
 * @param {object|null} [context=null] - Optional AnalysisContext for dampening.
 * @returns {object} Risk assessment result.
 */
export function assessRisk(findings = [], context = null) {
  const safeFindings = Array.isArray(findings) ? findings : [];

  let baseScore = 0;
  let weakCount = 0;
  let moderateCount = 0;
  let strongCount = 0;
  const ids = new Set();

  for (const finding of safeFindings) {
    const weight = typeof finding.weight === "number" ? finding.weight : 0;
    baseScore += weight;
    if (finding.id) {
      ids.add(finding.id);
    }

    if (finding.severity === "strong") {
      strongCount += 1;
    } else if (finding.severity === "moderate") {
      moderateCount += 1;
    } else {
      weakCount += 1;
    }
  }

  const counts = {
    total: safeFindings.length,
    strong: strongCount,
    moderate: moderateCount,
    weak: weakCount
  };

  const { delta, forceHigh, adjustments } = evaluateCorrelations(
    ids,
    counts,
    context
  );
  const score = Math.max(0, Math.min(100, baseScore + delta));

  let level = RISK_LEVELS.LOW;

  if (
    forceHigh ||
    score >= 55 ||
    strongCount >= 2 ||
    (strongCount >= 1 && moderateCount >= 1)
  ) {
    level = RISK_LEVELS.HIGH;
  } else if (score >= 25 || strongCount === 1) {
    level = RISK_LEVELS.MEDIUM;
  }

  let breakdownText =
    safeFindings.length === 0
      ? "No suspicious URL patterns were triggered by local checks."
      : `Detected ${safeFindings.length} indicator${safeFindings.length === 1 ? "" : "s"} (${strongCount} strong, ${moderateCount} moderate, ${weakCount} weak) with a combined risk score of ${score}/100.`;

  if (adjustments.length > 0) {
    const adjSummary = adjustments
      .map((a) => `${a.delta > 0 ? "+" : ""}${a.delta} (${a.reason})`)
      .join("; ");
    breakdownText += ` Adjustments: ${adjSummary}.`;
  }

  return {
    riskCode: level.code,
    riskLabel: level.label,
    score,
    summary: level.summary,
    recommendedAction: level.action,
    breakdownText,
    counts,
    adjustments,
    findings: safeFindings,
    disclaimers: STANDARD_DISCLAIMERS
  };
}
