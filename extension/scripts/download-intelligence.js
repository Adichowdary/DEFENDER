/**
 * DEFENDER - Download Intelligence & Explainable Risk Scoring (Phase 3.4 Upgrade)
 *
 * Combines file-level static indicators (from the local Python agent) with
 * Chrome download behavior metadata to produce an explainable risk level:
 *   LOW | MEDIUM | HIGH | CRITICAL
 *
 * Anti-false-positive rules:
 * - Never assigns HIGH or CRITICAL merely because a file is an executable,
 *   an installer, has "startup" in its name, is automatic, or is large.
 * - Never presents heuristic predictions as confirmed malware detection.
 */

const SEVERITY_WEIGHTS = Object.freeze({
  weak: 10,
  moderate: 25,
  strong: 40
});

const PERSISTENCE_INDICATOR_IDS = new Set([
  "STARTUP_FILENAME_PATTERN",
  "STARTUP_FOLDER_REFERENCE",
  "REGISTRY_PERSISTENCE_REFERENCE",
  "SCHEDULED_TASK_COMMAND",
  "SERVICE_OR_WMI_PERSISTENCE",
  "ARCHIVE_STARTUP_SCRIPT"
]);

const SEVERE_DISGUISE_IDS = new Set([
  "EXECUTABLE_DISGUISED_AS_DOCUMENT",
  "EXECUTABLE_DISGUISED_AS_MEDIA",
  "SCRIPT_DISGUISED_AS_MEDIA",
  "RTLO_FILENAME_SPOOFING",
  "ARCHIVE_DOUBLE_EXTENSION"
]);

/**
 * Computes an explainable download risk prediction from local indicators & metadata.
 *
 * @param {object} input
 * @returns {object}
 */
export function assessDownloadRisk(input = {}) {
  const indicators = Array.isArray(input.indicators) ? [...input.indicators] : [];
  const reasons = Array.isArray(input.reasons) ? input.reasons : [];

  // Add corroborated burst exe+script indicator when both appear in the same burst.
  if (input.burstHasExeAndScript) {
    indicators.push({
      id: "BURST_EXE_AND_SCRIPT",
      severity: "moderate",
      explanation: "Both executable and script files were downloaded in the same short burst."
    });
  }

  let rawScore = 0;
  let weakCount = 0;
  let moderateCount = 0;
  let strongCount = 0;
  let hasPersistence = false;
  let hasSevereDisguise = false;

  for (const ind of indicators) {
    const sev = ind?.severity || "weak";
    rawScore += SEVERITY_WEIGHTS[sev] ?? 10;
    if (sev === "strong") strongCount += 1;
    else if (sev === "moderate") moderateCount += 1;
    else weakCount += 1;

    if (PERSISTENCE_INDICATOR_IDS.has(ind?.id)) {
      hasPersistence = true;
    }
    if (SEVERE_DISGUISE_IDS.has(ind?.id)) {
      hasSevereDisguise = true;
    }
  }

  // Mild context adjustment if download was both automatic AND from a suspicious URL.
  if (input.isUnexpected && input.urlRiskCode === "HIGH_CONCERN") {
    rawScore += 15;
  } else if (reasons.includes("MULTIPLE_BURST_DOWNLOADS")) {
    rawScore += 10;
  }

  const score = Math.min(100, rawScore);
  const meaningfulCount = moderateCount + strongCount;

  let riskLevel = "LOW";
  if (
    score >= 85 ||
    (strongCount >= 2 && moderateCount >= 1) ||
    (hasPersistence && meaningfulCount >= 3)
  ) {
    riskLevel = "CRITICAL";
  } else if (
    score >= 55 ||
    strongCount >= 2 ||
    (hasSevereDisguise && meaningfulCount >= 2) ||
    (hasPersistence && meaningfulCount >= 2)
  ) {
    riskLevel = "HIGH";
  } else if (score >= 25 || meaningfulCount >= 1 || weakCount >= 2) {
    riskLevel = "MEDIUM";
  }

  const confidence =
    meaningfulCount >= 2 ? "high" : meaningfulCount === 1 ? "moderate" : "low";

  let explanation;
  let recommendedAction;

  if (riskLevel === "CRITICAL") {
    explanation =
      "Multiple strong persistence, obfuscation, or disguise indicators were detected. Heuristic checks cannot confirm malware, but this file poses a high risk.";
    recommendedAction =
      "Do not open or run this file. Remove it or verify its origin independently before taking any action.";
  } else if (riskLevel === "HIGH") {
    explanation = hasPersistence
      ? "Potentially suspicious startup-related commands or disguises were detected."
      : "Multiple significant suspicious file characteristics were detected.";
    recommendedAction =
      "Avoid running this file until you have verified it through an official source.";
  } else if (riskLevel === "MEDIUM") {
    explanation = hasPersistence
      ? "Potentially suspicious startup-related or script indicators were detected. Review this file before running it."
      : "Some suspicious characteristics were found in this download.";
    recommendedAction =
      "Review the file details and source domain carefully before opening.";
  } else {
    explanation =
      indicators.length > 0
        ? "Only minor informational notices were found; no significant suspicious indicators detected."
        : "No significant suspicious indicators were detected by local static checks.";
    recommendedAction =
      "Proceed with normal caution. Static checks cannot guarantee a file is completely safe.";
  }

  return {
    riskLevel,
    score,
    confidence,
    hasStartupPersistence: hasPersistence,
    indicators,
    explanation,
    recommendedAction
  };
}
