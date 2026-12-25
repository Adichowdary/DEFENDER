/**
 * DEFENDER - Phase 2.1 Detection Quality Evaluation Script
 *
 * Evaluates the local detection engine against a curated synthetic dataset,
 * computing confusion matrix, precision, recall, F1 score, and per-rule stats.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateUrl } from "../extension/scripts/url-validator.js";
import { analyzeUrl, buildAnalysisContext } from "../extension/scripts/url-analyzer.js";
import { assessRisk } from "../extension/scripts/risk-engine.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_DATASET_PATH = path.resolve(
  __dirname,
  "../tests/fixtures/defender-evaluation-dataset.json"
);

/**
 * Loads the evaluation dataset from disk.
 *
 * @param {string} [datasetPath]
 * @returns {Array<object>}
 */
export function loadDataset(datasetPath = DEFAULT_DATASET_PATH) {
  return JSON.parse(fs.readFileSync(datasetPath, "utf8"));
}

/**
 * Runs the full evaluation pipeline on the given dataset without modifying rules.
 *
 * @param {Array<object>} [dataset]
 * @returns {object} Complete evaluation metrics and per-rule breakdown.
 */
export function runEvaluation(dataset = loadDataset()) {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  let invalidTotal = 0;
  let invalidRejected = 0;
  let invalidUnexpectedlyAccepted = 0;

  const ruleStats = new Map();
  const misclassified = [];
  const ruleMisses = [];
  const categoryStats = new Map();

  function ensureRule(ruleId) {
    if (!ruleStats.has(ruleId)) {
      ruleStats.set(ruleId, {
        ruleId,
        triggeredTotal: 0,
        tpHits: 0,
        fpHits: 0,
        expectedCount: 0,
        missedCount: 0
      });
    }
    return ruleStats.get(ruleId);
  }

  for (const entry of dataset) {
    if (!categoryStats.has(entry.category)) {
      categoryStats.set(entry.category, { total: 0, matchedExpectedRisk: 0 });
    }
    const cat = categoryStats.get(entry.category);
    cat.total += 1;

    const validated = validateUrl(entry.url);

    if (entry.groundTruth === "invalid") {
      invalidTotal += 1;
      if (!validated.valid) {
        invalidRejected += 1;
        cat.matchedExpectedRisk += 1;
      } else {
        invalidUnexpectedlyAccepted += 1;
        misclassified.push({
          id: entry.id,
          url: entry.url,
          groundTruth: entry.groundTruth,
          expected: "INVALID",
          actual: "VALID",
          reason: entry.reason
        });
      }
      continue;
    }

    if (!validated.valid) {
      // Unexpected validation failure on a valid dataset entry.
      if (entry.groundTruth === "suspicious") fn += 1;
      else tn += 1;
      misclassified.push({
        id: entry.id,
        url: entry.url,
        groundTruth: entry.groundTruth,
        expected: entry.expectedRiskLevels.join("|"),
        actual: `INVALID (${validated.reasonCode})`,
        reason: entry.reason
      });
      continue;
    }

    const context = buildAnalysisContext(validated);
    const findings = analyzeUrl(validated);
    const assessment = assessRisk(findings, context);
    const triggeredIds = new Set(findings.map((f) => f.id));

    if (entry.expectedRiskLevels.includes(assessment.riskCode)) {
      cat.matchedExpectedRisk += 1;
    }

    const predictedSuspicious =
      assessment.riskCode === "MEDIUM_CONCERN" ||
      assessment.riskCode === "HIGH_CONCERN";

    if (entry.groundTruth === "suspicious") {
      if (predictedSuspicious) {
        tp += 1;
      } else {
        fn += 1;
        misclassified.push({
          id: entry.id,
          url: entry.url,
          groundTruth: "suspicious",
          expected: entry.expectedRiskLevels.join("|"),
          actual: `${assessment.riskCode} (score ${assessment.score})`,
          triggeredRules: Array.from(triggeredIds),
          reason: entry.reason
        });
      }
    } else if (entry.groundTruth === "benign") {
      if (!predictedSuspicious) {
        tn += 1;
      } else {
        fp += 1;
        misclassified.push({
          id: entry.id,
          url: entry.url,
          groundTruth: "benign",
          expected: entry.expectedRiskLevels.join("|"),
          actual: `${assessment.riskCode} (score ${assessment.score})`,
          triggeredRules: Array.from(triggeredIds),
          reason: entry.reason
        });
      }
    }

    // Track per-rule triggers.
    for (const ruleId of triggeredIds) {
      const stat = ensureRule(ruleId);
      stat.triggeredTotal += 1;
      if (entry.groundTruth === "suspicious") {
        stat.tpHits += 1;
      } else {
        stat.fpHits += 1;
      }
    }

    // Track expected rule hits vs misses.
    for (const expectedRule of entry.expectedRules || []) {
      const stat = ensureRule(expectedRule);
      stat.expectedCount += 1;
      if (!triggeredIds.has(expectedRule)) {
        stat.missedCount += 1;
        ruleMisses.push({
          id: entry.id,
          url: entry.url,
          expectedRule,
          actualRules: Array.from(triggeredIds)
        });
      }
    }
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 =
    precision + recall > 0
      ? (2 * precision * recall) / (precision + recall)
      : 0;

  return {
    totalEntries: dataset.length,
    validEvaluated: tp + fp + tn + fn,
    metrics: {
      tp,
      fp,
      tn,
      fn,
      precision,
      recall,
      f1
    },
    confusionMatrix: {
      actualSuspicious: { predictedSuspicious: tp, predictedBenign: fn },
      actualBenign: { predictedSuspicious: fp, predictedBenign: tn }
    },
    validationChecks: {
      invalidTotal,
      invalidRejected,
      invalidUnexpectedlyAccepted
    },
    categoryBreakdown: Object.fromEntries(categoryStats),
    perRuleEvaluation: Array.from(ruleStats.values()).sort((a, b) =>
      a.ruleId.localeCompare(b.ruleId)
    ),
    misclassified,
    ruleMisses
  };
}

// Run as CLI when invoked directly
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const result = runEvaluation();
  console.log("=== DEFENDER Phase 2.1 Detection Evaluation ===");
  console.log(`Total dataset entries : ${result.totalEntries}`);
  console.log(`Valid URLs evaluated  : ${result.validEvaluated}`);
  console.log(
    `Invalid URLs rejected : ${result.validationChecks.invalidRejected}/${result.validationChecks.invalidTotal}`
  );
  console.log(
    `Confusion Matrix      : TP=${result.metrics.tp}, FP=${result.metrics.fp}, TN=${result.metrics.tn}, FN=${result.metrics.fn}`
  );
  console.log(`Precision             : ${(result.metrics.precision * 100).toFixed(2)}%`);
  console.log(`Recall                : ${(result.metrics.recall * 100).toFixed(2)}%`);
  console.log(`F1 Score              : ${(result.metrics.f1 * 100).toFixed(2)}%`);
  if (result.misclassified.length > 0) {
    console.log("\nMisclassified cases:");
    console.log(JSON.stringify(result.misclassified, null, 2));
  }
  if (result.ruleMisses.length > 0) {
    console.log("\nExpected rule misses:");
    console.log(JSON.stringify(result.ruleMisses, null, 2));
  }
  console.log("\nPer-rule summary:");
  console.table(result.perRuleEvaluation);
}
