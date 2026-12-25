/**
 * DEFENDER - Phase 2.3 Independent Detection & Robustness Evaluator
 *
 * Evaluates the held-out 112-entry independent dataset and runs robustness
 * checks (boundary lengths, determinism, duplicate rules, latency) without
 * modifying any detection rules or thresholds.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateUrl } from "../extension/scripts/url-validator.js";
import { analyzeUrl, buildAnalysisContext } from "../extension/scripts/url-analyzer.js";
import { assessRisk } from "../extension/scripts/risk-engine.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const INDEPENDENT_DATASET_PATH = path.resolve(
  __dirname,
  "../tests/fixtures/defender-independent-dataset.json"
);

export function loadIndependentDataset(datasetPath = INDEPENDENT_DATASET_PATH) {
  return JSON.parse(fs.readFileSync(datasetPath, "utf8"));
}

export function runIndependentEvaluation(dataset = loadIndependentDataset()) {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let invalidTotal = 0;
  let invalidRejected = 0;

  const categoryMap = new Map();
  const misclassified = [];
  const duplicateRuleHits = [];
  const latenciesMs = [];

  for (const entry of dataset) {
    if (!categoryMap.has(entry.category)) {
      categoryMap.set(entry.category, {
        category: entry.category,
        total: 0,
        passedExpected: 0,
        tp: 0,
        fp: 0,
        tn: 0,
        fn: 0,
        invalidRejected: 0
      });
    }
    const cat = categoryMap.get(entry.category);
    cat.total += 1;

    const start = performance.now();
    const validated = validateUrl(entry.url);

    if (entry.groundTruth === "invalid") {
      invalidTotal += 1;
      if (!validated.valid) {
        invalidRejected += 1;
        cat.invalidRejected += 1;
        cat.passedExpected += 1;
      } else {
        misclassified.push({
          id: entry.id,
          category: entry.category,
          url: entry.url,
          expected: "INVALID",
          actual: "VALID",
          reason: entry.reason
        });
      }
      latenciesMs.push(performance.now() - start);
      continue;
    }

    if (!validated.valid) {
      if (entry.groundTruth === "suspicious") {
        fn += 1;
        cat.fn += 1;
      } else {
        tn += 1;
        cat.tn += 1;
      }
      misclassified.push({
        id: entry.id,
        category: entry.category,
        url: entry.url,
        expected: entry.expectedRiskLevels.join("|"),
        actual: `INVALID (${validated.reasonCode})`,
        reason: entry.reason
      });
      latenciesMs.push(performance.now() - start);
      continue;
    }

    const context = buildAnalysisContext(validated);
    const findings = analyzeUrl(validated);
    const assessment = assessRisk(findings, context);
    latenciesMs.push(performance.now() - start);

    // Check for duplicate rule IDs on a single URL
    const seenIds = new Set();
    for (const f of findings) {
      if (seenIds.has(f.id)) {
        duplicateRuleHits.push({ id: entry.id, url: entry.url, duplicateRuleId: f.id });
      }
      seenIds.add(f.id);
    }

    if (entry.expectedRiskLevels.includes(assessment.riskCode)) {
      cat.passedExpected += 1;
    }

    const predictedSuspicious =
      assessment.riskCode === "MEDIUM_CONCERN" ||
      assessment.riskCode === "HIGH_CONCERN";

    if (entry.groundTruth === "suspicious") {
      if (predictedSuspicious) {
        tp += 1;
        cat.tp += 1;
      } else {
        fn += 1;
        cat.fn += 1;
        misclassified.push({
          id: entry.id,
          category: entry.category,
          url: entry.url,
          expected: entry.expectedRiskLevels.join("|"),
          actual: `${assessment.riskCode} (score ${assessment.score})`,
          triggeredRules: findings.map((f) => f.id),
          reason: entry.reason
        });
      }
    } else if (entry.groundTruth === "benign") {
      if (!predictedSuspicious) {
        tn += 1;
        cat.tn += 1;
      } else {
        fp += 1;
        cat.fp += 1;
        misclassified.push({
          id: entry.id,
          category: entry.category,
          url: entry.url,
          expected: entry.expectedRiskLevels.join("|"),
          actual: `${assessment.riskCode} (score ${assessment.score})`,
          triggeredRules: findings.map((f) => f.id),
          reason: entry.reason
        });
      }
    }
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const specificity = tn + fp > 0 ? tn / (tn + fp) : 0;
  const invalidRejectionRate = invalidTotal > 0 ? invalidRejected / invalidTotal : 0;

  const totalTimeMs = latenciesMs.reduce((a, b) => a + b, 0);
  const maxLatencyMs = Math.max(...latenciesMs, 0);
  const avgLatencyMs = latenciesMs.length > 0 ? totalTimeMs / latenciesMs.length : 0;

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
      f1,
      specificity,
      invalidTotal,
      invalidRejected,
      invalidRejectionRate
    },
    performance: {
      totalTimeMs,
      avgLatencyMs,
      maxLatencyMs
    },
    duplicateRuleHits,
    perCategory: Array.from(categoryMap.values()),
    misclassified
  };
}

/**
 * Runs robustness & determinism stress checks.
 */
export function runRobustnessChecks() {
  // 1. Exact URL length boundary (4096 accepted vs 4097 rejected)
  const prefix = "https://example.com/";
  const exact4096 = prefix + "a".repeat(4096 - prefix.length);
  const over4097 = prefix + "a".repeat(4097 - prefix.length);
  const huge100k = prefix + "a".repeat(100000);

  const t0 = performance.now();
  const res100k = validateUrl(huge100k);
  const largeInputMs = performance.now() - t0;

  // 2. Determinism check
  const sampleUrl = "http://paypal.com@192.0.2.1:4444/login/verify/password";
  const v1 = validateUrl(sampleUrl);
  const v2 = validateUrl(sampleUrl);
  const r1 = JSON.stringify(assessRisk(analyzeUrl(v1), buildAnalysisContext(v1)));
  const r2 = JSON.stringify(assessRisk(analyzeUrl(v2), buildAnalysisContext(v2)));

  // 3. Unicode & Punycode edge cases
  const emptyPuny = validateUrl("https://xn--.example");
  const deepEncoding = validateUrl("https://example.com/?next=" + "%25".repeat(20) + "2f");
  const deepContext = deepEncoding.valid ? buildAnalysisContext(deepEncoding) : null;
  const deepRisk = deepEncoding.valid ? assessRisk(analyzeUrl(deepEncoding), deepContext) : null;

  return {
    boundary4096Valid: validateUrl(exact4096).valid,
    boundary4097Rejected: !validateUrl(over4097).valid,
    huge100kRejected: !res100k.valid && res100k.reasonCode === "INPUT_TOO_LONG",
    largeInputMs,
    deterministic: r1 === r2,
    emptyPunyHandled: typeof emptyPuny.valid === "boolean",
    deepEncodingHandled: Boolean(deepRisk && deepRisk.riskCode)
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const evalRes = runIndependentEvaluation();
  const robust = runRobustnessChecks();

  console.log("=== DEFENDER Phase 2.3 Independent Validation ===");
  console.log(`Total entries         : ${evalRes.totalEntries}`);
  console.log(`Valid URLs evaluated  : ${evalRes.validEvaluated}`);
  console.log(`Invalid rejected      : ${evalRes.metrics.invalidRejected}/${evalRes.metrics.invalidTotal} (${(evalRes.metrics.invalidRejectionRate * 100).toFixed(2)}%)`);
  console.log(`Confusion Matrix      : TP=${evalRes.metrics.tp}, FP=${evalRes.metrics.fp}, TN=${evalRes.metrics.tn}, FN=${evalRes.metrics.fn}`);
  console.log(`Precision             : ${(evalRes.metrics.precision * 100).toFixed(2)}%`);
  console.log(`Recall                : ${(evalRes.metrics.recall * 100).toFixed(2)}%`);
  console.log(`F1 Score              : ${(evalRes.metrics.f1 * 100).toFixed(2)}%`);
  console.log(`Specificity           : ${(evalRes.metrics.specificity * 100).toFixed(2)}%`);
  console.log(`Avg / Max Latency     : ${evalRes.performance.avgLatencyMs.toFixed(3)} ms / ${evalRes.performance.maxLatencyMs.toFixed(3)} ms`);
  console.log(`Duplicate Rule Hits   : ${evalRes.duplicateRuleHits.length}`);
  console.log("\nPer-Category Breakdown:");
  console.table(evalRes.perCategory);
  console.log("\nRobustness Checks:");
  console.log(JSON.stringify(robust, null, 2));
  if (evalRes.misclassified.length > 0) {
    console.log("\nMisclassified Cases:");
    console.log(JSON.stringify(evalRes.misclassified, null, 2));
  }
}
