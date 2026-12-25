/**
 * DEFENDER - Phase 2.5 Fresh Independent Dataset Evaluator
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  loadIndependentDataset,
  runIndependentEvaluation
} from "./evaluate-independent.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PHASE25_DATASET_PATH = path.resolve(
  __dirname,
  "../tests/fixtures/defender-phase25-independent-dataset.json"
);

export function runPhase25Evaluation() {
  const dataset = loadIndependentDataset(PHASE25_DATASET_PATH);
  return runIndependentEvaluation(dataset);
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const res = runPhase25Evaluation();
  console.log("=== DEFENDER Phase 2.5 Fresh Independent Validation ===");
  console.log(`Total entries         : ${res.totalEntries}`);
  console.log(`Valid URLs evaluated  : ${res.validEvaluated}`);
  console.log(
    `Invalid rejected      : ${res.metrics.invalidRejected}/${res.metrics.invalidTotal} (${(res.metrics.invalidRejectionRate * 100).toFixed(2)}%)`
  );
  console.log(
    `Confusion Matrix      : TP=${res.metrics.tp}, FP=${res.metrics.fp}, TN=${res.metrics.tn}, FN=${res.metrics.fn}`
  );
  console.log(`Precision             : ${(res.metrics.precision * 100).toFixed(2)}%`);
  console.log(`Recall                : ${(res.metrics.recall * 100).toFixed(2)}%`);
  console.log(`F1 Score              : ${(res.metrics.f1 * 100).toFixed(2)}%`);
  console.log(`Specificity           : ${(res.metrics.specificity * 100).toFixed(2)}%`);
  console.log(
    `Avg / Max Latency     : ${res.performance.avgLatencyMs.toFixed(3)} ms / ${res.performance.maxLatencyMs.toFixed(3)} ms`
  );
  console.log(`Duplicate Rule Hits   : ${res.duplicateRuleHits.length}`);
  console.log("\nPer-Category Breakdown:");
  console.table(res.perCategory);
  if (res.misclassified.length > 0) {
    console.log("\nMisclassified Cases:");
    console.log(JSON.stringify(res.misclassified, null, 2));
  }
}
