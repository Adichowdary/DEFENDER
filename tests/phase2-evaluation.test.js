import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { loadDataset, runEvaluation } from "../scripts/evaluate-detection.js";

describe("Phase 2.1 Detection Quality Evaluation", () => {
  const dataset = loadDataset();
  const evaluation = runEvaluation(dataset);

  it("loads a well-formed synthetic evaluation dataset with required metadata", () => {
    assert.ok(dataset.length >= 40);
    for (const entry of dataset) {
      assert.ok(entry.id, "Entry missing id");
      assert.equal(typeof entry.url, "string");
      assert.ok(entry.category, `Entry ${entry.id} missing category`);
      assert.ok(
        ["benign", "suspicious", "invalid"].includes(entry.groundTruth),
        `Invalid groundTruth on ${entry.id}`
      );
      assert.ok(Array.isArray(entry.expectedRiskLevels) && entry.expectedRiskLevels.length > 0);
      assert.ok(entry.reason, `Entry ${entry.id} missing reason`);
    }
  });

  it("rejects all invalid and dangerous-scheme dataset entries cleanly", () => {
    assert.equal(
      evaluation.validationChecks.invalidRejected,
      evaluation.validationChecks.invalidTotal
    );
    assert.equal(evaluation.validationChecks.invalidUnexpectedlyAccepted, 0);
  });

  it("computes complete confusion matrix and metric invariants", () => {
    const { tp, fp, tn, fn, precision, recall, f1 } = evaluation.metrics;
    assert.equal(tp + fp + tn + fn, evaluation.validEvaluated);
    assert.ok(precision >= 0 && precision <= 1);
    assert.ok(recall >= 0 && recall <= 1);
    assert.ok(f1 >= 0 && f1 <= 1);
  });

  it("produces per-rule evaluation statistics for active rules", () => {
    assert.ok(evaluation.perRuleEvaluation.length >= 10);
    for (const stat of evaluation.perRuleEvaluation) {
      assert.equal(stat.tpHits + stat.fpHits, stat.triggeredTotal);
    }
  });
});
