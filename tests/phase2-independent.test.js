import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { loadDataset } from "../scripts/evaluate-detection.js";
import {
  loadIndependentDataset,
  runIndependentEvaluation,
  runRobustnessChecks
} from "../scripts/evaluate-independent.js";

describe("Phase 2.3 Independent Detection Validation", () => {
  const existingDataset = loadDataset();
  const independentDataset = loadIndependentDataset();
  const evaluation = runIndependentEvaluation(independentDataset);
  const robustness = runRobustnessChecks();

  it("contains at least 100 independent cases with zero URL overlap against Phase 2.1 dataset", () => {
    assert.ok(independentDataset.length >= 100);
    const existingUrls = new Set(existingDataset.map((e) => e.url));
    const independentUrls = new Set();

    for (const entry of independentDataset) {
      assert.ok(entry.id && entry.category && entry.reason);
      assert.equal(
        existingUrls.has(entry.url),
        false,
        `Overlap found with existing dataset: ${entry.url}`
      );
      assert.equal(
        independentUrls.has(entry.url),
        false,
        `Duplicate URL inside independent dataset: ${entry.url}`
      );
      independentUrls.add(entry.url);
    }
  });

  it("rejects all malformed and unsupported-scheme entries cleanly", () => {
    assert.equal(evaluation.metrics.invalidRejected, evaluation.metrics.invalidTotal);
    assert.equal(evaluation.metrics.invalidRejectionRate, 1);
  });

  it("produces no duplicate rule IDs for any single URL", () => {
    assert.equal(evaluation.duplicateRuleHits.length, 0);
  });

  it("passes all boundary, determinism, and resource-exhaustion robustness checks", () => {
    assert.equal(robustness.boundary4096Valid, true);
    assert.equal(robustness.boundary4097Rejected, true);
    assert.equal(robustness.huge100kRejected, true);
    assert.ok(robustness.largeInputMs < 20);
    assert.equal(robustness.deterministic, true);
    assert.equal(robustness.emptyPunyHandled, true);
    assert.equal(robustness.deepEncodingHandled, true);
  });

  it("completes evaluation with valid metric invariants and fast per-URL latency", () => {
    const { tp, fp, tn, fn } = evaluation.metrics;
    assert.equal(tp + fp + tn + fn, evaluation.validEvaluated);
    assert.ok(evaluation.performance.avgLatencyMs < 15);
  });
});
