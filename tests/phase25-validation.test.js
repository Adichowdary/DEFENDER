import { describe, it } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { loadDataset } from "../scripts/evaluate-detection.js";
import { loadIndependentDataset } from "../scripts/evaluate-independent.js";
import { runPhase25Evaluation } from "../scripts/evaluate-phase25.js";

const PHASE25_PATH = path.resolve("tests/fixtures/defender-phase25-independent-dataset.json");

describe("Phase 2.5 Fresh Independent Validation", () => {
  const ds1 = loadDataset();
  const ds2 = loadIndependentDataset();
  const ds3 = loadIndependentDataset(PHASE25_PATH);
  const evaluation = runPhase25Evaluation();

  it("contains >= 100 new cases with zero URL overlap against prior datasets", () => {
    assert.ok(ds3.length >= 100);
    const priorUrls = new Set([...ds1, ...ds2].map((e) => e.url));
    const seen = new Set();

    for (const entry of ds3) {
      assert.ok(entry.id && entry.category && entry.reason);
      assert.equal(priorUrls.has(entry.url), false, `Overlap with prior dataset: ${entry.url}`);
      assert.equal(seen.has(entry.url), false, `Duplicate URL in Phase 2.5 dataset: ${entry.url}`);
      seen.add(entry.url);
    }
  });

  it("rejects all malformed and unsupported-scheme entries cleanly", () => {
    assert.equal(evaluation.metrics.invalidRejected, evaluation.metrics.invalidTotal);
    assert.equal(evaluation.metrics.invalidRejectionRate, 1);
  });

  it("produces zero duplicate rule IDs and fast deterministic latency", () => {
    assert.equal(evaluation.duplicateRuleHits.length, 0);
    assert.ok(evaluation.performance.avgLatencyMs < 15);
  });
});
