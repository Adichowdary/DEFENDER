import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  validateDatasetManifest,
  checkDatasetOverlap,
  computeMetrics,
  evaluateManifest,
  generateMarkdownReport
} from "../scripts/evaluate-realworld.js";

function makeManifest(overrides = {}) {
  return {
    metadata: {
      name: "Sample Offline Snapshot",
      split: "held_out",
      datasetType: "independent_snapshot",
      source: "URLhaus CC0 + Tranco (research)",
      collectionDate: "2026-12-25",
      license: "CC0 / Research",
      snapshotId: "snap-2026-12-25",
      labelingMethodology: "Curated offline sample; Tranco not treated as safety proof.",
      ...(overrides.metadata || {})
    },
    entries: overrides.entries || [
      { id: "T1", url: "https://example.com/about", label: "benign", category: "legitimate", notes: "" },
      { id: "T2", url: "https://paypal.com@192.0.2.1/login", label: "phishing", category: "phishing", notes: "" },
      { id: "T3", url: "javascript:alert(1)", label: "invalid", category: "invalid", notes: "" }
    ]
  };
}

describe("Phase 2.6 Stage 1: Offline Evaluation Infrastructure", () => {
  it("validates well-formed manifests and rejects malformed schemas", () => {
    const valid = validateDatasetManifest(makeManifest());
    assert.equal(valid.valid, true);

    const missingMeta = validateDatasetManifest({ metadata: {}, entries: [] });
    assert.equal(missingMeta.valid, false);
    assert.ok(missingMeta.errors.length >= 5);

    const badLabel = validateDatasetManifest(
      makeManifest({
        entries: [{ id: "X1", url: "https://example.com", label: "unknown_label" }]
      })
    );
    assert.equal(badLabel.valid, false);

    const openPhish = validateDatasetManifest(
      makeManifest({
        metadata: { source: "OpenPhish Community Feed", license: "Non-commercial" }
      })
    );
    assert.equal(openPhish.valid, false);
    assert.ok(openPhish.errors.some((e) => e.includes("OpenPhish Community")));
  });

  it("detects accidental URL overlap across dataset splits", () => {
    const dev = makeManifest({
      metadata: { name: "Dev", split: "development" },
      entries: [{ id: "D1", url: "https://shared.example/login", label: "benign" }]
    });
    const heldOut = makeManifest({
      metadata: { name: "Test", split: "held_out" },
      entries: [{ id: "H1", url: "https://shared.example/login", label: "benign" }]
    });
    const cleanVal = makeManifest({
      metadata: { name: "Val", split: "validation" },
      entries: [{ id: "V1", url: "https://unique.example/page", label: "benign" }]
    });

    const overlapRes = checkDatasetOverlap([dev, heldOut]);
    assert.equal(overlapRes.hasOverlap, true);
    assert.equal(overlapRes.overlaps[0].url, "https://shared.example/login");

    const cleanRes = checkDatasetOverlap([dev, cleanVal]);
    assert.equal(cleanRes.hasOverlap, false);
  });

  it("computes all classification metrics accurately including FPR and FNR", () => {
    const m = computeMetrics({ tp: 8, fp: 2, tn: 18, fn: 2 });
    assert.equal(m.precision, 0.8);
    assert.equal(m.recall, 0.8);
    assert.ok(Math.abs(m.f1 - 0.8) < 1e-12);
    assert.equal(m.specificity, 0.9);
    assert.equal(m.falsePositiveRate, 0.1);
    assert.equal(m.falseNegativeRate, 0.2);

    const zero = computeMetrics({ tp: 0, fp: 0, tn: 0, fn: 0 });
    assert.equal(zero.precision, 0);
    assert.equal(zero.falsePositiveRate, 0);
  });

  it("evaluates a manifest offline and generates a compliant Markdown report", () => {
    const manifest = makeManifest();
    const res = evaluateManifest(manifest);

    assert.equal(res.metrics.tp, 1);
    assert.equal(res.metrics.tn, 1);
    assert.equal(res.metrics.fp, 0);
    assert.equal(res.metrics.fn, 0);
    assert.equal(res.invalidRejected, 1);

    const md = generateMarkdownReport([res], { hasOverlap: false, overlaps: [] });
    assert.ok(md.includes("Sample Offline Snapshot"));
    assert.ok(md.includes("False Positive Rate (FPR)"));
    assert.ok(md.includes("False Negative Rate (FNR)"));
    assert.ok(md.includes("Tranco popularity rankings are **never** treated as proof of domain safety"));
  });
});
