/**
 * DEFENDER - Phase 2.6 Stage 1: Reproducible Offline Evaluation Framework
 *
 * Evaluates local URL dataset manifests (development, validation, held_out)
 * strictly offline using Node.js built-in modules.
 *
 * Governance & Constraints:
 * - Zero network requests; never fetches or visits evaluated URLs.
 * - Rejects OpenPhish Community data in product-development datasets.
 * - Never treats Tranco popularity as proof of domain safety.
 * - Clearly distinguishes synthetic benchmarks from independently sourced datasets.
 */

import fs from "node:fs";
import path from "node:path";
import { validateUrl } from "../extension/scripts/url-validator.js";
import { analyzeUrl, buildAnalysisContext } from "../extension/scripts/url-analyzer.js";
import { assessRisk } from "../extension/scripts/risk-engine.js";

const VALID_SPLITS = new Set(["development", "validation", "held_out"]);
const VALID_DATASET_TYPES = new Set(["synthetic_benchmark", "independent_snapshot"]);
const VALID_LABELS = new Set(["benign", "phishing", "malicious", "invalid"]);
const REQUIRED_METADATA_FIELDS = [
  "name",
  "split",
  "datasetType",
  "source",
  "collectionDate",
  "license",
  "snapshotId",
  "labelingMethodology"
];

/**
 * Validates a dataset manifest schema and enforces licensing/governance rules.
 *
 * @param {unknown} manifest
 * @returns {{ valid: boolean, errors: string[] }}
 */
export function validateDatasetManifest(manifest) {
  const errors = [];

  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return { valid: false, errors: ["Manifest must be a JSON object."] };
  }

  const { metadata, entries } = manifest;
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) {
    errors.push("Missing required 'metadata' object.");
  } else {
    for (const field of REQUIRED_METADATA_FIELDS) {
      if (typeof metadata[field] !== "string" || !metadata[field].trim()) {
        errors.push(`Missing or empty metadata.${field}.`);
      }
    }

    if (metadata.split && !VALID_SPLITS.has(metadata.split)) {
      errors.push(
        `Invalid metadata.split "${metadata.split}". Expected one of: development, validation, held_out.`
      );
    }

    if (metadata.datasetType && !VALID_DATASET_TYPES.has(metadata.datasetType)) {
      errors.push(
        `Invalid metadata.datasetType "${metadata.datasetType}". Expected synthetic_benchmark or independent_snapshot.`
      );
    }

    // Enforce OpenPhish Community restriction for product-development datasets.
    const sourceAndLicense = `${metadata.source || ""} ${metadata.license || ""}`.toLowerCase();
    if (sourceAndLicense.includes("openphish") && sourceAndLicense.includes("community")) {
      errors.push(
        "OpenPhish Community feed data is prohibited in product-development datasets under its non-commercial/non-product terms."
      );
    }
  }

  if (!Array.isArray(entries) || entries.length === 0) {
    errors.push("'entries' must be a non-empty array.");
  } else {
    const seenIds = new Set();
    const seenUrls = new Set();

    entries.forEach((entry, idx) => {
      if (!entry || typeof entry !== "object") {
        errors.push(`Entry at index ${idx} must be an object.`);
        return;
      }
      if (typeof entry.id !== "string" || !entry.id.trim()) {
        errors.push(`Entry at index ${idx} is missing a valid 'id'.`);
      } else if (seenIds.has(entry.id)) {
        errors.push(`Duplicate entry id "${entry.id}".`);
      } else {
        seenIds.add(entry.id);
      }

      if (typeof entry.url !== "string") {
        errors.push(`Entry "${entry.id || idx}" is missing a string 'url'.`);
      } else {
        const key = entry.url.trim();
        if (seenUrls.has(key)) {
          errors.push(`Duplicate URL within dataset: "${key}".`);
        } else {
          seenUrls.add(key);
        }
      }

      if (!VALID_LABELS.has(entry.label)) {
        errors.push(
          `Entry "${entry.id || idx}" has invalid label "${entry.label}". Expected: benign, phishing, malicious, or invalid.`
        );
      }
    });
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Loads and validates a dataset manifest from a JSON file.
 *
 * @param {string} filePath
 * @returns {object}
 */
export function loadAndValidateManifest(filePath) {
  const raw = fs.readFileSync(filePath, "utf8");
  const parsed = JSON.parse(raw);
  const check = validateDatasetManifest(parsed);
  if (!check.valid) {
    throw new Error(
      `Invalid dataset manifest (${filePath}):\n- ${check.errors.join("\n- ")}`
    );
  }
  return parsed;
}

/**
 * Checks for accidental URL overlap across multiple dataset manifests
 * (e.g. development vs validation vs held_out).
 *
 * @param {Array<object>} manifests
 * @returns {{ hasOverlap: boolean, overlaps: Array<{ url: string, splits: string[] }> }}
 */
export function checkDatasetOverlap(manifests) {
  const urlToSplits = new Map();

  for (const manifest of manifests) {
    const splitLabel = `${manifest.metadata.name}:${manifest.metadata.split}`;
    for (const entry of manifest.entries) {
      const normalizedKey = entry.url.trim();
      if (!urlToSplits.has(normalizedKey)) {
        urlToSplits.set(normalizedKey, new Set());
      }
      urlToSplits.get(normalizedKey).add(splitLabel);
    }
  }

  const overlaps = [];
  for (const [url, splits] of urlToSplits.entries()) {
    if (splits.size > 1) {
      overlaps.push({ url, splits: Array.from(splits) });
    }
  }

  return { hasOverlap: overlaps.length > 0, overlaps };
}

/**
 * Computes classification metrics from confusion matrix counts.
 *
 * @param {{ tp: number, fp: number, tn: number, fn: number }} counts
 * @returns {object}
 */
export function computeMetrics({ tp, fp, tn, fn }) {
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const specificity = tn + fp > 0 ? tn / (tn + fp) : 0;
  const falsePositiveRate = fp + tn > 0 ? fp / (fp + tn) : 0;
  const falseNegativeRate = fn + tp > 0 ? fn / (fn + tp) : 0;

  return {
    tp,
    fp,
    tn,
    fn,
    precision,
    recall,
    f1,
    specificity,
    falsePositiveRate,
    falseNegativeRate
  };
}

/**
 * Evaluates a validated dataset manifest offline against DEFENDER's detection engine.
 *
 * @param {object} manifest
 * @returns {object}
 */
export function evaluateManifest(manifest) {
  const schemaCheck = validateDatasetManifest(manifest);
  if (!schemaCheck.valid) {
    throw new Error(`Invalid manifest: ${schemaCheck.errors.join("; ")}`);
  }

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let invalidTotal = 0;
  let invalidRejected = 0;

  const ruleStats = new Map();
  const misclassified = [];
  const latenciesMs = [];

  for (const entry of manifest.entries) {
    const start = performance.now();
    const validated = validateUrl(entry.url);

    if (entry.label === "invalid") {
      invalidTotal += 1;
      if (!validated.valid) {
        invalidRejected += 1;
      } else {
        misclassified.push({
          id: entry.id,
          url: entry.url,
          label: entry.label,
          predicted: "VALID"
        });
      }
      latenciesMs.push(performance.now() - start);
      continue;
    }

    const isPositiveLabel = entry.label === "phishing" || entry.label === "malicious";

    if (!validated.valid) {
      if (isPositiveLabel) fn += 1;
      else tn += 1;
      misclassified.push({
        id: entry.id,
        url: entry.url,
        label: entry.label,
        predicted: `INVALID (${validated.reasonCode})`
      });
      latenciesMs.push(performance.now() - start);
      continue;
    }

    const context = buildAnalysisContext(validated);
    const findings = analyzeUrl(validated);
    const assessment = assessRisk(findings, context);
    latenciesMs.push(performance.now() - start);

    const predictedPositive =
      assessment.riskCode === "MEDIUM_CONCERN" ||
      assessment.riskCode === "HIGH_CONCERN";

    if (isPositiveLabel) {
      if (predictedPositive) tp += 1;
      else {
        fn += 1;
        misclassified.push({
          id: entry.id,
          url: entry.url,
          label: entry.label,
          predicted: `${assessment.riskCode} (${assessment.score})`
        });
      }
    } else {
      if (!predictedPositive) tn += 1;
      else {
        fp += 1;
        misclassified.push({
          id: entry.id,
          url: entry.url,
          label: entry.label,
          predicted: `${assessment.riskCode} (${assessment.score})`
        });
      }
    }

    for (const f of findings) {
      if (!ruleStats.has(f.id)) {
        ruleStats.set(f.id, { ruleId: f.id, total: 0, tpHits: 0, fpHits: 0 });
      }
      const stat = ruleStats.get(f.id);
      stat.total += 1;
      if (isPositiveLabel) stat.tpHits += 1;
      else stat.fpHits += 1;
    }
  }

  const metrics = computeMetrics({ tp, fp, tn, fn });
  const totalTimeMs = latenciesMs.reduce((a, b) => a + b, 0);

  return {
    metadata: manifest.metadata,
    totalEntries: manifest.entries.length,
    validEvaluated: tp + fp + tn + fn,
    invalidTotal,
    invalidRejected,
    invalidRejectionRate: invalidTotal > 0 ? invalidRejected / invalidTotal : 1,
    metrics,
    performance: {
      avgLatencyMs: latenciesMs.length > 0 ? totalTimeMs / latenciesMs.length : 0,
      maxLatencyMs: Math.max(...latenciesMs, 0)
    },
    perRule: Array.from(ruleStats.values()).sort((a, b) => b.total - a.total),
    misclassified
  };
}

/**
 * Generates a readable Markdown report from one or more evaluation results.
 *
 * @param {Array<object>} results
 * @param {{ hasOverlap: boolean, overlaps: Array<object> } | null} [overlapCheck=null]
 * @returns {string}
 */
export function generateMarkdownReport(results, overlapCheck = null) {
  const pct = (v) => `${(v * 100).toFixed(2)}%`;
  const lines = [
    "# DEFENDER — Offline Detection Evaluation Report",
    "",
    `Generated: ${new Date().toISOString()}`,
    "",
    "> **Methodological Notice:** Synthetic benchmarks (`synthetic_benchmark`) measure rule behavior on controlled reserved-domain fixtures and **do not** represent real-world phishing accuracy. Independently sourced snapshots (`independent_snapshot`) must be interpreted alongside their labeling methodology; Tranco popularity rankings are **never** treated as proof of domain safety.",
    ""
  ];

  if (overlapCheck) {
    lines.push("## Cross-Dataset Overlap Check");
    lines.push(
      overlapCheck.hasOverlap
        ? `- **FAILED:** ${overlapCheck.overlaps.length} overlapping URL(s) detected across splits.`
        : "- **PASSED:** Zero URL overlap across evaluated dataset splits."
    );
    lines.push("");
  }

  for (const res of results) {
    const m = res.metrics;
    lines.push(`## ${res.metadata.name} (\`${res.metadata.split}\` — \`${res.metadata.datasetType}\`)`);
    lines.push("");
    lines.push(`- **Source:** ${res.metadata.source}`);
    lines.push(`- **Collection Date:** ${res.metadata.collectionDate}`);
    lines.push(`- **License:** ${res.metadata.license}`);
    lines.push(`- **Snapshot ID:** ${res.metadata.snapshotId}`);
    lines.push(`- **Labeling Methodology:** ${res.metadata.labelingMethodology}`);
    lines.push(`- **Entries:** ${res.totalEntries} total (${res.validEvaluated} valid, ${res.invalidRejected}/${res.invalidTotal} invalid rejected)`);
    lines.push("");
    lines.push("| Metric | Value |");
    lines.push("|---|---:|");
    lines.push(`| True Positives (TP) | ${m.tp} |`);
    lines.push(`| False Positives (FP) | ${m.fp} |`);
    lines.push(`| True Negatives (TN) | ${m.tn} |`);
    lines.push(`| False Negatives (FN) | ${m.fn} |`);
    lines.push(`| Precision | ${pct(m.precision)} |`);
    lines.push(`| Recall | ${pct(m.recall)} |`);
    lines.push(`| F1 Score | ${pct(m.f1)} |`);
    lines.push(`| Specificity | ${pct(m.specificity)} |`);
    lines.push(`| False Positive Rate (FPR) | ${pct(m.falsePositiveRate)} |`);
    lines.push(`| False Negative Rate (FNR) | ${pct(m.falseNegativeRate)} |`);
    lines.push(`| Avg / Max Latency | ${res.performance.avgLatencyMs.toFixed(3)} ms / ${res.performance.maxLatencyMs.toFixed(3)} ms |`);
    lines.push("");
  }

  return lines.join("\n");
}

// CLI entrypoint: node scripts/evaluate-realworld.js <manifest1.json> [manifest2.json ...] [--out report.md]
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"))) {
  const args = process.argv.slice(2);
  let outPath = null;
  const manifestPaths = [];

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--out" && args[i + 1]) {
      outPath = args[++i];
    } else {
      manifestPaths.push(args[i]);
    }
  }

  if (manifestPaths.length === 0) {
    console.error("Usage: node scripts/evaluate-realworld.js <manifest.json> [...] [--out report.md]");
    process.exit(1);
  }

  const manifests = manifestPaths.map((p) => loadAndValidateManifest(path.resolve(p)));
  const overlap = manifests.length > 1 ? checkDatasetOverlap(manifests) : null;
  const results = manifests.map((m) => evaluateManifest(m));
  const report = generateMarkdownReport(results, overlap);

  if (outPath) {
    fs.writeFileSync(path.resolve(outPath), report, "utf8");
    console.log(`Evaluation report written to ${outPath}`);
  } else {
    console.log(report);
  }

  if (overlap?.hasOverlap) {
    process.exitCode = 2;
  }
}
