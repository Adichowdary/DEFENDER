# DEFENDER — Offline Evaluation Infrastructure Guide (Phase 2.6 Stage 1)

## Overview
[evaluate-realworld.js](file:///c:/Users/adich/OneDrive/Desktop/DEFENDER/scripts/evaluate-realworld.js) provides a reproducible, 100% offline framework for evaluating DEFENDER against external or synthetic URL dataset manifests without making any network requests.

## Manifest Schema
Every dataset JSON file must contain `metadata` and `entries`:

```json
{
  "metadata": {
    "name": "Example Snapshot",
    "split": "held_out",
    "datasetType": "independent_snapshot",
    "source": "URLhaus (abuse.ch) + Tranco",
    "collectionDate": "2026-12-25",
    "license": "CC0 / Research",
    "snapshotId": "tranco-XYZ-urlhaus-20261225",
    "labelingMethodology": "Offline snapshot; Tranco popularity is not treated as safety proof."
  },
  "entries": [
    { "id": "RW-001", "url": "https://example.org/", "label": "benign", "category": "top_site", "notes": "" },
    { "id": "RW-002", "url": "http://192.0.2.1/login", "label": "phishing", "category": "ip_phish", "notes": "" },
    { "id": "RW-003", "url": "javascript:alert(1)", "label": "invalid", "category": "invalid_scheme", "notes": "" }
  ]
}
```

- **`split`**: `development`, `validation`, or `held_out`.
- **`datasetType`**: `synthetic_benchmark` or `independent_snapshot`.
- **`label`**: `benign`, `phishing`, `malicious`, or `invalid`.
- **Governance:** OpenPhish Community feeds are rejected for product-development datasets under their non-commercial/non-product license terms.

## Running the Evaluator

Evaluate one or more manifests (with automatic cross-split overlap detection):
```bash
node scripts/evaluate-realworld.js path/to/dev.json path/to/held_out.json
```

Write the Markdown report directly to a file:
```bash
node scripts/evaluate-realworld.js path/to/held_out.json --out docs/REALWORLD_REPORT.md
```

If any URL appears in more than one manifest split, the evaluator flags the overlap and exits with status code `2`.

## Running Automated Tests
```bash
node --test tests/*.test.js
```
