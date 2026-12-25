import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { assessRisk } from "../extension/scripts/risk-engine.js";
import { validateUrl } from "../extension/scripts/url-validator.js";
import { analyzeUrl } from "../extension/scripts/url-analyzer.js";

describe("assessRisk", () => {
  it("returns LOW_CONCERN with score 0 when no findings exist", () => {
    const risk = assessRisk([]);
    assert.equal(risk.riskCode, "LOW_CONCERN");
    assert.equal(risk.score, 0);
    assert.equal(risk.summary, "No obvious warning signs were identified.");
    assert.ok(risk.disclaimers.length >= 4);
  });

  it("does not elevate a single weak indicator to MEDIUM or HIGH concern", () => {
    const validated = validateUrl("http://example.com");
    const findings = analyzeUrl(validated);
    const risk = assessRisk(findings);

    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, "weak");
    assert.equal(risk.riskCode, "LOW_CONCERN");
  });

  it("classifies a single strong indicator as MEDIUM_CONCERN", () => {
    const validated = validateUrl("https://45.33.32.156");
    const findings = analyzeUrl(validated);
    const risk = assessRisk(findings);

    assert.equal(risk.riskCode, "MEDIUM_CONCERN");
    assert.equal(risk.summary, "Some suspicious characteristics were found. Be careful.");
  });

  it("classifies multiple strong/moderate indicators as HIGH_CONCERN", () => {
    const validated = validateUrl(
      "http://paypal.com@45.33.32.156:4444/login/verify/urgent/password"
    );
    const findings = analyzeUrl(validated);
    const risk = assessRisk(findings);

    assert.equal(risk.riskCode, "HIGH_CONCERN");
    assert.equal(
      risk.summary,
      "Multiple significant warning signs were detected. Avoid entering sensitive information."
    );
    assert.ok(risk.score <= 100);
  });

  it("keeps legitimate URLs with a single mild trait at LOW_CONCERN", () => {
    const validated = validateUrl("https://www.google.com/search?q=login");
    const findings = analyzeUrl(validated);
    const risk = assessRisk(findings);

    assert.equal(risk.riskCode, "LOW_CONCERN");
  });
});
