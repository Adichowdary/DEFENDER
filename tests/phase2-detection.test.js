import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { validateUrl } from "../extension/scripts/url-validator.js";
import { analyzeUrl, buildAnalysisContext } from "../extension/scripts/url-analyzer.js";
import { assessRisk } from "../extension/scripts/risk-engine.js";
import { decodePunycodeHostname } from "../extension/scripts/utils/punycode.js";

function fullScan(rawUrl) {
  const validated = validateUrl(rawUrl);
  if (!validated.valid) {
    return { validated, findings: [], assessment: null };
  }
  const context = buildAnalysisContext(validated);
  const findings = analyzeUrl(validated);
  const assessment = assessRisk(findings, context);
  return { validated, findings, assessment };
}

describe("Phase 2 Advanced Detection Engine", () => {
  it("keeps normal legitimate websites at LOW_CONCERN with 0 findings", () => {
    for (const url of [
      "https://www.wikipedia.org/wiki/Main_Page",
      "https://docs.github.com/en/get-started",
      "https://www.bbc.co.uk/news"
    ]) {
      const { assessment } = fullScan(url);
      assert.equal(assessment.riskCode, "LOW_CONCERN", `Expected LOW_CONCERN for ${url}`);
      assert.equal(assessment.findings.length, 0);
    }
  });

  it("detects obfuscated IP notations (decimal, hex, octal)", () => {
    const dec = fullScan("http://2130706433/login");
    assert.equal(dec.validated.isObfuscatedIp, true);
    assert.ok(dec.findings.some((f) => f.id === "OBFUSCATED_IP_ADDRESS" && f.severity === "strong"));

    const hex = fullScan("http://0x7f.0.0.1/admin");
    assert.equal(hex.validated.isObfuscatedIp, true);
    assert.ok(hex.findings.some((f) => f.id === "OBFUSCATED_IP_ADDRESS"));
  });

  it("decodes Punycode locally and distinguishes mixed-script homographs from single-script IDNs", () => {
    assert.equal(decodePunycodeHostname("xn--mnchen-3ya.de"), "münchen.de");

    // Mixed script (Cyrillic а + Latin pple) -> strong homograph
    const homograph = fullScan("https://xn--pple-43d.com");
    assert.ok(homograph.findings.some((f) => f.id === "MIXED_SCRIPT_HOMOGRAPH" && f.severity === "strong"));
    assert.equal(homograph.assessment.riskCode, "MEDIUM_CONCERN");

    // Legitimate single-script IDN -> weak notice, stays LOW_CONCERN
    const legitIdn = fullScan("https://münchen.de");
    assert.ok(legitIdn.findings.some((f) => f.id === "PUNYCODE_DOMAIN" && f.severity === "weak"));
    assert.equal(legitIdn.assessment.riskCode, "LOW_CONCERN");
  });

  it("detects typosquatting and visual substitutions without false-triggering official domains", () => {
    const typo = fullScan("https://paypa1.example/signin");
    // Using second-level "paypa1" on .example
    assert.ok(typo.findings.some((f) => f.id === "TYPOSQUATTING_BRAND" && f.severity === "strong"));

    const visual = fullScan("https://rnicrosoft.com/account");
    assert.ok(visual.findings.some((f) => f.id === "TYPOSQUATTING_BRAND"));

    const official = fullScan("https://www.paypal.com/signin");
    assert.equal(official.assessment.riskCode, "LOW_CONCERN");
  });

  it("detects brand impersonation in subdomains", () => {
    const res = fullScan("https://paypal.com.verify-user.example/update");
    assert.ok(res.findings.some((f) => f.id === "MISLEADING_SUBDOMAIN" && f.severity === "strong"));
  });

  it("handles nested subdomains accurately with public-suffix awareness", () => {
    const hosting = fullScan("https://my-app.github.io/docs");
    assert.equal(hosting.findings.some((f) => f.id === "EXCESSIVE_SUBDOMAINS"), false);

    const excessive = fullScan("https://a.b.c.d.example.com/login");
    assert.ok(excessive.findings.some((f) => f.id === "EXCESSIVE_SUBDOMAINS"));
  });

  it("detects double encoding and external redirect parameters", () => {
    const dbl = fullScan("https://example.com/auth?next=%252f%252fevil.example");
    assert.ok(dbl.findings.some((f) => f.id === "DOUBLE_ENCODED_URL"));

    const badRedirect = fullScan("https://example.com/auth?next=https%3A%2F%2F45.33.32.156%2Flogin");
    assert.ok(badRedirect.findings.some((f) => f.id === "SUSPICIOUS_REDIRECT_TARGET" && f.severity === "strong"));
  });

  it("does not over-flag benign redirect parameters or legitimate long marketing URLs", () => {
    const benignRedirect = fullScan("https://accounts.example.com/oauth?redirect_uri=https%3A%2F%2Fapp.partner.example%2Fcb");
    assert.equal(benignRedirect.assessment.riskCode, "LOW_CONCERN");

    const longMarketing = fullScan(
      "https://shop.example.com/products/running-shoes?utm_source=newsletter&utm_medium=email&utm_campaign=winter_collection_2026"
    );
    assert.equal(longMarketing.assessment.riskCode, "LOW_CONCERN");
  });

  it("prevents keyword false positives on substrings like cataloging or accountant", () => {
    const res = fullScan("https://example.com/cataloging/accountant-guide");
    assert.equal(res.findings.some((f) => f.category === "keywords"), false);
    assert.equal(res.assessment.riskCode, "LOW_CONCERN");
  });

  it("applies correlation bonuses and localhost developer dampening deterministically", () => {
    // HTTP + multiple sensitive keywords -> synergy bonus pushes to MEDIUM_CONCERN
    const httpCreds = fullScan("http://example.com/login/verify/password");
    assert.ok(httpCreds.assessment.adjustments.some((a) => a.delta === 15));
    assert.equal(httpCreds.assessment.riskCode, "MEDIUM_CONCERN");

    // Localhost dev server -> dampened to LOW_CONCERN
    const localDev = fullScan("http://localhost:3000/dashboard");
    assert.ok(localDev.assessment.adjustments.some((a) => a.delta === -15));
    assert.equal(localDev.assessment.riskCode, "LOW_CONCERN");
  });

  it("rejects extremely long input (> 4096 chars) safely without crashing", () => {
    const huge = `https://example.com/${"a".repeat(5000)}`;
    const { validated } = fullScan(huge);
    assert.equal(validated.valid, false);
    assert.equal(validated.reasonCode, "INPUT_TOO_LONG");
  });

  it("detects leading double-slash paths without false-triggering normal paths", () => {
    const leadingDouble = fullScan("https://example.com//evil.example/login/verify");
    assert.ok(leadingDouble.findings.some((f) => f.id === "PATH_DOUBLE_SLASH"));
    assert.equal(leadingDouble.assessment.riskCode, "MEDIUM_CONCERN");

    const normalPath = fullScan("https://example.com/news/2026/article");
    assert.equal(normalPath.findings.some((f) => f.id === "PATH_DOUBLE_SLASH"), false);
    assert.equal(normalPath.assessment.riskCode, "LOW_CONCERN");
  });

  it("applies proportional correlation for brand-in-path + credential keywords while keeping benign brand articles LOW_CONCERN", () => {
    const phishingStyle = fullScan("https://evil.example/paypal/verify/account");
    assert.ok(phishingStyle.assessment.adjustments.some((a) => a.delta === 8));
    assert.equal(phishingStyle.assessment.score, 32);
    assert.equal(phishingStyle.assessment.riskCode, "MEDIUM_CONCERN");

    const benignArticle = fullScan("https://blog.example/paypal/annual-report");
    assert.equal(benignArticle.assessment.riskCode, "LOW_CONCERN");
  });

  it("handles loopback dev URLs safely while still flagging suspicious loopback combinations", () => {
    for (const devUrl of [
      "http://localhost:3000/dashboard",
      "http://127.0.0.1:8080/health",
      "http://[::1]:5173/preview"
    ]) {
      const res = fullScan(devUrl);
      assert.equal(res.assessment.riskCode, "LOW_CONCERN", `Expected LOW_CONCERN for ${devUrl}`);
    }

    const suspiciousLocal = fullScan("http://127.0.0.1:8080/login/verify/password");
    assert.ok(
      suspiciousLocal.assessment.riskCode === "MEDIUM_CONCERN" ||
        suspiciousLocal.assessment.riskCode === "HIGH_CONCERN"
    );

    const redirectLocal = fullScan("http://127.0.0.1:8080/auth?next=https%3A%2F%2F203.0.113.5%2Flogin");
    assert.equal(redirectLocal.assessment.riskCode, "HIGH_CONCERN");
  });

  it("safely decodes percent-encoded keywords in paths and handles malformed encoding", () => {
    const encoded = fullScan("https://example.com/%6c%6f%67%69%6e/%70%61%73%73%77%6f%72%64/%76%65%72%69%66%79");
    assert.ok(encoded.findings.some((f) => f.id === "MULTIPLE_SENSITIVE_KEYWORDS"));

    const malformed = fullScan("https://example.com/%ZZ%2G/account/verify");
    assert.ok(malformed.validated.valid);
    assert.ok(malformed.findings.some((f) => f.id === "PAIR_SENSITIVE_KEYWORDS"));
  });

  it("detects extended-Latin diacritic brand confusables while keeping legitimate IDNs LOW_CONCERN", () => {
    const confusable = fullScan("https://góogle.example/login");
    assert.ok(confusable.findings.some((f) => f.id === "CONFUSABLE_BRAND_HOMOGRAPH"));

    for (const legit of [
      "https://münchen.de",
      "https://café.example/menu",
      "https://東京.example/guide"
    ]) {
      const res = fullScan(legit);
      assert.equal(res.assessment.riskCode, "LOW_CONCERN", `Expected LOW_CONCERN for ${legit}`);
    }
  });

  it("correlates PATH_DOUBLE_SLASH with credential keywords without flagging benign double-slash paths alone", () => {
    const withCred = fullScan("https://example.com/portal//redirect.example/signin");
    assert.ok(withCred.findings.some((f) => f.id === "PATH_DOUBLE_SLASH"));
    assert.equal(withCred.assessment.riskCode, "MEDIUM_CONCERN");

    const withoutCred = fullScan("https://example.com/portal//archive/2026");
    assert.ok(withoutCred.findings.some((f) => f.id === "PATH_DOUBLE_SLASH"));
    assert.equal(withoutCred.assessment.riskCode, "LOW_CONCERN");
  });

  it("detects Punycode brand impersonation while keeping malformed Punycode rejected and legitimate IDNs LOW_CONCERN", () => {
    const goglePuny = fullScan("https://gógle.example");
    assert.ok(goglePuny.findings.some((f) => f.id === "TYPOSQUATTING_BRAND"));
    assert.equal(goglePuny.assessment.riskCode, "HIGH_CONCERN");

    const malformedPuny = fullScan("https://xn--microsft-96a.example/login");
    assert.equal(malformedPuny.validated.valid, false);

    const legitBrandWord = fullScan("https://example.com/news/google-announces-update");
    assert.equal(legitBrandWord.assessment.riskCode, "LOW_CONCERN");
  });

  it("correlates heavy URL encoding with credential keywords without flagging normal login pages", () => {
    const encodedCred = fullScan("https://example.com/%40evil.example/%6c%6f%67%69%6e");
    assert.ok(encodedCred.findings.some((f) => f.id === "HEAVY_URL_ENCODING"));
    assert.equal(encodedCred.assessment.riskCode, "MEDIUM_CONCERN");

    const normalLogin = fullScan("https://example.com/login");
    assert.equal(normalLogin.assessment.riskCode, "LOW_CONCERN");

    const benignEncoded = fullScan("https://example.com/%61%62%63%64%65%66%67%68%69");
    assert.equal(benignEncoded.assessment.riskCode, "LOW_CONCERN");
  });
});
