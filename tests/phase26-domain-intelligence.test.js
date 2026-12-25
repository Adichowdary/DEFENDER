import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { extractDomainParts, PSL_METADATA } from "../extension/scripts/data/public-suffixes.js";
import { toAsciiSkeleton } from "../extension/scripts/data/confusables.js";
import { validateUrl } from "../extension/scripts/url-validator.js";
import { analyzeUrl, buildAnalysisContext } from "../extension/scripts/url-analyzer.js";
import { assessRisk } from "../extension/scripts/risk-engine.js";

function fullScan(rawUrl) {
  const validated = validateUrl(rawUrl);
  if (!validated.valid) return { validated, findings: [], assessment: null };
  const context = buildAnalysisContext(validated);
  const findings = analyzeUrl(validated);
  const assessment = assessRisk(findings, context);
  return { validated, findings, assessment };
}

describe("Phase 2.6 Stage 2: Domain Intelligence", () => {
  it("documents local PSL snapshot metadata with MPL-2.0 license", () => {
    assert.equal(PSL_METADATA.source, "publicsuffix.org");
    assert.equal(PSL_METADATA.license, "MPL-2.0");
    assert.ok(PSL_METADATA.snapshotDate);
  });

  it("handles PSL exact multi-level suffixes accurately", () => {
    const coId = extractDomainParts("portal.bank.co.id");
    assert.equal(coId.tld, "co.id");
    assert.equal(coId.registrableDomain, "bank.co.id");
    assert.deepEqual(coId.subdomainLabels, ["portal"]);
    assert.equal(coId.publicSuffixRuleType, "exact");

    const workers = extractDomainParts("api.my-app.workers.dev");
    assert.equal(workers.tld, "workers.dev");
    assert.equal(workers.registrableDomain, "my-app.workers.dev");
    assert.deepEqual(workers.subdomainLabels, ["api"]);
  });

  it("handles PSL wildcard (*.suffix) rules accurately", () => {
    const ck = extractDomainParts("mail.portal.example.ck");
    assert.equal(ck.tld, "example.ck");
    assert.equal(ck.registrableDomain, "portal.example.ck");
    assert.deepEqual(ck.subdomainLabels, ["mail"]);
    assert.equal(ck.publicSuffixRuleType, "wildcard");

    const aws = extractDomainParts("ec2.us-east-1.compute.amazonaws.com");
    assert.equal(aws.publicSuffixRuleType, "wildcard");
    assert.equal(aws.tld, "us-east-1.compute.amazonaws.com");
    assert.equal(aws.registrableDomain, "ec2.us-east-1.compute.amazonaws.com");
  });

  it("handles PSL exception (!label.suffix) rules with precedence over wildcards", () => {
    const wwwCk = extractDomainParts("sub.www.ck");
    assert.equal(wwwCk.publicSuffixRuleType, "exception");
    assert.equal(wwwCk.tld, "ck");
    assert.equal(wwwCk.registrableDomain, "www.ck");
    assert.deepEqual(wwwCk.subdomainLabels, ["sub"]);

    const kawasaki = extractDomainParts("portal.city.kawasaki.jp");
    assert.equal(kawasaki.publicSuffixRuleType, "exception");
    assert.equal(kawasaki.tld, "kawasaki.jp");
    assert.equal(kawasaki.registrableDomain, "city.kawasaki.jp");
    assert.deepEqual(kawasaki.subdomainLabels, ["portal"]);
  });

  it("handles IP, single-label, empty, and Punycode/IDN domains in extractDomainParts", () => {
    assert.equal(extractDomainParts("192.0.2.1", true).publicSuffixRuleType, "ip");
    assert.equal(extractDomainParts("localhost").publicSuffixRuleType, "single_label");
    assert.equal(extractDomainParts("").publicSuffixRuleType, "none");

    const punyMulti = extractDomainParts("docs.xn--mnchen-3ya.co.uk");
    assert.equal(punyMulti.tld, "co.uk");
    assert.equal(punyMulti.registrableDomain, "xn--mnchen-3ya.co.uk");
    assert.deepEqual(punyMulti.subdomainLabels, ["docs"]);
  });

  it("detects expanded Unicode confusables while preserving legitimate IDNs", () => {
    assert.equal(toAsciiSkeleton("mıcrosoft"), "microsoft");
    assert.equal(toAsciiSkeleton("gøøgle"), "google");
    assert.equal(toAsciiSkeleton("раураł"), "paypal");

    const confusable = fullScan("https://mıcrosoft.example/login");
    assert.ok(confusable.findings.some((f) => f.id === "CONFUSABLE_BRAND_HOMOGRAPH"));

    const legitIdn = fullScan("https://münchen.de");
    assert.equal(legitIdn.assessment.riskCode, "LOW_CONCERN");
  });

  it("applies length-gated edit distance <= 2 for long brands without false-flagging short words", () => {
    // 9-char brand "microsoft" with edit-distance 2 ("mircosft") -> caught
    const longTypo = fullScan("https://mircosft.example/signin");
    assert.ok(longTypo.findings.some((f) => f.id === "TYPOSQUATTING_BRAND"));

    // 5-char brand "apple" vs "maple" (edit-distance 2) -> NOT flagged
    const shortBenign = fullScan("https://maple.example/syrup");
    assert.equal(shortBenign.findings.some((f) => f.id === "TYPOSQUATTING_BRAND"), false);
    assert.equal(shortBenign.assessment.riskCode, "LOW_CONCERN");
  });
});
