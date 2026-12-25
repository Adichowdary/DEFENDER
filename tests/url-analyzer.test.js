import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { validateUrl } from "../extension/scripts/url-validator.js";
import { analyzeUrl } from "../extension/scripts/url-analyzer.js";

function scan(rawUrl) {
  const validated = validateUrl(rawUrl);
  assert.equal(validated.valid, true, `URL should be valid: ${rawUrl}`);
  return analyzeUrl(validated);
}

describe("analyzeUrl", () => {
  it("returns no findings for a normal HTTPS URL", () => {
    const findings = scan("https://www.wikipedia.org/wiki/Main_Page");
    assert.equal(findings.length, 0);
  });

  it("flags explicit HTTP as a weak unencrypted connection finding", () => {
    const findings = scan("http://example.com");
    assert.ok(findings.some((f) => f.id === "UNENCRYPTED_HTTP" && f.severity === "weak"));
  });

  it("flags public IP addresses as strong and local IPs as moderate", () => {
    const pub = scan("https://45.33.32.156/login");
    assert.ok(pub.some((f) => f.id === "IP_HOSTNAME_PUBLIC" && f.severity === "strong"));

    const local = scan("http://192.168.1.10");
    assert.ok(local.some((f) => f.id === "IP_HOSTNAME_LOCAL" && f.severity === "moderate"));

    const v6 = scan("https://[2001:db8::1]/portal");
    assert.ok(v6.some((f) => f.id === "IP_HOSTNAME_PUBLIC" && f.severity === "strong"));
  });

  it("flags Punycode and Unicode domains", () => {
    const puny = scan("https://xn--pple-43d.com");
    assert.ok(
      puny.some((f) => f.id === "MIXED_SCRIPT_HOMOGRAPH" || f.id === "PUNYCODE_DOMAIN")
    );

    const unicode = scan("https://münchen.de");
    assert.ok(unicode.some((f) => f.id === "PUNYCODE_DOMAIN"));
  });

  it("flags @ symbol in URL authority as strong", () => {
    const findings = scan("https://bank.com@evil.example/signin");
    assert.ok(findings.some((f) => f.id === "AT_SYMBOL_IN_AUTHORITY" && f.severity === "strong"));
  });

  it("flags unusual ports and distinguishes dev ports", () => {
    const unusual = scan("https://example.com:4444/app");
    assert.ok(unusual.some((f) => f.id === "UNUSUAL_PORT_NUMBER" && f.severity === "moderate"));

    const dev = scan("http://localhost:3000/dashboard");
    assert.ok(dev.some((f) => f.id === "DEV_PORT_NUMBER" && f.severity === "weak"));
  });

  it("flags excessive subdomains while avoiding false positives on www.docs.github.io", () => {
    const excessive = scan("https://a.b.c.d.example.com/page");
    assert.ok(excessive.some((f) => f.id === "EXCESSIVE_SUBDOMAINS"));

    const legit = scan("https://www.docs.github.io/en/guide");
    assert.equal(
      legit.some((f) => f.id === "EXCESSIVE_SUBDOMAINS"),
      false
    );
  });

  it("flags long and very long URLs", () => {
    const longPath = "a".repeat(110);
    const longFindings = scan(`https://example.com/${longPath}`);
    assert.ok(longFindings.some((f) => f.id === "LONG_URL" && f.severity === "weak"));

    const veryLongPath = "a".repeat(210);
    const veryLongFindings = scan(`https://example.com/${veryLongPath}`);
    assert.ok(veryLongFindings.some((f) => f.id === "VERY_LONG_URL" && f.severity === "moderate"));
  });

  it("flags double-encoded and heavily encoded URLs", () => {
    const dbl = scan("https://example.com/redirect?next=%252f%252fevil.com");
    assert.ok(dbl.some((f) => f.id === "DOUBLE_ENCODED_URL"));

    const heavy = scan("https://example.com/%61%62%63%64%65%66%67%68%69");
    assert.ok(heavy.some((f) => f.id === "HEAVY_URL_ENCODING"));
  });

  it("flags misleading subdomain structures", () => {
    const findings = scan("https://paypal.com.verify-user.example/update");
    assert.ok(findings.some((f) => f.id === "MISLEADING_SUBDOMAIN" && f.severity === "strong"));
  });

  it("requires multiple sensitive keywords rather than triggering on a single /login path", () => {
    const single = scan("https://example.com/login");
    assert.equal(
      single.some((f) => f.id.includes("SENSITIVE_KEYWORDS")),
      false
    );

    const multi = scan("https://example.com/login/verify-account-urgent-password");
    assert.ok(multi.some((f) => f.id === "MULTIPLE_SENSITIVE_KEYWORDS"));
  });
});
