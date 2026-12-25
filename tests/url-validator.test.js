import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { validateUrl } from "../extension/scripts/url-validator.js";

describe("validateUrl", () => {
  it("accepts normal HTTPS URLs", () => {
    const res = validateUrl("https://www.example.com/account?page=1");
    assert.equal(res.valid, true);
    assert.equal(res.protocol, "https:");
    assert.equal(res.hostname, "www.example.com");
    assert.equal(res.assumedScheme, false);
  });

  it("accepts HTTP URLs", () => {
    const res = validateUrl("http://example.com/news");
    assert.equal(res.valid, true);
    assert.equal(res.protocol, "http:");
    assert.equal(res.hostname, "example.com");
    assert.equal(res.assumedScheme, false);
  });

  it("safely assumes HTTPS when scheme is omitted", () => {
    const res = validateUrl("example.com/login");
    assert.equal(res.valid, true);
    assert.equal(res.protocol, "https:");
    assert.equal(res.hostname, "example.com");
    assert.equal(res.assumedScheme, true);
  });

  it("rejects empty, whitespace, and non-string input", () => {
    assert.equal(validateUrl("").valid, false);
    assert.equal(validateUrl("   ").valid, false);
    assert.equal(validateUrl(null).valid, false);
    assert.equal(validateUrl(123).valid, false);
  });

  it("rejects dangerous and unsupported schemes", () => {
    for (const bad of [
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "file:///C:/Windows/System32",
      "vbscript:msgbox(1)",
      "ftp://files.example.com/archive.zip"
    ]) {
      const res = validateUrl(bad);
      assert.equal(res.valid, false, `Expected ${bad} to be rejected`);
      assert.equal(res.reasonCode, "UNSUPPORTED_SCHEME");
    }
  });

  it("rejects malformed URLs and invalid hostnames", () => {
    for (const bad of [
      "http://",
      "not a valid url",
      "https://example..com",
      "https://-invalid.com",
      "https://invalid-.com"
    ]) {
      const res = validateUrl(bad);
      assert.equal(res.valid, false, `Expected ${bad} to be rejected`);
    }
  });

  it("handles IPv4 and IPv6 addresses", () => {
    const v4 = validateUrl("http://192.168.1.1/admin");
    assert.equal(v4.valid, true);
    assert.equal(v4.isIPv4, true);
    assert.equal(v4.isIPv6, false);

    const v6 = validateUrl("http://[::1]:8080/status");
    assert.equal(v6.valid, true);
    assert.equal(v6.isIPv6, true);
    assert.equal(v6.hostname, "[::1]");
    assert.equal(v6.port, "8080");
  });

  it("handles Punycode and Unicode internationalized domains", () => {
    const puny = validateUrl("https://xn--mnchen-3ya.de");
    assert.equal(puny.valid, true);
    assert.equal(puny.isPunycode, true);

    const unicode = validateUrl("https://münchen.de");
    assert.equal(unicode.valid, true);
    assert.equal(unicode.isPunycode, true);
    assert.equal(unicode.hasNonAsciiHostname, true);
    assert.equal(unicode.hostname, "xn--mnchen-3ya.de");
  });

  it("parses URLs containing @ in userinfo so analyzer can flag them", () => {
    const res = validateUrl("https://trusted.com@evil.example/login");
    assert.equal(res.valid, true);
    assert.equal(res.username, "trusted.com");
    assert.equal(res.hostname, "evil.example");
  });
});
