/**
 * DEFENDER - Port, Scheme, TLD & URL Shortener Rules (Phase 2)
 */

const STANDARD_PORTS = new Set(["80", "443"]);
const COMMON_DEV_PORTS = new Set(["3000", "4200", "5000", "5173", "8000", "8080", "8443"]);

const HIGHER_RISK_TLDS = new Set([
  "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov", "buzz", "work"
]);

const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "rb.gy", "cutt.ly", "buff.ly", "shorturl.at"
]);

/**
 * Evaluates explicit HTTP, non-standard ports, higher-risk TLDs, and URL shorteners.
 *
 * @param {object} context
 * @returns {Array<object>}
 */
export function evaluate(context) {
  const { validated, domainParts } = context;
  const findings = [];

  if (validated.protocol === "http:" && !validated.assumedScheme) {
    findings.push({
      id: "UNENCRYPTED_HTTP",
      category: "transport",
      indicator: "Unencrypted HTTP connection",
      explanation:
        "This link uses HTTP instead of HTTPS. Information sent over HTTP is not encrypted and can be viewed or altered on the network.",
      evidence: `Protocol: ${validated.protocol}`,
      recommendation: "Never enter passwords or payment details on an HTTP page.",
      severity: "weak",
      weight: 12
    });
  }

  if (validated.port && !STANDARD_PORTS.has(validated.port)) {
    if (COMMON_DEV_PORTS.has(validated.port)) {
      findings.push({
        id: "DEV_PORT_NUMBER",
        category: "port",
        indicator: `Non-standard port (${validated.port})`,
        explanation: `This link connects on port ${validated.port}. That is common for developer tools, but rare for ordinary public websites.`,
        evidence: `Explicit port: ${validated.port}`,
        recommendation: "Confirm you expect a development or custom web service on this port.",
        severity: "weak",
        weight: 12
      });
    } else {
      findings.push({
        id: "UNUSUAL_PORT_NUMBER",
        category: "port",
        indicator: `Unusual port number (${validated.port})`,
        explanation: `This link specifies port ${validated.port} instead of standard web ports (80 or 443). Unusual ports are rarely used by legitimate consumer websites.`,
        evidence: `Explicit port: ${validated.port}`,
        recommendation: "Avoid trusting public links that use unusual port numbers.",
        severity: "moderate",
        weight: 25
      });
    }
  }

  if (!validated.isIPv4 && !validated.isIPv6) {
    const labels = validated.hostname.split(".");
    const tld = labels[labels.length - 1] || "";

    if (HIGHER_RISK_TLDS.has(tld)) {
      findings.push({
        id: "HIGHER_RISK_TLD",
        category: "tld",
        indicator: `Commonly abused domain ending (.${tld})`,
        explanation: `The ".${tld}" domain ending is inexpensive and frequently used in spam or phishing campaigns, though legitimate sites can use it too.`,
        evidence: `Top-level domain: .${tld}`,
        recommendation: "Double-check the website owner before trusting the page.",
        severity: "weak",
        weight: 12
      });
    }

    if (URL_SHORTENERS.has(domainParts.registrableDomain)) {
      findings.push({
        id: "URL_SHORTENER",
        category: "shortener",
        indicator: "Shortened web link",
        explanation: `This link uses a URL shortener (${domainParts.registrableDomain}) that hides the final destination website until you visit it.`,
        evidence: `Shortener domain: ${domainParts.registrableDomain}`,
        recommendation: "Make sure you trust the person or source that sent this shortened link.",
        severity: "weak",
        weight: 12
      });
    }
  }

  return findings;
}
