/**
 * DEFENDER - Hostname & URL Structure Rules (Phase 2)
 */

import { shannonEntropy } from "../utils/string-similarity.js";

/**
 * Evaluates subdomain depth, label entropy, URL length (separating path vs query),
 * and hostname length.
 *
 * @param {object} context
 * @returns {Array<object>}
 */
export function evaluate(context) {
  const { validated, domainParts } = context;
  const findings = [];

  if (!validated.isIPv4 && !validated.isIPv6) {
    // Ignore standard leading "www" when counting subdomain complexity.
    const effectiveSubdomains =
      domainParts.subdomainLabels[0] === "www"
        ? domainParts.subdomainLabels.slice(1)
        : domainParts.subdomainLabels;

    if (effectiveSubdomains.length >= 3) {
      findings.push({
        id: "EXCESSIVE_SUBDOMAINS",
        category: "structure",
        indicator: "Excessive number of subdomains",
        explanation: `This web address has ${effectiveSubdomains.length} nested subdomains. Long chains of subdomains are sometimes used to push the real domain name out of view.`,
        evidence: `Subdomains: ${effectiveSubdomains.join(".")}`,
        recommendation: "Focus on the main domain right before the first slash.",
        severity: "moderate",
        weight: 20
      });
    }

    if (validated.hostname.length > 50) {
      findings.push({
        id: "LONG_HOSTNAME",
        category: "structure",
        indicator: "Unusually long domain name",
        explanation: `The domain name itself is ${validated.hostname.length} characters long, which is uncommon for established services.`,
        evidence: `Hostname length: ${validated.hostname.length} characters`,
        recommendation: "Verify the domain owner before sharing sensitive data.",
        severity: "weak",
        weight: 10
      });
    }

    // Check for high-entropy / random-looking second-level domain labels (DGA-like).
    const label = domainParts.secondLevelLabel;
    if (label && label.length >= 14 && !label.includes("-")) {
      const entropy = shannonEntropy(label);
      const digitCount = (label.match(/\d/g) || []).length;
      if (entropy >= 3.6 && digitCount >= 3) {
        findings.push({
          id: "HIGH_ENTROPY_DOMAIN",
          category: "structure",
          indicator: "Random-looking domain name",
          explanation:
            "The domain name looks like a random mix of letters and numbers, which is common in auto-generated spam or phishing links.",
          evidence: `Label "${label}" (entropy ${entropy.toFixed(2)}, ${digitCount} digits)`,
          recommendation: "Be extra cautious if you do not recognize this domain.",
          severity: "weak",
          weight: 12
        });
      }
    }
  }

  // URL length: distinguish path+host length from benign long query strings.
  const hostAndPathLength =
    validated.protocol.length + 2 + validated.hostname.length + validated.pathname.length;
  const totalLength = validated.normalizedUrl.length;

  if (hostAndPathLength > 200 || totalLength > 320) {
    findings.push({
      id: "VERY_LONG_URL",
      category: "structure",
      indicator: "Unusually long web address",
      explanation: `This link is ${totalLength} characters long. Very long URLs are sometimes used to hide redirects or obscure the true destination.`,
      evidence: `Total length: ${totalLength} chars (host+path: ${hostAndPathLength} chars)`,
      recommendation: "Inspect the domain name carefully before clicking or signing in.",
      severity: "moderate",
      weight: 20
    });
  } else if (hostAndPathLength > 100 || totalLength > 180) {
    findings.push({
      id: "LONG_URL",
      category: "structure",
      indicator: "Long web address",
      explanation: `This link is ${totalLength} characters long. Long links can be normal for tracking or search pages, so check the domain name carefully.`,
      evidence: `Total length: ${totalLength} chars (host+path: ${hostAndPathLength} chars)`,
      recommendation: "Confirm the domain name belongs to the service you expect.",
      severity: "weak",
      weight: 10
    });
  }

  return findings;
}
