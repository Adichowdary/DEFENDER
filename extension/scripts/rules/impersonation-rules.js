/**
 * DEFENDER - Brand Impersonation & Typosquatting Rules (Phase 2)
 */

import {
  BRAND_REGISTRY,
  DECEPTIVE_TLD_TOKENS,
  isOfficialBrandDomain
} from "../data/brand-registry.js";
import { toAsciiSkeleton } from "../data/confusables.js";
import {
  damerauLevenshtein,
  normalizeVisualSubstitutions
} from "../utils/string-similarity.js";

/**
 * Evaluates brand impersonation in subdomains/paths, typosquatting,
 * and deceptive TLD-like subdomain tokens.
 *
 * @param {object} context
 * @returns {Array<object>}
 */
export function evaluate(context) {
  const { validated, domainParts } = context;
  if (validated.isIPv4 || validated.isIPv6 || !domainParts.registrableDomain) {
    return [];
  }

  const findings = [];
  const { registrableDomain, secondLevelLabel, subdomainLabels } = domainParts;
  const brandKeys = Object.keys(BRAND_REGISTRY);

  // Derive decoded Unicode second-level label for Punycode/IDN domains.
  const decodedLabels = (context.decodedHostname || validated.hostname)
    .split(".")
    .filter(Boolean);
  const tldLabelCount = domainParts.tld ? domainParts.tld.split(".").length : 1;
  const decodedSecondLevel =
    decodedLabels[Math.max(0, decodedLabels.length - (tldLabelCount + 1))] ||
    secondLevelLabel;
  const skeletonSecondLevel =
    validated.isPunycode || validated.hasNonAsciiHostname
      ? toAsciiSkeleton(decodedSecondLevel)
      : secondLevelLabel;

  // 1. Deceptive TLD token (com, net, org, gov, edu) or protected brand in subdomain.
  const subdomainBrand = subdomainLabels.find((label) =>
    brandKeys.some((brand) => label === brand && !isOfficialBrandDomain(brand, registrableDomain))
  );
  const subdomainTldToken = subdomainLabels.find((label) =>
    DECEPTIVE_TLD_TOKENS.has(label)
  );

  if (subdomainBrand || subdomainTldToken) {
    const token = subdomainBrand || subdomainTldToken;
    findings.push({
      id: "MISLEADING_SUBDOMAIN",
      category: "impersonation",
      indicator: "Misleading domain structure",
      explanation: `The address places "${token}" in a subdomain before the real website domain (${registrableDomain}). This trick can make an unrelated site look like an official service.`,
      evidence: `Subdomain token "${token}" on registrable domain "${registrableDomain}"`,
      recommendation: "Check the rightmost domain name before the first slash carefully.",
      severity: "strong",
      weight: 35
    });
  }

  // 2. Typosquatting / visual substitution check on the registrable second-level label
  // (or its decoded ASCII skeleton for Punycode/IDN domains).
  const candidateLabel = skeletonSecondLevel || secondLevelLabel;
  const normalizedVisual = normalizeVisualSubstitutions(candidateLabel);
  for (const brand of brandKeys) {
    if (isOfficialBrandDomain(brand, registrableDomain)) {
      continue;
    }

    // Visual substitution match (e.g., "paypa1" -> "paypal", "rnicrosoft" -> "microsoft")
    if (
      candidateLabel !== brand &&
      normalizedVisual === brand
    ) {
      findings.push({
        id: "TYPOSQUATTING_BRAND",
        category: "impersonation",
        indicator: "Possible look-alike brand spelling",
        explanation: `The domain "${registrableDomain}" uses look-alike character substitutions that closely resemble "${brand}", but it is not an official ${brand} domain.`,
        evidence: `Label "${candidateLabel}" visually normalizes to "${brand}"`,
        recommendation: `Do not enter ${brand} credentials here; visit the official site instead.`,
        severity: "strong",
        weight: 35
      });
      break;
    }

    // Calibrated edit-distance check:
    // - distance === 1 for brands >= 5 chars
    // - distance <= 2 ONLY for long brands (>= 9 chars) when candidateLabel >= 8 chars
    const maxEditDist = brand.length >= 9 && candidateLabel.length >= 8 ? 2 : 1;
    const dist =
      brand.length >= 5 && candidateLabel.length >= 4
        ? damerauLevenshtein(candidateLabel, brand)
        : 99;

    if (dist >= 1 && dist <= maxEditDist) {
      findings.push({
        id: "TYPOSQUATTING_BRAND",
        category: "impersonation",
        indicator: "Possible misspelled brand domain",
        explanation: `The domain "${registrableDomain}" closely resembles "${brand}" (${dist} character difference), a common pattern in typosquatting phishing domains.`,
        evidence: `Label "${candidateLabel}" is edit-distance ${dist} from "${brand}"`,
        recommendation: "Double-check the spelling of the website before trusting it.",
        severity: "strong",
        weight: 35
      });
      break;
    }
  }

  // 3. Brand name appearing in path on an unrelated domain (only flagged when combined
  // with non-official domain; kept moderate so articles/docs about a brand aren't high risk alone).
  const lowerPath = validated.pathname.toLowerCase();
  const pathBrand = brandKeys.find(
    (brand) =>
      brand.length >= 5 &&
      !isOfficialBrandDomain(brand, registrableDomain) &&
      new RegExp(`(^|/)${brand}(/|$)`).test(lowerPath)
  );
  if (pathBrand && findings.length === 0) {
    findings.push({
      id: "BRAND_IN_PATH_MISMATCH",
      category: "impersonation",
      indicator: "Brand name in path on unrelated domain",
      explanation: `The link path mentions "${pathBrand}", but the website domain (${registrableDomain}) is not an official ${pathBrand} domain.`,
      evidence: `Path segment "/${pathBrand}" on "${registrableDomain}"`,
      recommendation: "Verify why an unrelated website is referencing this brand.",
      severity: "weak",
      weight: 12
    });
  }

  // 4. Excessive hyphens in registrable domain label (check decoded label so xn-- Punycode prefix is not counted).
  const hyphenCount = (decodedSecondLevel.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    findings.push({
      id: "EXCESSIVE_HYPHENS",
      category: "impersonation",
      indicator: "Unusually hyphenated domain name",
      explanation: `The main domain name contains ${hyphenCount} hyphens, which is commonly seen in disposable or look-alike phishing domains.`,
      evidence: `${hyphenCount} hyphens in "${decodedSecondLevel}"`,
      recommendation: "Be cautious with heavily hyphenated domains.",
      severity: "moderate",
      weight: 20
    });
  }

  return findings;
}
