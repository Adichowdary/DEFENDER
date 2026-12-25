/**
 * DEFENDER - IDN & Homograph Detection Rules (Phase 2)
 *
 * Distinguishes legitimate single-script internationalized domains
 * from mixed-script or brand-confusable homograph attacks.
 */

import { detectLabelScripts, toAsciiSkeleton } from "../data/confusables.js";
import { BRAND_REGISTRY, isOfficialBrandDomain } from "../data/brand-registry.js";

/**
 * Evaluates Unicode, Punycode, mixed-script, and confusable homograph patterns.
 *
 * @param {object} context
 * @returns {Array<object>}
 */
export function evaluate(context) {
  const { validated, decodedHostname, domainParts } = context;

  if (!validated.isPunycode && !validated.hasNonAsciiHostname) {
    return [];
  }

  const decodedLabels = decodedHostname.split(".").filter(Boolean);
  const mixedLabels = [];
  let hasNonLatinScript = false;

  for (const label of decodedLabels) {
    const scripts = detectLabelScripts(label);
    if (scripts.length > 1) {
      mixedLabels.push({ label, scripts });
    }
    if (scripts.some((s) => s !== "Latin")) {
      hasNonLatinScript = true;
    }
  }

  // 1. Mixed-script label (e.g., Cyrillic + Latin in the same domain label).
  if (mixedLabels.length > 0) {
    const first = mixedLabels[0];
    return [
      {
        id: "MIXED_SCRIPT_HOMOGRAPH",
        category: "idn",
        indicator: "Look-alike mixed-alphabet domain",
        explanation:
          "This web address mixes letters from different alphabets within the same domain word. Scammers use look-alike characters from other alphabets to imitate trusted websites.",
        evidence: `Mixed scripts (${first.scripts.join(" + ")}) in "${validated.hostname}"`,
        recommendation: "Do not trust this link until you verify the official site directly.",
        severity: "strong",
        weight: 40
      }
    ];
  }

  // 2. Single non-Latin script whose ASCII skeleton mimics a protected brand.
  const secondLevelDecoded = decodedLabels[Math.max(0, decodedLabels.length - 2)] || "";
  const skeleton = toAsciiSkeleton(secondLevelDecoded);
  for (const brand of Object.keys(BRAND_REGISTRY)) {
    if (
      skeleton === brand &&
      !isOfficialBrandDomain(brand, domainParts.registrableDomain)
    ) {
      return [
        {
          id: "CONFUSABLE_BRAND_HOMOGRAPH",
          category: "idn",
          indicator: "Look-alike domain imitating a known brand",
          explanation: `This domain uses non-English characters that look visually similar to "${brand}", but it is not an official ${brand} domain.`,
          evidence: `Domain "${validated.hostname}" maps to look-alike "${skeleton}"`,
          recommendation: `Navigate to the official ${brand} website using a trusted bookmark.`,
          severity: "strong",
          weight: 40
        }
      ];
    }
  }

  // 3. Legitimate-looking single-script IDN / Punycode domain:
  // Treated as a weak informational notice so ordinary international sites are not over-flagged.
  return [
    {
      id: "PUNYCODE_DOMAIN",
      category: "idn",
      indicator: "Internationalized (Punycode) domain",
      explanation:
        "This web address uses non-English characters encoded as Punycode (xn--). Many legitimate international websites use this, though it is worth double-checking the spelling.",
      evidence: `Punycode host: ${validated.hostname} (${hasNonLatinScript ? "non-Latin" : "extended Latin"} script)`,
      recommendation: "Verify the domain spelling if you are about to sign in.",
      severity: "weak",
      weight: 10
    }
  ];
}
