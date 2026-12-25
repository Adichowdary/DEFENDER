/**
 * DEFENDER - Protected Brand Registry (Local, Phase 2)
 *
 * Maps well-known, frequently impersonated brands to their official
 * registrable domains. Used strictly to detect domain mismatches,
 * misleading subdomains, and typosquatting without external APIs.
 */

export const BRAND_REGISTRY = Object.freeze({
  paypal: ["paypal.com", "paypalobjects.com"],
  microsoft: ["microsoft.com", "live.com", "office.com", "microsoftonline.com", "azure.com"],
  google: ["google.com", "googleapis.com", "gstatic.com", "gmail.com", "youtube.com"],
  apple: ["apple.com", "icloud.com"],
  amazon: ["amazon.com", "amazon.co.uk", "amazon.in", "aws.amazon.com"],
  netflix: ["netflix.com"],
  chase: ["chase.com"],
  wellsfargo: ["wellsfargo.com"],
  bankofamerica: ["bankofamerica.com"],
  dropbox: ["dropbox.com"],
  facebook: ["facebook.com", "fb.com", "messenger.com"],
  instagram: ["instagram.com"],
  linkedin: ["linkedin.com"],
  github: ["github.com", "github.io"],
  stripe: ["stripe.com"],
  citibank: ["citi.com", "citibank.com"]
});

// Generic domain-like tokens that should never appear as deceptive subdomains
// (e.g. "com.verify-account.xyz").
export const DECEPTIVE_TLD_TOKENS = new Set(["com", "net", "org", "gov", "edu"]);

/**
 * Checks whether a registrable domain belongs to a given brand's official domains.
 *
 * @param {string} brandKey
 * @param {string} registrableDomain
 * @returns {boolean}
 */
export function isOfficialBrandDomain(brandKey, registrableDomain) {
  const officialList = BRAND_REGISTRY[brandKey];
  if (!officialList || !registrableDomain) {
    return false;
  }
  return officialList.some(
    (official) =>
      registrableDomain === official || registrableDomain.endsWith(`.${official}`)
  );
}
