/**
 * DEFENDER - IP Address Detection Rules (Phase 2)
 */

function isPrivateOrLocalIPv4(hostname) {
  const parts = hostname.split(".").map(Number);
  if (parts.length !== 4) return false;
  const [a, b] = parts;
  return (
    a === 127 ||
    a === 10 ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31)
  );
}

/**
 * Evaluates IPv4, IPv6, and obfuscated IP hostname indicators.
 *
 * @param {object} context
 * @returns {Array<object>}
 */
export function evaluate(context) {
  const { validated } = context;
  if (!validated.isIPv4 && !validated.isIPv6) {
    return [];
  }

  // Avoid double-counting: obfuscated IP notation supersedes generic IP finding.
  if (validated.isObfuscatedIp) {
    return [
      {
        id: "OBFUSCATED_IP_ADDRESS",
        category: "ip",
        indicator: "Obfuscated IP address format",
        explanation:
          "This link disguises an IP address using an unusual numeric, hex, or octal format instead of a normal domain name. This technique is often used to hide the true destination.",
        evidence: `Raw host "${validated.rawHost}" resolves to ${validated.hostname}`,
        recommendation: "Do not open or trust links that disguise IP addresses.",
        severity: "strong",
        weight: 40
      }
    ];
  }

  const isLocal =
    (validated.isIPv4 && isPrivateOrLocalIPv4(validated.hostname)) ||
    validated.hostname === "[::1]";

  if (isLocal) {
    return [
      {
        id: "IP_HOSTNAME_LOCAL",
        category: "ip",
        indicator: "Local IP address used",
        explanation:
          "This link points to a local or private network IP address rather than a public domain name. That is normal for local development, but unusual for public websites.",
        evidence: `Local IP host: ${validated.hostname}`,
        recommendation: "Only proceed if you intentionally set up or expect a local service.",
        severity: "moderate",
        weight: 20
      }
    ];
  }

  return [
    {
      id: "IP_HOSTNAME_PUBLIC",
      category: "ip",
      indicator: "IP address used instead of domain name",
      explanation:
        "Legitimate websites almost always use a recognizable domain name rather than a raw IP address. Attackers sometimes use IP addresses to hide who owns the site.",
      evidence: `Public IP host: ${validated.hostname}`,
      recommendation: "Avoid entering passwords or payment details on raw IP-address websites.",
      severity: "strong",
      weight: 35
    }
  ];
}
